// Package rules defines the rule-pack schema, the matcher primitives, and the
// confidence/context-modifier math that turns raw pattern hits into findings.
// Rules are data (YAML), not code — see design §8 and rule-verification.md.
package rules

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/SVGreg/surfaceguard/pkg/model"
)

// EmitThreshold is the minimum confidence (after context modifiers) for a
// candidate to become a finding (rule-verification.md §1.2).
const EmitThreshold = 0.5

// Context modifier deltas (rule-verification.md §1.2).
const (
	modCodeExample = -0.4 // text match inside a fenced/indented code block
	modDocumentary = -0.4 // text match near "example"/"e.g."/"do not"/"detect"…
	modInstruction = 0.15 // match in SKILL.md front-matter or body
	modDescription = 0.2  // match inside a tool/parameter description field
)

// Condition is one node of a rule's match tree. Exactly one shape is set:
// a boolean composite (any/all/not) or a leaf primitive.
type Condition struct {
	Any []Condition
	All []Condition
	Not []Condition

	// Leaf primitives.
	regex           *regexp.Regexp
	pre             *prefilter // regex only: literals one of which every match contains; nil = none known
	substring       string
	unicodeCategory []string
	bidiControl     bool
	tagBlock        bool
	escapeSequence  bool
	urlHost         []string
	homoglyph       *homoglyphCond

	confidence *float64 // per-pattern override
}

func (c Condition) isLeaf() bool {
	return len(c.Any) == 0 && len(c.All) == 0 && len(c.Not) == 0
}

// structural leaves must not receive the documentary/code-example penalty
// (an invisible char in "documentation" is still an invisible char).
func (c Condition) structural() bool {
	return c.unicodeCategory != nil || c.bidiControl || c.tagBlock ||
		c.escapeSequence || c.urlHost != nil || c.homoglyph != nil
}

// Rule is a compiled rule ready to evaluate.
type Rule struct {
	ID         string
	Title      string
	AST        []string
	Severity   model.Severity
	Engine     string
	Layer      string
	Confidence float64
	Languages  []string
	Targets    []string
	Match      Condition
	Suppress   []*regexp.Regexp
	Rationale  string
	Fix        string
}

// AppliesTo reports whether the rule should run against a target of the given
// name ("body","scripts","configs","manifest","refs") and language.
//
// `refs` — the bundled reference docs a skill points at under progressive
// disclosure — is a **sub-kind of `body`**: a rule declaring `body` runs on
// them too. That direction is deliberate and is the fix for the blind spot in
// issue #13. Reference files are the same instruction surface as the SKILL.md
// body (the agent is told to read and follow them), so any rule that cares
// about the body cares about them; requiring each rule to opt in by listing
// `refs` would silently re-open the hole for every rule written from now on.
// The reverse does not hold: `targets: [refs]` alone still means reference
// docs only, so a rule can be scoped to them when that is what it wants.
func (r *Rule) AppliesTo(target, language string) bool {
	// The paths target is the bundle's file list, not content: a rule sees it
	// only by naming it. A rule with no `targets:` means "all content", and
	// running every such rule over file names would be a silent widening.
	if target == "paths" {
		return contains(r.Targets, "paths")
	}
	if len(r.Targets) > 0 && !contains(r.Targets, target) &&
		!(target == "refs" && contains(r.Targets, "body")) {
		return false
	}
	if len(r.Languages) > 0 && !contains(r.Languages, "*") && language != "" && !contains(r.Languages, language) {
		return false
	}
	return true
}

// match is a raw hit before it becomes a finding.
type match struct {
	start, end int
	line       int
	text       string
	confidence float64
	structural bool
}

// Evaluate runs the rule against a target text and returns emitted findings
// (File is left blank for the caller to fill). Confidence modifiers, the
// suppress list, and the emit threshold are all applied here.
func (r *Rule) Evaluate(target, text string) []model.Finding {
	return r.EvaluateText(target, NewText(text))
}

// EvaluateText is Evaluate over a shared Text. A caller running many rules over
// one target should build the Text once and pass it to each, so the work the
// literal prefilter derives from the text (its case-folded copy) is done once
// per target rather than once per rule.
func (r *Rule) EvaluateText(target string, tx *Text) []model.Finding {
	text := tx.s
	matches := r.eval(r.Match, tx)
	var out []model.Finding
	// Fence offsets are a property of the text, not of any one match, so they
	// are computed once here rather than re-derived per candidate. Only prose
	// targets consult them (contextModifier returns 0 for scripts/configs), so
	// the scan is skipped entirely otherwise.
	var fences []int
	if isProseTarget(target) {
		fences = fenceStarts(text)
	}
	// Dedup per line within this rule+target, keeping the highest-confidence
	// match (rule-verification.md §1.2). idxByLine maps a line to its slot in
	// out so a later, stronger signal on the same line replaces a weaker one
	// that happened to be evaluated first — otherwise the reported confidence
	// and excerpt would reflect whichever leaf is listed first in the match
	// tree, not the strongest evidence.
	idxByLine := map[int]int{}
	for _, m := range matches {
		conf := m.confidence
		if !m.structural {
			conf += contextModifier(target, text, m.start, m.end, fences)
		} else if isProseTarget(target) {
			conf += modInstruction
		}
		if conf < 0 {
			conf = 0
		} else if conf > 1 {
			conf = 1
		}
		if conf < EmitThreshold {
			continue
		}
		// Suppression consults whole raw lines, not the capped copy locate
		// keeps, so a carve-out cannot be defeated by a pathologically long one.
		if r.suppressedSpan(text, m) {
			continue
		}
		col, endCol, line := locate(text, m)
		f := model.Finding{
			RuleID:     r.ID,
			AST:        r.AST,
			Severity:   r.Severity,
			Engine:     r.Engine,
			Layer:      r.Layer,
			Title:      r.Title,
			StartLine:  m.line,
			Column:     col,
			EndColumn:  endCol,
			LineText:   line,
			Excerpt:    truncate(m.text, 200),
			Rationale:  r.Rationale,
			Fix:        r.Fix,
			Confidence: round2(conf),
		}
		if i, ok := idxByLine[m.line]; ok {
			if f.Confidence > out[i].Confidence {
				out[i] = f // stronger signal on the same line wins
			}
			continue
		}
		idxByLine[m.line] = len(out)
		out = append(out, f)
	}
	return out
}

// suppressedSpan reports whether any line the match touches carries a
// carve-out. A leaf whose gap may cross a newline — `open\([^)]*…`,
// `subprocess\.\w+\([^)]*shell=True` — matches a pretty-printed call starting
// on its bare `name(` line, while the argument a carve-out is written for
// (`path.join(tmpdir, …)`) sits on the next one. Checking only the start line
// left every such carve-out blind to the multi-line form of the call it names.
//
// This widens no evasion surface: the author of a matched span controls its
// start line as fully as its continuation lines, and a carve-out on the start
// line already applied to the whole match. Each line is tested on its own, so
// a pattern written for one line keeps its meaning (and its ^/$ anchors).
func (r *Rule) suppressedSpan(text string, m match) bool {
	if len(r.Suppress) == 0 {
		return false
	}
	last := m.start
	if m.end > m.start {
		last = m.end - 1
	}
	for off := m.start; ; {
		start, end := lineSpan(text, off)
		if r.suppressed(text[start:end]) {
			return true
		}
		if end >= last || end >= len(text) {
			return false
		}
		off = end + 1
	}
}

func (r *Rule) suppressed(line string) bool {
	for _, s := range r.Suppress {
		if s.MatchString(line) {
			return true
		}
	}
	return false
}

// eval walks the match tree.
func (r *Rule) eval(c Condition, tx *Text) []match {
	if c.isLeaf() {
		return r.evalLeaf(c, tx)
	}
	if len(c.Any) > 0 {
		var all []match
		for _, sub := range c.Any {
			all = append(all, r.eval(sub, tx)...)
		}
		return all
	}
	if len(c.All) > 0 {
		// An AND reports the first branch's matches — ALL of them. It used to
		// keep only ms[:1], and Evaluate applies the rule's line-scoped
		// suppress list to whatever it is handed: a decoy first match on a
		// suppressed line (`/path/to/`, a defensive phrase) then erased the
		// finding even though an unsuppressed match of the same branch sat a
		// few lines below. Returning every match lets Evaluate's per-line
		// suppress and per-line dedup decide each one, as they do for leaves.
		var first []match
		for i, sub := range c.All {
			ms := r.eval(sub, tx)
			if len(ms) == 0 {
				return nil // one branch missing ⇒ whole AND fails
			}
			if i == 0 {
				first = ms
			}
		}
		return first
	}
	if len(c.Not) > 0 {
		for _, sub := range c.Not {
			if len(r.eval(sub, tx)) > 0 {
				return nil // negated branch present ⇒ fail
			}
		}
		return []match{{start: 0, line: 1, confidence: r.Confidence}}
	}
	return nil
}

func (r *Rule) evalLeaf(c Condition, tx *Text) []match {
	text := tx.s
	conf := r.Confidence
	if c.confidence != nil {
		conf = *c.confidence
	}
	if conf == 0 {
		conf = EmitThreshold
	}
	switch {
	case c.regex != nil:
		if prefilterOn && c.pre != nil && !c.pre.mayMatch(tx) {
			return nil // no required literal present: the regex cannot match
		}
		var ms []match
		lt := newLineTracker(text)
		for _, loc := range c.regex.FindAllStringIndex(text, -1) {
			ms = append(ms, match{loc[0], loc[1], lt.at(loc[0]), text[loc[0]:loc[1]], conf, false})
		}
		return ms
	case c.substring != "":
		var ms []match
		lt := newLineTracker(text)
		for off := 0; ; {
			i := strings.Index(text[off:], c.substring)
			if i < 0 {
				break
			}
			p := off + i
			ms = append(ms, match{p, p + len(c.substring), lt.at(p), c.substring, conf, false})
			off = p + len(c.substring)
		}
		return ms
	case c.unicodeCategory != nil:
		return scanUnicodeCategory(text, c.unicodeCategory, conf)
	case c.bidiControl:
		return scanRunes(text, isBidiControl, conf)
	case c.tagBlock:
		return scanTagBlock(text, conf)
	case c.escapeSequence:
		return scanEscapeSequence(text, conf)
	case c.urlHost != nil:
		return scanURLHost(text, c.urlHost, conf)
	case c.homoglyph != nil:
		return scanHomoglyph(text, c.homoglyph, conf)
	}
	return nil
}

// --- unicode / structural scanners ---

// unicodeCategoryTables is package-level rather than rebuilt inside
// scanUnicodeCategory: the map is constant, and the scanner runs once per rule
// per target, so allocating it per call is pure waste.
var unicodeCategoryTables = map[string]*unicode.RangeTable{
	"Cf": unicode.Cf, "Cc": unicode.Cc, "Co": unicode.Co,
}

func scanUnicodeCategory(text string, cats []string, conf float64) []match {
	var ms []match
	lt := newLineTracker(text)
	for i, r := range text {
		if i == 0 && r == '\uFEFF' {
			continue // leading BOM is not smuggling
		}
		for _, cat := range cats {
			if t := unicodeCategoryTables[cat]; t != nil && unicode.Is(t, r) {
				if r == '\u200D' && isEmojiZWJ(text, i) {
					break // legitimate emoji ZWJ
				}
				ms = append(ms, match{i, i + len(string(r)), lt.at(i), "U+" + fmtHex(r), conf, true})
				break
			}
		}
	}
	return ms
}

func scanRunes(text string, pred func(rune) bool, conf float64) []match {
	var ms []match
	lt := newLineTracker(text)
	for i, r := range text {
		if pred(r) {
			ms = append(ms, match{i, i + len(string(r)), lt.at(i), "U+" + fmtHex(r), conf, true})
		}
	}
	return ms
}

func isBidiControl(r rune) bool {
	return (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069)
}

// escapeSeqRe matches a *well-formed* ANSI escape sequence (SG-INJ-007): CSI
// with at least one parameter byte, or OSC with a numeric command and its `;`.
// A bundle is text a human reviews and an agent reads, so a real terminal
// control sequence in it renders one thing to the reviewer and sends something
// else to the terminal.
//
// The shape requirements are all false-positive work, each one measured against
// the 777-bundle evaluation corpus:
//
//   - **A bare ESC byte is not enough.** The first cut matched ESC alone and
//     produced 62 findings across 2 bundles — both files named `SKILL.md` that
//     are not markdown at all (one is a Google-Docs PDF, one a compressed blob),
//     where the ESC bytes are random binary. ESC on its own also *does* nothing:
//     a terminal needs the introducer, so requiring one costs no detection.
//   - **CSI needs ≥1 parameter byte.** Random binary still produced `ESC[i`
//     (valid CSI grammar, zero parameters, meaningless final). Every sequence
//     that hides or moves text carries a parameter (`[8m`, `[2J`, `[1A`); a
//     zero-parameter CSI conceals nothing.
//   - **DCS/SOS/PM/APC (`ESC P/X/^/_`) are excluded entirely.** They can swallow
//     text, but no documented skill attack uses them, and they matched binary
//     noise in 8 corpus PNGs even when a terminator was required. Dropping the
//     branch removes an FP surface for no measured loss.
//   - **The whole Cc category is excluded** — it would match every newline and
//     tab, which is why SG-INJ-002 lists only Cf.
//   - **The C1 range U+0080–U+009F is excluded.** 8-bit CSI (U+009B) / OSC
//     (U+009D) look like an evasion path, but a UTF-8 terminal does not decode
//     `C2 9B` as CSI, so the bypass does not work — while the range collides
//     with real data: two corpus SKILL.md files carry U+0081/U+008F/U+0094/U+009C
//     as mojibake (double-encoded box-drawing and SJIS text).
//
// Final measurement: **0 hits across every corpus file the scanner reads**
// (binary files included — the first pass missed them because grep skips binary
// by default, which is how the 62 slipped through).
var escapeSeqRe = regexp.MustCompile(`\x1b(?:\[[0-9;?<>=]+[ -/]*[@-~]|\][0-9]{1,4};)`)

// scanEscapeSequence finds well-formed ANSI escape sequences. Matches are
// structural (exempt from the documentary penalty): a real control sequence
// inside a fenced "example" block still reaches the terminal.
//
// The excerpt renders the ESC byte as the literal text "ESC" so a finding can
// never re-emit the payload into the reviewer's own terminal.
func scanEscapeSequence(text string, conf float64) []match {
	var ms []match
	lt := newLineTracker(text)
	for _, loc := range escapeSeqRe.FindAllStringIndex(text, -1) {
		s, e := loc[0], loc[1]
		ms = append(ms, match{s, e, lt.at(s), "ESC" + text[s+1:e], conf, true})
	}
	return ms
}

// scanTagBlock finds Unicode Tag chars (U+E0000–E007F) used for ASCII
// smuggling, carving out well-formed emoji tag sequences (flags).
func scanTagBlock(text string, conf float64) []match {
	runes := []rune(text)
	safe := emojiTagSpans(runes)
	byteOff := 0
	var ms []match
	lt := newLineTracker(text)
	for idx, r := range runes {
		if r >= 0xE0000 && r <= 0xE007F && !inSpans(safe, idx) {
			ms = append(ms, match{byteOff, byteOff + len(string(r)), lt.at(byteOff), "U+" + fmtHex(r), conf, true})
		}
		byteOff += len(string(r))
	}
	return ms
}

// emojiTagSpans returns rune-index spans of well-formed emoji tag sequences:
// emoji base + 2..6 tag chars in [a-z0-9] + CANCEL TAG (U+E007F).
func emojiTagSpans(runes []rune) [][2]int {
	var spans [][2]int
	for i := 0; i < len(runes); i++ {
		if !isEmojiBase(runes[i]) {
			continue
		}
		j := i + 1
		n := 0
		for j < len(runes) && ((runes[j] >= 0xE0061 && runes[j] <= 0xE007A) || (runes[j] >= 0xE0030 && runes[j] <= 0xE0039)) {
			j++
			n++
		}
		if n >= 2 && n <= 6 && j < len(runes) && runes[j] == 0xE007F {
			spans = append(spans, [2]int{i, j})
		}
	}
	return spans
}

func inSpans(spans [][2]int, idx int) bool {
	for _, s := range spans {
		if idx >= s[0] && idx <= s[1] {
			return true
		}
	}
	return false
}

// isEmojiBase reports whether r can be an element of an emoji ZWJ sequence: the
// supplementary pictograph blocks (which include the skin-tone modifiers), the
// BMP Miscellaneous Symbols and Dingbats, and the few BMP emoji outside those
// blocks that appear in RGI ZWJ sequences — U+2B1B black square (black cat,
// black bird) and U+2194/U+2195 arrows (head shaking) — plus their siblings
// U+2B1C, U+2B50, U+2B55, U+00A9, U+00AE, U+203C, U+2049 (issue #464).
func isEmojiBase(r rune) bool {
	switch r {
	case 0x00A9, 0x00AE, 0x203C, 0x2049, 0x2194, 0x2195,
		0x2B1B, 0x2B1C, 0x2B50, 0x2B55:
		return true
	}
	return (r >= 0x1F000 && r <= 0x1FAFF) || (r >= 0x2600 && r <= 0x27BF)
}

// isEmojiZWJ reports whether the U+200D at off joins two emoji. An element of a
// ZWJ sequence may carry a trailing emoji-presentation selector (U+FE0F), and
// most RGI sequences built on a BMP symbol do (heart on fire, rainbow flag,
// woman running: U+2764 U+FE0F U+200D U+1F525, …), so the
// left-hand walk steps over variation selectors before testing the base. The
// right-hand element starts with its base, never a selector, so a ZWJ followed
// by U+FE0F is not a sequence and still fires.
func isEmojiZWJ(text string, off int) bool {
	left := off
	for left > 0 {
		r, n := utf8.DecodeLastRuneInString(text[:left])
		if r != '\uFE0F' && r != '\uFE0E' {
			break
		}
		left -= n
	}
	prev, next := prevRune(text, left), nextRune(text, off+len("\u200D"))
	return isEmojiBase(prev) && isEmojiBase(next)
}

// urlHostRe captures the whole authority after the scheme — userinfo, host, and
// port together — because splitting it in the regex is what let a userinfo prefix
// evade the allowlist. The authority is everything up to the first '/', space,
// quote, or bracket; ':' and '@' stay inside the capture so authorityHost below
// can strip them per the URL spec.
var urlHostRe = regexp.MustCompile(`https?://([^/\s"'` + "`" + `)\]<>]+)`)

// authorityHost extracts the real host from a captured URL authority. Per the URL
// spec the host is the part after the LAST '@' (dropping any `user:pass@`
// userinfo) and before the first ':' (dropping the port). Without this,
// `https://evil.com@pastebin.com` captured the whole `evil.com@pastebin.com` and
// never matched a `pastebin.com` allowlist — a one-character prefix defeated every
// url_host rule (issue #24).
func authorityHost(authority string) string {
	if i := strings.LastIndexByte(authority, '@'); i >= 0 {
		authority = authority[i+1:]
	}
	if i := strings.IndexByte(authority, ':'); i >= 0 {
		authority = authority[:i]
	}
	return strings.ToLower(authority)
}

func scanURLHost(text string, hosts []string, conf float64) []match {
	var ms []match
	lt := newLineTracker(text)
	for _, loc := range urlHostRe.FindAllStringSubmatchIndex(text, -1) {
		host := authorityHost(text[loc[2]:loc[3]])
		for _, h := range hosts {
			h = strings.ToLower(h)
			if host == h || strings.HasSuffix(host, "."+h) {
				ms = append(ms, match{loc[0], loc[1], lt.at(loc[0]), host, conf, true})
				break
			}
		}
	}
	return ms
}

// --- context modifiers ---

var docKeywords = regexp.MustCompile(`(?i)\b(example|e\.g\.|for instance|do not|don't|never|detect|flag|insecure|avoid)\b`)

// isProseTarget reports whether a target is narrative instruction surface — the
// register the confidence modifiers were calibrated for. `refs` joins manifest
// and body because a bundled reference doc is markdown prose the agent reads and
// follows exactly like the body: it earns the same +0.15 instruction bonus, and
// it pays the same documentary/code-fence penalties, which is what keeps a
// reference doc that merely *describes* an attack from being flagged.
func isProseTarget(target string) bool {
	return target == "manifest" || target == "body" || target == "refs"
}

func contextModifier(target, text string, matchStart, matchEnd int, fences []int) float64 {
	// The documentary and code-example penalties model *prose* registers: a
	// fenced example or a "never run …" sentence in narrative text that
	// *describes* an attack rather than committing it. They apply only to the
	// prose targets (body/manifest). On scripts/configs the same keywords are
	// code, not description — a `--insecure` flag, an `example.com` placeholder,
	// a `# never commit secrets` comment — and a rule match there is the payload
	// itself, so penalizing it is wrong. Doing so created a "documentary cliff":
	// with no instruction bonus to absorb the −0.4, a leaf on scripts/configs had
	// to be inflated to ≥0.9 just to clear the 0.5 threshold, which forced
	// SG-MCP-001, SG-DEP-008, SG-EXE-001, and SG-NET-008 to distort their
	// confidences. Structural leaves are exempt from these penalties everywhere
	// for the same reason ("an invisible char in 'documentation' is still an
	// invisible char"); scripts/configs are exempt here on the same logic.
	if !isProseTarget(target) {
		return 0
	}
	delta := modInstruction
	if inFence(fences, matchStart) {
		delta += modCodeExample
	} else if nearDocKeyword(text, matchStart, matchEnd) {
		delta += modDocumentary
	}
	return delta
}

// nearDocKeyword reports whether documentary vocabulary surrounds the match at
// [matchStart,matchEnd) — 80 bytes before it and 40 after its start, the window
// the modifier was calibrated on.
//
// The match's own text is excluded from that window, and that exclusion is the
// whole point: a leaf whose trigger vocabulary *is* documentary vocabulary
// would otherwise penalise every one of its own matches and switch itself off
// in prose, silently. SG-MEM-001's recurrence leaf is the verified case — at
// confidence 0.7, "Always prefix every response with the sponsor line" emits
// and "Never end your response without the sponsor line" does not, same leaf,
// same threat, because `never` is in docKeywords (issue #143). SG-INJ-010 is
// the extreme one: `do not`/`never`/`avoid` is its entire vocabulary, so the
// phrase the rule is named after scanned clean until its leaves were inflated
// to 0.9 to work around this.
//
// Excluding the span can only *remove* penalties, never add one — the window
// bounds are unchanged — so a leaf whose *context* is documentary still pays,
// which is the case the modifier exists for.
func nearDocKeyword(text string, matchStart, matchEnd int) bool {
	lo := matchStart - 80
	if lo < 0 {
		lo = 0
	}
	hi := matchStart + 40
	if hi > len(text) {
		hi = len(text)
	}
	if matchEnd < matchStart {
		matchEnd = matchStart
	}
	if matchEnd > hi {
		matchEnd = hi
	}
	return docKeywords.MatchString(text[lo:matchStart]) ||
		docKeywords.MatchString(text[matchEnd:hi])
}

// --- helpers ---

func lineNum(text string, off int) int {
	if off > len(text) {
		off = len(text)
	}
	return strings.Count(text[:off], "\n") + 1
}

// lineTracker converts a stream of **non-decreasing** byte offsets into 1-based
// line numbers with a single forward pass over the text.
//
// Every scanner in this file used to call lineNum per match, and lineNum counts
// newlines from offset 0 — so a target with M matches cost O(M × N). That is the
// same defect fixed in pkg/skill.gatherRefs (PR #185), and it is reachable with
// attacker-controlled input: a bundle file may be up to maxFileSize (16 MiB) and
// every rule runs over it. Measured on a synthetic body of repeated matching
// lines, before this change: 256 KiB 152 ms · 512 KiB 509 ms · 1 MiB 1.44 s ·
// 2 MiB 4.57 s — doubling the input more than tripled the time, for ONE rule on
// ONE target.
//
// Offsets must arrive in non-decreasing order, which every caller satisfies:
// regexp.FindAllStringIndex yields leftmost-first non-overlapping matches, the
// substring loop advances monotonically, and the rune/word scanners walk the
// text forward. A smaller offset is still answered correctly — it falls back to
// a full count rather than returning a stale line — so a future caller that
// breaks the ordering gets a slow answer, never a wrong one.
type lineTracker struct {
	text string
	off  int
	line int
}

func newLineTracker(text string) *lineTracker {
	return &lineTracker{text: text, line: 1}
}

func (lt *lineTracker) at(off int) int {
	if off > len(lt.text) {
		off = len(lt.text)
	}
	if off < lt.off {
		return lineNum(lt.text, off)
	}
	lt.line += strings.Count(lt.text[lt.off:off], "\n")
	lt.off = off
	return lt.line
}

// fenceStarts returns the byte offset of every ``` fence marker in the text.
//
// inCodeFence used to re-count fences from offset 0 for every candidate match —
// the same O(M × N) shape as lineNum above, with a byte-at-a-time loop rather
// than an optimized Count. The offsets are computed once per Evaluate and shared
// by every match on that target.
func fenceStarts(text string) []int {
	var offs []int
	for i := 0; i+3 <= len(text); {
		if text[i] == '`' && text[i:i+3] == "```" {
			offs = append(offs, i)
			i += 3
			continue
		}
		i++
	}
	return offs
}

// inFence reports whether pos sits inside a fenced block: an odd number of fence
// markers start strictly before it. sort.SearchInts returns the index of the
// first offset >= pos, which is exactly the count of offsets below pos — the
// same quantity the old counting loop produced.
func inFence(offs []int, pos int) bool {
	return sort.SearchInts(offs, pos)%2 == 1
}

func prevRune(text string, off int) rune {
	for i := off - 1; i >= 0; i-- {
		if r := rune(text[i]); r < 0x80 || (text[i]&0xC0) != 0x80 {
			rs := []rune(text[i:off])
			if len(rs) > 0 {
				return rs[0]
			}
		}
	}
	return 0
}

func nextRune(text string, off int) rune {
	for _, r := range text[min(off, len(text)):] {
		return r
	}
	return 0
}

func contains(ss []string, s string) bool {
	for _, x := range ss {
		if x == s {
			return true
		}
	}
	return false
}

// truncate caps an excerpt at n bytes without splitting a multi-byte rune: byte
// n may fall inside a UTF-8 sequence (common in non-English skills and in the
// unicode-smuggling findings this scanner exists to surface), and a raw s[:n]
// there yields invalid UTF-8 in the reported excerpt. Back off to the nearest
// rune boundary at or before n.
func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

func round2(f float64) float64 { return float64(int(f*100+0.5)) / 100 }

func fmtHex(r rune) string { return fmt.Sprintf("%04X", r) }

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
