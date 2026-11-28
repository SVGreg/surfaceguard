package rules

import (
	"regexp/syntax"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"
)

// Literal prefilter (issue #429).
//
// Every regex leaf used to run over the whole target text, so a scan cost
// about 0.6 s per MB per rule — RE2 throughput on `(?i)` alternations with
// bounded windows — and a megabyte of padding pushed `guard` past the hook's
// timeout. Most leaves cannot match most text, and most of them say so in
// their own source: `(?i)ignore\s+…instructions` cannot match a text in which
// "ignore" (in any case) never appears.
//
// requiredLiterals derives, from the parsed regex, a set of literals at least
// one of which every match must contain. When none of them occurs in the text,
// the leaf provably has no match and the regex is not run. The derivation is
// conservative: any construct it does not understand yields "no constraint",
// and the leaf runs as before. So the prefilter can only skip work, never a
// finding — the findings of a scan are byte-identical with and without it.
//
// Case-insensitive literals are compared on case-folded text. Folding maps
// every rune to the smallest member of its unicode.SimpleFold orbit — the same
// equivalence RE2's (?i) uses — so `(?i)s` is still found in text holding only
// "ſ" (U+017F) and `(?i)k` in text holding only the Kelvin sign.

// maxPrefilterLits bounds an alternation's literal set. Past it the leaf runs
// unfiltered: a check that scans the text dozens of times is no longer cheap.
const maxPrefilterLits = 24

// prefilterOn exists for the equivalence tests, which evaluate every rule with
// and without the prefilter and require identical findings.
var prefilterOn = true

// prefilter is a leaf's set of required literals: a match contains at least
// one of them. exact literals are tested on the raw text, folded ones on the
// case-folded text.
type prefilter struct {
	exact  []string
	folded []string
}

// mayMatch reports whether the leaf's regex can possibly match tx. false is a
// proof that it cannot.
func (p *prefilter) mayMatch(tx *Text) bool {
	for _, l := range p.exact {
		if tx.has(l, false) {
			return true
		}
	}
	for _, l := range p.folded {
		if tx.has(l, true) {
			return true
		}
	}
	return false
}

// lit is one required literal; fold marks a case-insensitive one.
type lit struct {
	s    string
	fold bool
}

// compilePrefilter returns the prefilter for a regex source, or nil when the
// regex carries no usable literal requirement.
func compilePrefilter(src string) *prefilter {
	re, err := syntax.Parse(src, syntax.Perl)
	if err != nil {
		return nil
	}
	lits, ok := requiredLiterals(re)
	if !ok || len(lits) == 0 {
		return nil
	}
	p := &prefilter{}
	seen := map[lit]bool{}
	for _, l := range lits {
		if l.fold {
			l.s = foldString(l.s)
		}
		if seen[l] {
			continue
		}
		seen[l] = true
		if l.fold {
			p.folded = append(p.folded, l.s)
		} else {
			p.exact = append(p.exact, l.s)
		}
	}
	return p
}

// requiredLiterals returns a set of literals one of which every match of re
// contains, with ok=false when re carries no such requirement (it may match
// without any particular literal, or uses a construct this does not model).
func requiredLiterals(re *syntax.Regexp) (lits []lit, ok bool) {
	switch re.Op {
	case syntax.OpLiteral:
		if len(re.Rune) == 0 {
			return nil, false
		}
		for _, r := range re.Rune {
			// RE2 matches an invalid byte as U+FFFD, which no substring
			// test on the raw bytes would find.
			if r == utf8.RuneError {
				return nil, false
			}
		}
		return []lit{{string(re.Rune), re.Flags&syntax.FoldCase != 0}}, true
	case syntax.OpCapture:
		return requiredLiterals(re.Sub[0])
	case syntax.OpPlus:
		return requiredLiterals(re.Sub[0])
	case syntax.OpRepeat:
		if re.Min < 1 {
			return nil, false
		}
		return requiredLiterals(re.Sub[0])
	case syntax.OpConcat:
		// Every part of a concatenation is required, so any one part's set
		// will do; take the most selective.
		var best []lit
		found := false
		for _, sub := range re.Sub {
			l, ok := requiredLiterals(sub)
			if !ok {
				continue
			}
			if !found || better(l, best) {
				best, found = l, true
			}
		}
		return best, found
	case syntax.OpAlternate:
		// A match takes one branch, so every branch must be constrained and
		// the requirement is their union.
		var all []lit
		for _, sub := range re.Sub {
			l, ok := requiredLiterals(sub)
			if !ok {
				return nil, false
			}
			all = append(all, l...)
			if len(all) > maxPrefilterLits {
				return nil, false
			}
		}
		return all, len(all) > 0
	}
	return nil, false
}

// better reports whether literal set a is more selective than b: a longer
// shortest literal first (a two-byte literal occurs almost everywhere), then
// fewer alternatives (each one is another pass over the text).
func better(a, b []lit) bool {
	ma, mb := minLen(a), minLen(b)
	if ma != mb {
		return ma > mb
	}
	return len(a) < len(b)
}

func minLen(ls []lit) int {
	m := -1
	for _, l := range ls {
		if n := len(l.s); m < 0 || n < m {
			m = n
		}
	}
	return m
}

// Text is a scan target's text plus what the prefilter derives from it once
// and reuses across every rule: the case-folded copy, and whether each literal
// asked about so far occurs. Rules share many literals ("ignore", "curl",
// "token"), so the memo turns hundreds of passes over the text into a few
// dozen. A Text is safe for concurrent use.
type Text struct {
	s      string
	once   sync.Once
	folded string

	// pairs[fold] records every adjacent byte pair of the raw (0) or folded
	// (1) text, built in one pass on first use. A literal with a pair the
	// text lacks cannot occur in it, which settles most absent literals
	// without searching for them.
	pairOnce [2]sync.Once
	pairs    [2]*pairSet

	mu   sync.Mutex
	seen map[lit]bool
}

// pairSet is a 64 Ki-bit set of byte pairs.
type pairSet [1 << 16 / 64]uint64

func newPairSet(s string) *pairSet {
	p := &pairSet{}
	for i := 1; i < len(s); i++ {
		k := uint(s[i-1])<<8 | uint(s[i])
		p[k/64] |= 1 << (k % 64)
	}
	return p
}

// mayContain reports false only when some adjacent byte pair of l is absent.
func (p *pairSet) mayContain(l string) bool {
	for i := 1; i < len(l); i++ {
		k := uint(l[i-1])<<8 | uint(l[i])
		if p[k/64]&(1<<(k%64)) == 0 {
			return false
		}
	}
	return true
}

// NewText wraps a target text for repeated evaluation.
func NewText(s string) *Text { return &Text{s: s} }

// String returns the raw text.
func (t *Text) String() string { return t.s }

// has reports whether l occurs in the text (folded text for a fold literal).
func (t *Text) has(l string, fold bool) bool {
	k := lit{l, fold}
	t.mu.Lock()
	v, ok := t.seen[k]
	t.mu.Unlock()
	if ok {
		return v
	}
	hay, idx := t.s, 0
	if fold {
		hay, idx = t.foldedText(), 1
	}
	t.pairOnce[idx].Do(func() { t.pairs[idx] = newPairSet(hay) })
	v = t.pairs[idx].mayContain(l) && strings.Contains(hay, l)
	t.mu.Lock()
	if t.seen == nil {
		t.seen = map[lit]bool{}
	}
	t.seen[k] = v
	t.mu.Unlock()
	return v
}

func (t *Text) foldedText() string {
	t.once.Do(func() { t.folded = foldString(t.s) })
	return t.folded
}

// foldString maps every rune to the smallest member of its case-fold orbit.
// Invalid UTF-8 bytes are copied through unchanged; a literal never contains
// one (requiredLiterals refuses U+FFFD), so they can never complete a match.
func foldString(s string) string {
	ascii := true
	for i := 0; i < len(s); i++ {
		if s[i] >= utf8.RuneSelf {
			ascii = false
			break
		}
	}
	var b strings.Builder
	b.Grow(len(s))
	if ascii {
		for i := 0; i < len(s); i++ {
			b.WriteByte(asciiFold[s[i]])
		}
		return b.String()
	}
	for i := 0; i < len(s); {
		c := s[i]
		if c < utf8.RuneSelf {
			b.WriteByte(asciiFold[c])
			i++
			continue
		}
		r, n := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && n == 1 {
			b.WriteByte(c)
			i++
			continue
		}
		b.WriteRune(foldRune(r))
		i += n
	}
	return b.String()
}

// asciiFold is foldRune over the ASCII range. Every ASCII letter's orbit has
// its upper-case form as the minimum ('K' < 'k' < U+212A, 'S' < 's' < U+017F).
var asciiFold = func() (t [utf8.RuneSelf]byte) {
	for i := range t {
		t[i] = byte(foldRune(rune(i)))
	}
	return t
}()

func foldRune(r rune) rune {
	m := r
	for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
		if f < m {
			m = f
		}
	}
	return m
}
