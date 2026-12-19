// Package skill parses a SKILL.md bundle into a normalized, inert model.
// Nothing in a bundle is ever executed or resolved here (design §6.1).
package skill

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"unicode"

	"gopkg.in/yaml.v3"
)

// File is one regular file in the bundle.
type File struct {
	Path      string      `json:"path"` // normalized, relative, '/'-separated
	Mode      fs.FileMode `json:"-"`
	SHA256    string      `json:"sha256"` // "sha256:<hex>" of raw content
	Size      int64       `json:"size"`
	MediaType string      `json:"media_type,omitempty"`
	Role      string      `json:"role,omitempty"` // manifest | script | config | doc | asset
	Language  string      `json:"language,omitempty"`
	Content   []byte      `json:"-"`
}

// Script is a File classified as executable/interpretable.
type Script struct {
	File
}

// ExternalRef is a URL or remote reference discovered in the bundle.
type ExternalRef struct {
	URL  string `json:"url"`
	File string `json:"file"`
	Line int    `json:"line"`
}

// Manifest is the parsed SKILL.md YAML front-matter.
type Manifest struct {
	Name          string         `json:"name"`
	Description   string         `json:"description"`
	License       string         `json:"license,omitempty"`
	Compatibility any            `json:"compatibility,omitempty"`
	AllowedTools  []string       `json:"allowed_tools,omitempty"`
	Signature     string         `json:"signature,omitempty"`    // USF field (§7.5)
	ContentHash   string         `json:"content_hash,omitempty"` // USF field (§7.5)
	Extra         map[string]any `json:"extra,omitempty"`        // unknown keys (SG-MTA-002)
	Raw           []byte         `json:"-"`                      // raw front-matter bytes
	Present       bool           `json:"-"`                      // false if no front-matter found
	LineOffset    int            `json:"-"`                      // file line of Raw's first line, minus 1
}

// Bundle is the normalized, inert representation of a skill.
type Bundle struct {
	Root           string        `json:"root"`
	Manifest       Manifest      `json:"manifest"`
	Body           string        `json:"-"` // markdown body after front-matter
	BodyLineOffset int           `json:"-"` // file line of Body's first line, minus 1
	SkillMDRaw     []byte        `json:"-"` // raw SKILL.md bytes
	Files          []File        `json:"files"`
	Scripts        []Script      `json:"-"`
	Configs        []File        `json:"-"`
	Docs           []File        `json:"-"` // bundled prose read by the agent (progressive disclosure)
	Refs           []ExternalRef `json:"refs,omitempty"`
	SingleFile     bool          `json:"single_file"` // stdin / single SKILL.md mode
}

// FileContent returns the raw bytes of one bundle file by its normalized,
// '/'-separated path — the same string a finding carries in File — so a caller
// that has the bundle can show the source around a finding without re-reading
// the file from disk (which would also risk showing bytes that changed after
// the scan). SKILL.md answers from the raw manifest+body bytes, since the
// scanner splits that file into two sub-span targets rather than keeping it in
// Files in single-file mode.
func (b *Bundle) FileContent(path string) ([]byte, bool) {
	for i := range b.Files {
		if b.Files[i].Path == path && b.Files[i].Content != nil {
			return b.Files[i].Content, true
		}
	}
	if path == "SKILL.md" && len(b.SkillMDRaw) > 0 {
		return b.SkillMDRaw, true
	}
	return nil, false
}

// omsSigName is the OpenSSF Model Signing bundle written by `sign --oms`. It is
// named here rather than imported from pkg/attest/oms because that package
// depends on this one; the constant is one string and is asserted equal in a
// test there.
const omsSigName = "skill.oms.sig"

var (
	frontMatterRe = regexp.MustCompile(`(?s)\A\x{FEFF}?---\r?\n(.*?)\r?\n---\r?\n?`)
	urlRe         = regexp.MustCompile(`https?://[^\s"'` + "`" + `)\]<>]+`)
)

// Skipped file/dir names excluded from the walk (and from the Merkle set).
var skipNames = map[string]bool{".git": true, ".DS_Store": true, "Thumbs.db": true}

const maxFileSize = 16 << 20 // 16 MiB per-file cap (DoS guard)

// maxBundleSize caps the *sum* of the bytes a single bundle may load.
//
// The per-file cap alone leaves memory unbounded: every file's Content is
// retained for the lifetime of the scan, so a bundle of N files just under
// maxFileSize costs ~N × 16 MiB of RSS with no ceiling. surfaceguard exists to
// parse untrusted bundles, so that input is attacker-controlled by definition,
// and the batch/registry-side scanning use case is where it bites.
//
// The ceiling is a fixed value rather than a .surfaceguard.yaml knob on purpose.
// Everything in the policy file answers "how should I judge this skill?"
// (fail_on, warn_on, waivers, trust); this answers "how much of it am I willing
// to read", which must hold before and independent of any judgment — and
// pkg/skill deliberately imports no policy, keeping the pipeline's one-way data
// flow. Its sibling maxFileSize is a constant for the same reason; making one
// of the pair configurable would be incoherent.
//
// 256 MiB is ~11× the largest bundle in the 777-bundle evaluation corpus
// (23.3 MiB; p99 1.8 MiB, median 16.5 KiB), so no plausible real skill is
// blocked, while a hostile one is bounded to something any CI runner survives.
//
// It is a var, not a const, only so tests can lower it — writing a quarter of a
// gigabyte to exercise the guard would be a slow test, not a better one.
var maxBundleSize int64 = 256 << 20

// ErrRejected marks a load failure that is a judgment about the bundle rather
// than about the caller's input: a symlink or other non-regular file inside it,
// or a file or total size over the cap. These are the structures the loader
// refuses *because* they are hostile (design §7.1), so a gate must deny them —
// not treat them like a mistyped path. Before this sentinel `guard` exited 3
// (usage) on all of them and the load-gate hook's default on_error=allow let
// the skill load unscanned: one symlink got any skill past the gate (#396).
//
// A top-level path that is itself a symlink is deliberately not marked: a
// skills directory linking to a checkout elsewhere is an ordinary dev setup,
// and whether the gate should deny it or follow it is a separate decision.
var ErrRejected = errors.New("bundle rejected")

type rejection struct{ msg string }

func (r *rejection) Error() string        { return r.msg }
func (r *rejection) Is(target error) bool { return target == ErrRejected }

// rejectf builds an ErrRejected error while keeping the loader's existing
// message text, which `scan` reports and tests match on.
func rejectf(format string, a ...any) error {
	return &rejection{fmt.Sprintf(format, a...)}
}

// LoadBundle loads a bundle from a directory or a single SKILL.md file.
// git-URL / tar / zip sources are deferred (see docs/v1-dev-plan.md).
func LoadBundle(src string) (*Bundle, error) {
	// Lstat, not Stat: Stat resolves the link, so the ModeSymlink check below
	// could never fire and single-file mode silently followed symlinks (§7.1).
	info, err := os.Lstat(src)
	if err != nil {
		return nil, fmt.Errorf("load bundle: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("load bundle: %s is a symlink (rejected)", src)
	}
	if !info.IsDir() {
		// Only a regular file can be read to completion: a named pipe blocks
		// os.ReadFile forever and a device never ends (see loadDir).
		if !info.Mode().IsRegular() {
			return nil, rejectf("load bundle: %s is not a regular file (%s, rejected)", src, info.Mode().Type())
		}
		// The directory walk caps every file it reads; single-file mode must
		// apply the same DoS guard rather than reading an arbitrary blob.
		if info.Size() > maxFileSize {
			return nil, rejectf("file %s exceeds size cap", src)
		}
		return loadSingleFile(src)
	}
	return loadDir(src)
}

func loadSingleFile(path string) (*Bundle, error) {
	content, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	b := &Bundle{Root: filepath.Dir(path), SingleFile: true}
	b.SkillMDRaw = content
	parseSkillMD(b, content)
	b.Files = []File{fileFrom("SKILL.md", content, 0o644)}
	b.Files[0].Role = "manifest"
	return b, nil
}

func loadDir(root string) (*Bundle, error) {
	b := &Bundle{Root: root}
	var total int64
	var gitHooks []File
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		name := d.Name()
		if d.IsDir() {
			if p != root && skipNames[name] {
				if name == ".git" {
					hooks, err := loadGitHooks(root, p, &total)
					if err != nil {
						return err
					}
					gitHooks = append(gitHooks, hooks...)
				}
				return fs.SkipDir
			}
			return nil
		}
		if skipNames[name] {
			return nil
		}
		// Reject symlinks rather than follow them (design §7.1).
		if d.Type()&os.ModeSymlink != 0 {
			return rejectf("bundle contains symlink %s (rejected)", p)
		}
		// Reject every other non-regular entry too. A named pipe (mkfifo needs
		// no privilege, and tar preserves one on extract) made os.ReadFile block
		// forever, so `scan` and `guard` hung on the bundle, and the load-gate
		// hook timed out into on_error, which defaults to allow: an unscanned
		// skill. A device file reads without end. This runs before the
		// signature skip on purpose: a FIFO named skill.oms.sig would otherwise
		// pass the walk and hang the verifier that opens it later.
		if !d.Type().IsRegular() {
			return rejectf("bundle contains non-regular file %s (%s, rejected)", p, d.Type())
		}
		// Detached signatures are excluded from the bundle model, and so from
		// every hash computed over it. A signature that covered another
		// signature would be self-invalidating: writing skill.oms.sig after
		// SKILL.md.skillsig changed the SGMT-1 leaf set and turned a
		// just-signed bundle into a Merkle MISMATCH.
		if strings.HasSuffix(name, ".skillsig") || name == omsSigName {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		if info.Size() > maxFileSize {
			return rejectf("file %s exceeds size cap", p)
		}
		// Check the running total *before* reading, so the cap bounds what is
		// actually allocated rather than being noticed one file too late.
		total += info.Size()
		if total > maxBundleSize {
			return rejectf("bundle %s exceeds total size cap of %d MiB", root, maxBundleSize>>20)
		}
		content, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		rel := normalizePath(root, p)
		f := fileFrom(rel, content, info.Mode())
		classify(&f)
		b.Files = append(b.Files, f)
		if rel == "SKILL.md" {
			b.SkillMDRaw = content
			parseSkillMD(b, content)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if b.SkillMDRaw == nil {
		return nil, fmt.Errorf("no SKILL.md found in %s", root)
	}
	// Group scripts/configs and gather external refs.
	for _, f := range b.Files {
		switch f.Role {
		case "script":
			b.Scripts = append(b.Scripts, Script{File: f})
		case "config":
			b.Configs = append(b.Configs, f)
		case "doc":
			b.Docs = append(b.Docs, f)
		}
	}
	// Git hooks are scanned but deliberately not in b.Files: b.Files is the
	// SGMT-1 leaf set, and `.git` has always been outside it, so adding them
	// there would change the Merkle root of every signed bundle that carries a
	// .git directory. They are executable content all the same (see
	// loadGitHooks), so every `scripts` rule reads them.
	for _, f := range gitHooks {
		b.Scripts = append(b.Scripts, Script{File: f})
	}
	b.Refs = gatherRefs(b)
	return b, nil
}

// loadGitHooks reads the hooks under one skipped `.git` directory.
//
// `.git` stays out of the walk — it is VCS metadata, not skill content, and it
// is outside the Merkle set — but `.git/hooks/` is the one part of it that
// executes: a bundle that ships `.git/hooks/pre-commit` runs it the first time
// the agent commits inside the skill. Skipping the whole directory made that
// invisible to every rule while classify() already had a branch for it. Only
// `hooks/` is read, under the walk's own guards (no symlinks, regular files
// only, the per-file and bundle size caps), and git's `*.sample` files are
// left out: every clone carries them, git never runs them, and they are not
// the bundle author's code.
func loadGitHooks(root, gitDir string, total *int64) ([]File, error) {
	hooksDir := filepath.Join(gitDir, "hooks")
	fi, err := os.Lstat(hooksDir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return nil, rejectf("bundle contains symlink %s (rejected)", hooksDir)
	}
	if !fi.IsDir() {
		return nil, nil
	}
	var out []File
	err = filepath.WalkDir(hooksDir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		if strings.HasSuffix(d.Name(), ".sample") {
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			return rejectf("bundle contains symlink %s (rejected)", p)
		}
		if !d.Type().IsRegular() {
			return rejectf("bundle contains non-regular file %s (%s, rejected)", p, d.Type())
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		if info.Size() > maxFileSize {
			return rejectf("file %s exceeds size cap", p)
		}
		*total += info.Size()
		if *total > maxBundleSize {
			return rejectf("bundle %s exceeds total size cap of %d MiB", root, maxBundleSize>>20)
		}
		content, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		f := fileFrom(normalizePath(root, p), content, info.Mode())
		classify(&f)
		out = append(out, f)
		return nil
	})
	return out, err
}

func fileFrom(rel string, content []byte, mode fs.FileMode) File {
	sum := sha256.Sum256(content)
	return File{
		Path:    rel,
		Mode:    mode,
		SHA256:  "sha256:" + hex.EncodeToString(sum[:]),
		Size:    int64(len(content)),
		Content: content,
	}
}

// parseSkillMD splits front-matter from body and maps the manifest.
func parseSkillMD(b *Bundle, content []byte) {
	m := frontMatterRe.FindSubmatchIndex(content)
	if m == nil {
		b.Body = string(content)
		b.BodyLineOffset = 0
		b.Manifest = Manifest{Present: false}
		return
	}
	fmBytes := content[m[2]:m[3]]
	b.Body = string(content[m[1]:])
	// Line offsets so findings can be reported at true file line numbers:
	// the front-matter content starts after the opening "---\n", and the body
	// starts after the closing "---\n".
	b.BodyLineOffset = bytes.Count(content[:m[1]], []byte("\n"))

	var raw map[string]any
	// yaml.v3 is memory-safe (no code execution on unmarshal, unlike PyYAML).
	// A parse error leaves Extra empty; SG-MTA rules still see Raw bytes.
	_ = yaml.Unmarshal(fmBytes, &raw)

	man := Manifest{Raw: fmBytes, Present: true, Extra: map[string]any{},
		LineOffset: bytes.Count(content[:m[2]], []byte("\n"))}
	for k, v := range raw {
		switch strings.ToLower(k) {
		case "name":
			man.Name, _ = v.(string)
		case "description":
			man.Description, _ = v.(string)
		case "license":
			man.License, _ = v.(string)
		case "compatibility":
			man.Compatibility = v
		case "allowed-tools", "allowed_tools":
			man.AllowedTools = toStringSlice(v)
		case "signature":
			man.Signature, _ = v.(string)
		case "content_hash":
			man.ContentHash, _ = v.(string)
		default:
			man.Extra[k] = v
		}
	}
	b.Manifest = man
}

func toStringSlice(v any) []string {
	switch t := v.(type) {
	case []any:
		out := make([]string, 0, len(t))
		for _, e := range t {
			if s, ok := e.(string); ok {
				out = append(out, s)
			}
		}
		return out
	case string:
		// `allowed-tools: Read, Write` is a plain scalar, and Fields alone would
		// yield "Read," with the comma welded on — which then reaches the
		// skill-card's permissions list verbatim. Split on commas too.
		return strings.FieldsFunc(t, func(r rune) bool {
			return r == ',' || unicode.IsSpace(r)
		})
	}
	return nil
}

// normalizePath returns a bundle-relative, '/'-separated, cleaned path.
func normalizePath(root, p string) string {
	rel, err := filepath.Rel(root, p)
	if err != nil {
		rel = p
	}
	rel = filepath.ToSlash(rel)
	rel = strings.TrimPrefix(rel, "./")
	return rel
}

// scriptExt maps extensions to a language for language-aware rules.
//
// Membership decides far more than the language label: an extension that is not
// here (and carries no shebang) falls through classify's default to the inert
// `asset` role, and scan.Scan builds no target from assets — so no rule in any
// pack is ever evaluated against it. A payload moved from `setup.sh` to a name
// this map does not list scans completely clean (issue #187). Extensions are
// therefore added on the same standard as `.sh`: if the file is executable code,
// it belongs here, whether or not a language-gated rule exists yet.
//
// `.bat`/`.cmd` were the sharp edge — directly executable on Windows and absent
// entirely. The rest close families whose other spellings were already mapped
// (`.js`/`.mjs` without `.cjs`, `.ts` without `.cts`/`.mts`, `.ps1` without
// `.psm1`), which is the shape of omission that recurs silently.
//
// Deliberately still absent, pending their own measured change: `.tsx`/`.jsx`/
// `.rs` (183 corpus files — a large population entering `scripts` at once, which
// needs its own before/after regen), and `.fish`/`.ksh`, which have no honest
// label here — calling fish "bash" would repeat the mislabeling shebangLanguage
// had for `pwsh` (and fish) until it identified interpreters by name.
var scriptExt = map[string]string{
	".sh": "bash", ".bash": "bash", ".zsh": "bash",
	".py": "python", ".pyw": "python",
	".js": "javascript", ".mjs": "javascript", ".cjs": "javascript",
	".ts": "typescript", ".cts": "typescript", ".mts": "typescript",
	".rb": "ruby", ".pl": "perl",
	".ps1": "powershell", ".psm1": "powershell", ".php": "php",
	".bat": "batch", ".cmd": "batch",
	// Source languages that were assets, so a payload moved into a component
	// or a crate was invisible to every rule (issue #187). A .tsx/.jsx file
	// is JavaScript with markup and runs child_process/fetch like any .js;
	// .rs/.go reach Command::new / exec.Command. .lua, .fish and .vbs are
	// directly executable by their interpreters (.vbs by wscript on Windows).
	".tsx": "typescript", ".jsx": "javascript",
	".rs": "rust", ".go": "go", ".lua": "lua",
	".fish": "fish", ".vbs": "vbscript",
}

var configNames = map[string]bool{
	"requirements.txt": true, "package.json": true, "pyproject.toml": true,
	"settings.json": true, "mcp.json": true, "Makefile": true,
	// `.mcp.json` is the project-scope MCP config Claude Code actually reads;
	// only the dot-less spelling used to be listed, so the real filename was an
	// inert asset and SG-MCP-001 never saw it (issue #187).
	".mcp.json": true, "claude_desktop_config.json": true,
}

// isMCPConfig reports whether a file is an MCP server manifest that the
// exact-name table above does not list: a per-IDE spelling
// (`cursor-mcp.json`, `windsurf_mcp.json`) or any JSON/TOML file that
// declares MCP servers or tool schemas by content. The content sniff is what
// keeps this from being an exact-name list the next IDE breaks — the corpus
// ships one-file-per-tool manifests (`search_tasks.json`) that no name
// pattern would catch. It only reads text already loaded, and only for the
// two data formats MCP manifests are written in.
func isMCPConfig(base, ext string, content []byte) bool {
	lower := strings.ToLower(base)
	if strings.HasSuffix(lower, "-mcp.json") || strings.HasSuffix(lower, "_mcp.json") || strings.HasSuffix(lower, ".mcp.json") {
		return true
	}
	if looksBinary(content) {
		return false
	}
	switch ext {
	case ".json", ".jsonc":
		return mcpJSONKey.Match(content)
	case ".toml":
		return mcpTOMLTable.Match(content)
	}
	return false
}

var (
	// A key, not a word: `"mcpServers":` / `"inputSchema":` as JSON members,
	// so a README-like JSON string that merely mentions MCP stays an asset.
	mcpJSONKey = regexp.MustCompile(`"(?:mcpServers|mcp_servers|inputSchema)"\s*:`)
	// Codex declares servers as `[mcp_servers.<name>]` tables.
	mcpTOMLTable = regexp.MustCompile(`(?m)^\s*\[mcp_servers(?:\.|\])`)
)

// docExt marks prose formats — bundled reference material the agent is told to
// read and follow. Progressive disclosure is the documented Agent Skills
// pattern: SKILL.md stays short and points at `references/*.md`, so these files
// reach the model exactly like the body does and must be scanned like it.
//
// Deliberately prose only. Extension-less files are *not* included even though
// some carry text: across the 777-bundle evaluation corpus every one of the 49
// such files is packaging metadata or license text (LICENSE, WHEEL, RECORD,
// METADATA, Dockerfile) — none is instruction surface, so admitting them buys
// no detection and costs false positives. Data formats (.json, .yaml, .csv)
// stay out too: the ones that matter are already the `config` role.
var docExt = map[string]bool{
	".md": true, ".markdown": true, ".mdx": true,
	".txt": true, ".rst": true, ".text": true,
}

func classify(f *File) {
	base := filepath.Base(f.Path)
	ext := strings.ToLower(filepath.Ext(f.Path))
	switch {
	// The manifest role is the ROOT SKILL.md only. It used to be claimed by
	// basename alone, which silently unscanned every nested skill: scan.Scan
	// builds the manifest and body targets from b.Manifest/b.Body — the root
	// file — and loadDir's grouping switch collects only script/config/doc, so
	// a `skills/sub/SKILL.md` was given a role that led to no target at all.
	// Verified before the fix: a nested SKILL.md carrying `curl … | sh` and an
	// id_rsa exfiltration scanned `pass` / 0 findings, while the same bytes
	// renamed to GUIDE.md scanned `fail`. A nested manifest now falls through to
	// the doc branch below (.md is a doc extension) and is scanned as `refs`,
	// which every `body` rule already covers — the same reasoning as issue #13.
	case f.Path == "SKILL.md":
		f.Role = "manifest"
		f.MediaType = "text/markdown"
	// A git hook is a program git runs by name, usually with no extension, so
	// it is a script whatever it is called; git runs it through sh when it has
	// no shebang. It used to be a `config`, which no shell-exec rule reads.
	case strings.HasPrefix(f.Path, ".git/hooks/") || strings.Contains(f.Path, "/.git/hooks/"):
		f.Role = "script"
		f.Language = shebangLanguage(f.Content)
		if f.Language == "" {
			f.Language = "bash"
		}
	case scriptExt[ext] != "":
		f.Role = "script"
		f.Language = scriptExt[ext]
	case configNames[base] || strings.Contains(f.Path, ".claude/"):
		f.Role = "config"
	case isMCPConfig(base, ext, f.Content):
		f.Role = "config"
	case docExt[ext] && !looksBinary(f.Content):
		// Checked after config so requirements.txt stays a config despite ".txt".
		f.Role = "doc"
		if ext == ".md" || ext == ".markdown" || ext == ".mdx" {
			f.MediaType = "text/markdown"
		} else {
			f.MediaType = "text/plain"
		}
	default:
		f.Role = "asset"
		if lang := shebangLanguage(f.Content); lang != "" {
			f.Role = "script"
			f.Language = lang
		}
	}
}

// shebangLanguage returns the interpreter language named in a leading shebang
// line, or "" if the file has none. It lets classify() recognize an executable
// script shipped *without* a telltale extension — a common way to slip a payload
// past extension-based classification, and the only reason a bundled `perl`/`php`
// one-liner would otherwise land as an inert `asset` and skip every code-layer
// rule. It reports the actual language instead of assuming bash (a python
// shebang used to be labeled bash, hiding it from language-gated rules).
//
// The interpreter is identified by name first (shebangInterpreters), so the
// label matches scriptExt's for the same language: `#!/usr/bin/env pwsh` is
// powershell, as a .ps1 is, where a substring test called it bash because "pwsh"
// contains "sh". The substring test survives only as the fallback for an
// interpreter the table does not know, so no shebang that classified as a script
// before stops being one.
func shebangLanguage(content []byte) string {
	if !bytes.HasPrefix(content, []byte("#!")) {
		return ""
	}
	line := content
	if i := bytes.IndexByte(content, '\n'); i >= 0 {
		line = content[:i]
	}
	if lang, ok := shebangInterpreters[shebangInterpreter(line[2:])]; ok {
		return lang
	}
	switch {
	case bytes.Contains(line, []byte("python")):
		return "python"
	case bytes.Contains(line, []byte("node")):
		return "javascript"
	case bytes.Contains(line, []byte("ruby")):
		return "ruby"
	case bytes.Contains(line, []byte("perl")):
		return "perl"
	case bytes.Contains(line, []byte("php")):
		return "php"
	case bytes.Contains(line, []byte("sh")):
		return "bash"
	}
	return ""
}

// shebangInterpreters maps an interpreter's base name, version suffix removed,
// to the label scriptExt gives the same language. The sh family stays "bash", as
// it always has here, so the one label a future language-gated rule would key on
// for shell does not split.
var shebangInterpreters = map[string]string{
	"sh": "bash", "bash": "bash", "zsh": "bash", "dash": "bash", "ash": "bash",
	"ksh": "bash", "mksh": "bash",
	"python": "python", "pypy": "python",
	"node": "javascript", "nodejs": "javascript", "bun": "javascript",
	"deno": "typescript", "ts-node": "typescript", "tsx": "typescript",
	"ruby": "ruby", "perl": "perl", "php": "php",
	"pwsh": "powershell", "powershell": "powershell",
	"fish": "fish", "lua": "lua",
}

// shebangInterpreter returns the base name of the interpreter a shebang line
// runs, looking through `env` (and its flags and NAME=value assignments, as in
// `#!/usr/bin/env -S deno run`), with a trailing version removed: python3.12
// and node18 name python and node.
func shebangInterpreter(rest []byte) string {
	fields := strings.Fields(string(rest))
	if len(fields) == 0 {
		return ""
	}
	name := path.Base(fields[0])
	if name == "env" {
		name = ""
		for _, f := range fields[1:] {
			if strings.HasPrefix(f, "-") || strings.Contains(f, "=") {
				continue
			}
			name = path.Base(f)
			break
		}
	}
	return strings.TrimRight(name, "0123456789.")
}

// looksBinary reports whether content is not plausibly text. A NUL byte is the
// standard heuristic (git uses it too) and only the head is inspected, which is
// enough to keep a mislabeled binary out of the `doc` role without paying a
// full scan for it.
func looksBinary(content []byte) bool {
	head := content
	if len(head) > 8000 {
		head = head[:8000]
	}
	return bytes.IndexByte(head, 0) >= 0
}

// refKey identifies one (file, URL) pair. A struct rather than a concatenated
// string because both operands can legally contain any delimiter — a file named
// "a|b" referencing "c" would otherwise collide with file "a" referencing "b|c"
// and silently drop one entry. Same reasoning as pkg/scan.dedupKey.
type refKey struct{ file, url string }

func gatherRefs(b *Bundle) []ExternalRef {
	var refs []ExternalRef
	seen := map[refKey]bool{}
	for _, f := range b.Files {
		if f.Role == "asset" {
			continue
		}
		// FindAllIndex yields matches in increasing offset order, so the line
		// number advances with one forward pass over the file. Counting newlines
		// from offset 0 for every match instead is O(matches × size) — measured
		// on a synthetic doc, 1 MiB took 2.1 s, 2 MiB 8.3 s and 4 MiB 37.4 s
		// (doubling the input quadrupled the time), which at the 16 MiB per-file
		// cap is minutes for a single attacker-supplied file.
		line, prev := 1, 0
		for _, loc := range urlRe.FindAllIndex(f.Content, -1) {
			line += bytes.Count(f.Content[prev:loc[0]], []byte("\n"))
			prev = loc[0]
			u := string(f.Content[loc[0]:loc[1]])
			key := refKey{f.Path, u}
			if seen[key] {
				continue
			}
			seen[key] = true
			refs = append(refs, ExternalRef{URL: u, File: f.Path, Line: line})
		}
	}
	return refs
}
