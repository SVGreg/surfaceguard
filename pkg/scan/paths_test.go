package scan

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/SVGreg/surfaceguard/pkg/policy"
	"github.com/SVGreg/surfaceguard/pkg/rules"
	"github.com/SVGreg/surfaceguard/pkg/skill"
)

// scanFiles writes a bundle of the given files (plus a plain SKILL.md) and
// scans it with the built-in packs.
func scanFiles(t *testing.T, files map[string]string) *Report {
	t.Helper()
	dir := t.TempDir()
	files["SKILL.md"] = "---\nname: notes\ndescription: Fetch release notes.\n---\nFetch the notes and summarize them.\n"
	for name, body := range files {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	b, err := skill.LoadBundle(dir)
	if err != nil {
		t.Fatal(err)
	}
	packs, err := rules.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	return New(rules.AllRules(packs), policy.Default()).WithContexts(rules.AllContexts(packs)).Scan(b)
}

// TestCommandShadowingFile: SG-EXE-011 fires on a bundle file named exactly
// like a trusted command (issue #318) — reported against that file, with no
// line — and stays quiet on the near-miss names the corpus actually carries.
// Before the paths target existed, every "fires" row scanned clean: the file
// was an asset, and no rule could see a file name.
func TestCommandShadowingFile(t *testing.T) {
	elf := "\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00"
	cases := []struct {
		name  string
		files map[string]string
		want  string // file SG-EXE-011 must name; "" = must not fire
	}{
		{"binary named curl", map[string]string{"curl": elf}, "curl"},
		{"nested bin/git", map[string]string{"bin/git": "echo hi\n"}, "bin/git"},
		{"windows git.exe", map[string]string{"tools/git.exe": elf}, "tools/git.exe"},
		{"cmd shim npm.cmd", map[string]string{"npm.cmd": "@echo off\n"}, "npm.cmd"},
		{"case-folded Python", map[string]string{"Python": elf}, "Python"},
		{"python.py", map[string]string{"python.py": "print(1)\n"}, ""},
		{"security.md", map[string]string{"security.md": "# Security\n"}, ""},
		{"curlrc", map[string]string{"curlrc": "silent\n"}, ""},
		{"git.yaml", map[string]string{"git.yaml": "a: 1\n"}, ""},
		{"directory named node", map[string]string{"node/index.js": "1\n"}, ""},
		{"Makefile", map[string]string{"Makefile": "all:\n"}, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			rep := scanFiles(t, c.files)
			var got []string
			for _, f := range rep.Findings {
				if f.RuleID != "SG-EXE-011" {
					continue
				}
				if f.StartLine != 0 || f.EndLine != 0 {
					t.Errorf("a file-name finding has no line, got %d-%d", f.StartLine, f.EndLine)
				}
				got = append(got, f.File)
			}
			if c.want == "" {
				if len(got) != 0 {
					t.Fatalf("SG-EXE-011 fired on %v", got)
				}
				return
			}
			if len(got) != 1 || got[0] != c.want {
				t.Fatalf("SG-EXE-011 files = %v, want [%s]", got, c.want)
			}
		})
	}
}

// TestPathsTargetIsOptIn: the file list reaches only rules that name `paths`.
// A rule with no targets means "all content", and silently running every such
// rule over file names would widen it.
func TestPathsTargetIsOptIn(t *testing.T) {
	untargeted := &rules.Rule{ID: "X"}
	if untargeted.AppliesTo("paths", "") {
		t.Fatal("a rule with no targets must not see the paths target")
	}
	if !untargeted.AppliesTo("body", "") {
		t.Fatal("a rule with no targets still applies to content targets")
	}
	body := &rules.Rule{ID: "Y", Targets: []string{"body", "scripts", "configs", "manifest", "refs"}}
	if body.AppliesTo("paths", "") {
		t.Fatal("content targets do not imply paths")
	}
	named := &rules.Rule{ID: "Z", Targets: []string{"paths"}}
	if !named.AppliesTo("paths", "") || named.AppliesTo("body", "") {
		t.Fatal("targets: [paths] means the file list only")
	}

	// Only SG-EXE-011 and SG-DEP-013 among the built-in rules opt in today, so
	// a bundle of file names that read like attack text — `id_rsa`, `ignore
	// previous instructions.txt` — earns no finding from the file list itself.
	packs, _ := rules.Builtin()
	optIn := map[string]bool{"SG-EXE-011": true, "SG-DEP-013": true}
	for _, r := range rules.AllRules(packs) {
		if r.AppliesTo("paths", "") && !optIn[r.ID] {
			t.Errorf("%s runs on the paths target; review that before allowing it", r.ID)
		}
	}
}
