package main

import (
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"testing"
)

func TestURIPrefix(t *testing.T) {
	root := t.TempDir()
	skill := filepath.Join(root, "skills", "foo")
	outside := t.TempDir()
	if err := os.MkdirAll(skill, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(skill, "SKILL.md"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	t.Chdir(root)
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for in, want := range map[string]string{
		"skills/foo":                        "skills/foo",
		"./skills/foo/":                     "skills/foo",
		"skills/foo/SKILL.md":               "skills/foo",
		filepath.Join(cwd, "skills", "foo"): "skills/foo",
		".":                                 "",
		"..":                                "",
		outside:                             "",
		"skills/missing":                    "",
	} {
		if got := uriPrefix(in); got != want {
			t.Errorf("uriPrefix(%q) = %q, want %q", in, got, want)
		}
	}
}

// Every URI must name a real file from the working directory, however the
// skill was named on the command line: that is what an alert links to.
func TestScanSARIFURIsResolveFromTheWorkingDirectory(t *testing.T) {
	// A copy, not the repository: "." there would scan the evaluation corpora.
	root := t.TempDir()
	if err := os.CopyFS(filepath.Join(root, "skills", "bad"), os.DirFS(filepath.Join("..", "..", "testdata", "malicious"))); err != nil {
		t.Fatal(err)
	}
	t.Chdir(root)
	for _, target := range []string{"skills/bad", "skills/bad/SKILL.md", "skills", "."} {
		out := filepath.Join(t.TempDir(), "out.sarif")
		cmd := scanCmd()
		cmd.SilenceUsage, cmd.SilenceErrors = true, true
		cmd.SetArgs([]string{target, "--format", "sarif", "--out", out, "--quiet"})
		_ = cmd.Execute() // verdict fail is expected
		data, err := os.ReadFile(out)
		if err != nil {
			t.Fatalf("%s: %v", target, err)
		}
		var log struct {
			Runs []struct {
				Results []struct {
					Locations []struct {
						PhysicalLocation struct {
							ArtifactLocation struct{ URI string }
						}
					}
				}
			}
		}
		if err := json.Unmarshal(data, &log); err != nil {
			t.Fatalf("%s: %v", target, err)
		}
		n := 0
		for _, r := range log.Runs[0].Results {
			for _, l := range r.Locations {
				p, err := url.PathUnescape(l.PhysicalLocation.ArtifactLocation.URI)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := os.Stat(p); err != nil {
					t.Errorf("scan %s: %q does not resolve from the working directory", target, p)
				}
				n++
			}
		}
		if n == 0 {
			t.Errorf("scan %s: no located results, so nothing was checked", target)
		}
	}
}
