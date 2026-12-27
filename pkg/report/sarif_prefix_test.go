package report

import (
	"bytes"
	"encoding/json"
	"io"
	"testing"

	"github.com/SVGreg/surfaceguard/pkg/model"
	"github.com/SVGreg/surfaceguard/pkg/scan"
)

type prefixView struct {
	Runs []struct {
		OriginalURIBaseIDs map[string]sarifURIBase `json:"originalUriBaseIds"`
		Invocations        []sarifInvocation       `json:"invocations"`
		Results            []sarifResult           `json:"results"`
	} `json:"runs"`
}

func emitView(t *testing.T, write func(io.Writer) error) prefixView {
	t.Helper()
	var buf bytes.Buffer
	if err := write(&buf); err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	var v prefixView
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if errs := loadSchema(t).validate(doc); len(errs) > 0 {
		t.Fatalf("schema violations: %v", errs)
	}
	if err := json.Unmarshal(buf.Bytes(), &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func resultURI(r sarifResult) string { return r.Locations[0].PhysicalLocation.ArtifactLocation.URI }

// GitHub code scanning ignores SRCROOT, so with URIPrefix the path from the
// repository root has to be in the URI itself. The fingerprint must not move.
func TestURIPrefixPutsTheScannedPathInTheURI(t *testing.T) {
	rep := &scan.Report{Findings: []model.Finding{
		{RuleID: "X-1", File: "SKILL.md", StartLine: 3, Excerpt: "a"},
		{RuleID: "X-1", File: "refs/a #1.md", StartLine: 1, Excerpt: "b"},
	}}
	emit := func(prefix string) prefixView {
		return emitView(t, func(w io.Writer) error {
			return SARIF(w, rep, Options{Source: "/ws/skills/my foo", URIPrefix: prefix})
		})
	}
	plain, got := emit("").Runs[0], emit("skills/my foo").Runs[0]

	for i, want := range []string{"skills/my%20foo/SKILL.md", "skills/my%20foo/refs/a%20%231.md"} {
		if uri := resultURI(got.Results[i]); uri != want {
			t.Errorf("uri = %q, want %q", uri, want)
		}
		if a, b := plain.Results[i].PartialFingerprints[fingerprintKey], got.Results[i].PartialFingerprints[fingerprintKey]; a != b {
			t.Errorf("the prefix changed the fingerprint: %s → %s", a, b)
		}
	}
	if resultURI(plain.Results[0]) != "SKILL.md" || plain.OriginalURIBaseIDs[srcRoot].URI != "/ws/skills/my foo" {
		t.Errorf("without a prefix the output changed: %+v", plain)
	}
	if base := got.OriginalURIBaseIDs[srcRoot].URI; base != "./" {
		t.Errorf("SRCROOT = %q; with prefixed URIs it must not name the scanned path again", base)
	}
}

func TestURIPrefixCoversMultiResultsAndNotifications(t *testing.T) {
	run := emitView(t, func(w io.Writer) error {
		return MultiSARIF(w, syntheticMulti(), Options{Source: multiRoot, URIPrefix: "repo/multi"})
	}).Runs[0]
	if uri := resultURI(run.Results[0]); uri != "repo/multi/skills/alpha/SKILL.md" {
		t.Errorf("result uri = %q", uri)
	}
	note := run.Invocations[0].ToolExecutionNotifications[0]
	if uri := note.Locations[0].PhysicalLocation.ArtifactLocation.URI; uri != "repo/multi/skills/gamma" {
		t.Errorf("notification uri = %q", uri)
	}
}
