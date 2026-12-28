package main

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/SVGreg/surfaceguard/pkg/guard"
	"github.com/SVGreg/surfaceguard/pkg/model"
)

// TestGuardCmdFormatValidation: an unknown format is a usage error, caught
// before any work, exactly as scan's --format is.
func TestGuardCmdFormatValidation(t *testing.T) {
	cmd := guardCmd()
	cmd.SetArgs([]string{"--format", "yaml", "../../testdata/benign"})
	cmd.SetOut(os.Stderr)
	err := cmd.Execute()
	if err == nil {
		t.Fatal("unknown format accepted")
	}
	var ee exitErr
	if !errors.As(err, &ee) || ee.code != 3 {
		t.Errorf("error = %v, want exitErr code 3", err)
	}
}

// TestPrintDecisionTruncatesFindings: a decision is not a report. The malicious
// fixture produces dozens of gating findings, and burying the outcome under all
// of them defeats the purpose of having a decision at all.
func TestPrintDecisionTruncatesFindings(t *testing.T) {
	d := &guard.Decision{
		Outcome: guard.Deny,
		Reason:  "scan verdict: fail",
		Scanned: true,
		Verdict: model.Fail,
	}
	for i := 0; i < 12; i++ {
		d.Findings = append(d.Findings, model.Finding{
			RuleID: "SG-TEST-001", Severity: model.SevHigh, Title: "finding",
		})
	}

	out := capture(func(w io.Writer) { printDecision(w, d, true) })
	if strings.Count(out, "SG-TEST-001") > 5 {
		t.Errorf("printed more than five findings:\n%s", out)
	}
	if !strings.Contains(out, "and 7 more") {
		t.Errorf("no summary line for the remaining findings:\n%s", out)
	}
	if !strings.Contains(out, "surfaceguard scan") {
		t.Error("the truncation line should point at the command that shows everything")
	}
}

// TestPrintDecisionEscapesBundleText: finding titles come from rule packs, and
// an external --rulepack is attacker-controlled. A title carrying terminal
// escapes must not reach the terminal raw — it could forge the decision line
// printed directly above it.
func TestPrintDecisionEscapesBundleText(t *testing.T) {
	d := &guard.Decision{
		Outcome: guard.Warn,
		Reason:  "scan verdict: warn",
		Scanned: true,
		Findings: []model.Finding{{
			RuleID:   "SG-EVIL-001",
			Severity: model.SevMedium,
			Title:    "safe\x1b[2K\x1b[1;32mallow  nothing to see\x1b[0m",
		}},
		Signature: guard.SignatureState{
			Present: true, Valid: true, Trusted: true, Format: "sgmt-1",
			Publisher: "pub\x1b[31mlisher",
		},
	}
	out := capture(func(w io.Writer) { printDecision(w, d, true) })
	if strings.Contains(out, "\x1b[") {
		t.Errorf("raw escape sequence reached the terminal:\n%q", out)
	}
}

// TestDecisionJSONIsComplete: the human output truncates, the machine output
// must not — a consumer parsing JSON wants every finding that drove the call.
func TestDecisionJSONIsComplete(t *testing.T) {
	d := &guard.Decision{Outcome: guard.Deny, Reason: "x", Scanned: true}
	for i := 0; i < 12; i++ {
		d.Findings = append(d.Findings, model.Finding{RuleID: "SG-TEST-001", Severity: model.SevHigh})
	}
	data, err := json.Marshal(d)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var back guard.Decision
	if err := json.Unmarshal(data, &back); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(back.Findings) != 12 {
		t.Errorf("JSON carried %d findings, want all 12", len(back.Findings))
	}
	if back.Outcome != guard.Deny {
		t.Errorf("outcome did not survive the round trip: %s", back.Outcome)
	}
}

// TestGuardCmdRejectedBundleExitsDeny (#396): the exit-code contract for a
// bundle the loader refuses — deny (1), which the hook already blocks on —
// while a path that does not exist stays a usage error (3).
func TestGuardCmdRejectedBundleExitsDeny(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(dir+"/SKILL.md", []byte("---\nname: x\ndescription: y\n---\nbody\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc/hostname", dir+"/link"); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	for _, c := range []struct {
		path string
		code int
	}{{dir, 1}, {dir + "/missing", 3}} {
		cmd := guardCmd()
		cmd.SetArgs([]string{"--format", "json", c.path})
		cmd.SetOut(io.Discard)
		var ee exitErr
		if err := cmd.Execute(); !errors.As(err, &ee) || ee.code != c.code {
			t.Errorf("guard %s: error = %v, want exitErr code %d", c.path, err, c.code)
		}
	}
}

// TestGuardCmdTimeLimit: running out of time is a deny (exit 1). An exit 3 would
// reach the load-gate hook as an error, which it allows by default (#429).
func TestGuardCmdTimeLimit(t *testing.T) {
	for _, tc := range []struct {
		name, env string
		args      []string
		code      int
	}{
		{"flag runs out", "", []string{"--timeout", "1ns"}, 1},
		{"env runs out", "1ns", nil, 1},
		{"flag beats env", "1ns", []string{"--timeout", "1m"}, 0},
		{"zero is no limit", "", []string{"--timeout", "0"}, 0},
		{"flag beats a bad env", "soon", []string{"--timeout", "1m"}, 0},
		{"bad env", "soon", nil, 3},
		{"negative flag", "", []string{"--timeout", "-1s"}, 3},
		{"negative env", "-1s", nil, 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(guardTimeoutEnv, tc.env)
			cmd := guardCmd()
			cmd.SilenceErrors, cmd.SilenceUsage = true, true
			cmd.SetOut(io.Discard)
			cmd.SetArgs(append([]string{"../../testdata/benign"}, tc.args...))
			err := cmd.Execute()
			code := 0
			var ee exitErr
			if errors.As(err, &ee) {
				code = ee.code
			} else if err != nil {
				t.Fatal(err)
			}
			if code != tc.code {
				t.Errorf("exit %d (%v), want %d", code, err, tc.code)
			}
		})
	}
}

// TestPrintDecisionTimedOut: nothing was established about the skill, so the text
// must not say its signature is absent or its scan was skipped.
func TestPrintDecisionTimedOut(t *testing.T) {
	var sb strings.Builder
	printDecision(&sb, &guard.Decision{Outcome: guard.Deny, Reason: "too slow", TimedOut: true}, true)
	if got := sb.String(); got != "deny  too slow\n" {
		t.Errorf("got %q", got)
	}
}
