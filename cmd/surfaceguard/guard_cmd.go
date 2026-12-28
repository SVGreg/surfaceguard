package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/SVGreg/surfaceguard/pkg/guard"
	"github.com/SVGreg/surfaceguard/pkg/policy"
	"github.com/SVGreg/surfaceguard/pkg/report"
	"github.com/spf13/cobra"
)

// guardTimeoutEnv sets guard's time limit when --timeout is not given. The Claude
// Code hook uses it to fit the limit inside its own wait: a binary too old to
// know the variable ignores it, where an unknown flag would be a usage error,
// which the hook's default on_error lets through.
const guardTimeoutEnv = "SURFACEGUARD_GUARD_TIMEOUT"

func guardCmd() *cobra.Command {
	var policyPath, format, cacheDir, gateMode string
	var noScan, noColor bool
	var timeout time.Duration

	cmd := &cobra.Command{
		Use:   "guard <path>",
		Short: "Decide whether a skill may be loaded: allow, warn, or deny",
		Long: `Answer one question about a skill — may it enter the model's context? —
by verifying whichever signatures it carries, scanning it, and applying policy,
then reporting a single decision.

This is 'scan' and 'verify' collapsed into the answer a caller actually needs.
An agent loop, a PreToolUse hook, or an install wrapper can act on the outcome
without re-deriving one from a report.

DECISION:
  allow   nothing policy gates on
  warn    proceed, but a human should look — a warn verdict, or a missing
          attestation under a policy that only warns about it
  deny    do not load — the scan verdict failed, or verification did

PROVENANCE OUTRANKS THE VERDICT: a signature that does not match its content,
does not verify, or comes from a revoked key denies whatever the scan found.

MODE (--mode load|install): install mode is stricter, never laxer. It turns a
provenance warning into a denial — at install a human is present, the fix is
cheap, and nothing is mid-session — and prints the capability surface the skill
declares, so whoever approves it sees what they are admitting. Whatever load
denies, install denies too.

CACHING (--cache-dir): decisions are keyed by the bundle's content hash, the
policy, the mode, whether scanning was skipped, and the rules and build that
decided, so one changed byte, one changed setting or an upgrade is a miss. Off unless asked for.

TIME LIMIT (--timeout, default 15s): a skill that cannot be checked in time is
denied, never waved through, so padding a skill with bulk does not get it past the
gate. 0 means no limit. The answer is not cached. To admit a large skill you
trust, run guard once with --timeout 0 and the --policy and --cache-dir your
gate uses: the full decision is cached and served until a byte changes.
$SURFACEGUARD_GUARD_TIMEOUT sets the limit when the flag is absent.

EXIT CODES: 0 allow or warn · 1 deny · 3 usage error · 4 internal error.`,
		Example: `  surfaceguard guard ./my-skill
  surfaceguard guard ./my-skill --format json
  surfaceguard guard ./my-skill --policy .surfaceguard.yaml --cache-dir ~/.cache/surfaceguard
  surfaceguard guard ./downloaded-skill --mode install   # before adding it to a machine`,
		Args: bundlePathArg,
		RunE: func(cmd *cobra.Command, args []string) error {
			if format != "text" && format != "json" {
				return fail(3, "unknown --format %q\n  valid formats: text, json", format)
			}
			pol, err := policy.Load(policyPath)
			if err != nil {
				return fail(3, "cannot use policy %q: %v\n  expected a valid .surfaceguard.yaml file.", policyPath, err)
			}

			switch gateMode {
			case string(guard.ModeLoad), string(guard.ModeInstall):
			default:
				return fail(3, "unknown --mode %q\n  valid modes: load, install", gateMode)
			}

			if env := os.Getenv(guardTimeoutEnv); env != "" && !cmd.Flags().Changed("timeout") {
				if timeout, err = time.ParseDuration(env); err != nil {
					return fail(3, "cannot use $%s %q\n  expected a duration such as 15s or 2m.", guardTimeoutEnv, env)
				}
			}
			if timeout < 0 {
				return fail(3, "the time limit cannot be negative (got %s); use 0 for no limit", timeout)
			}

			opt := guard.Options{Policy: pol, SkipScan: noScan, Mode: guard.Mode(gateMode), Timeout: timeout}
			if policyPath != "" {
				opt.PolicyDir = filepath.Dir(policyPath)
			}
			if cacheDir != "" {
				// An explicit "-" means "the user cache dir", so a caller can
				// opt into caching without naming a path.
				dir := cacheDir
				if dir == "-" {
					dir = ""
				}
				c, err := guard.NewFileCache(dir)
				if err != nil {
					return fail(3, "%v", err)
				}
				opt.Cache = c
			}

			d, err := guard.Guard(args[0], opt)
			if err != nil {
				return fail(3, "%v", err)
			}

			if format == "json" {
				enc := json.NewEncoder(os.Stdout)
				enc.SetIndent("", "  ")
				if err := enc.Encode(d); err != nil {
					return fail(4, "%v", err)
				}
			} else {
				printDecision(cmd.OutOrStdout(), d, noColor || report.ColorDisabled(os.Stdout))
			}

			// Deny is exit 1, the same code a failing scan already uses — a
			// gate and a scan disagreeing about what "1" means would be worse
			// than either choice. warn shares 0 with allow so a warning does
			// not break a pipeline that has not opted into strictness.
			if d.Outcome == guard.Deny {
				return exitErr{code: 1, msg: "denied: " + d.Reason}
			}
			return nil
		},
	}
	f := cmd.Flags()
	f.StringVar(&policyPath, "policy", "", "policy file (.surfaceguard.yaml) with thresholds and the trust roster")
	f.StringVar(&format, "format", "text", "output format: text | json")
	f.StringVar(&gateMode, "mode", string(guard.ModeLoad), "gate mode: load | install (install is stricter about provenance)")
	f.StringVar(&cacheDir, "cache-dir", "", "cache decisions in this directory (\"-\" for the user cache dir)")
	f.DurationVar(&timeout, "timeout", guard.DefaultTimeout, "deny when the check takes longer than this (0 for no limit)")
	f.BoolVar(&noScan, "no-scan", false, "decide on provenance alone, without scanning")
	f.BoolVar(&noColor, "no-color", false, "disable ANSI color in output")
	return cmd
}

// printDecision renders a decision for a human. The outcome and the reason come
// first because they are what a reader acts on; everything else is evidence.
func printDecision(w io.Writer, d *guard.Decision, noColor bool) {
	c := func(s string) string {
		if noColor {
			return ""
		}
		return s
	}
	const (
		red    = "\033[31m"
		yellow = "\033[33m"
		green  = "\033[32m"
		gray   = "\033[90m"
		reset  = "\033[0m"
	)
	col := green
	switch d.Outcome {
	case guard.Deny:
		col = red
	case guard.Warn:
		col = yellow
	}

	// The reason is tool-generated text (verdict names, numbers), so it is
	// printed plainly. Everything below that originates in a scanned bundle
	// goes through report.Sanitize, which escapes terminal control characters
	// without wrapping readable text in quotes.
	fmt.Fprintf(w, "%s%s%s  %s\n", c(col), d.Outcome, c(reset), d.Reason)

	if d.TimedOut {
		// Nothing below was established, and "signature: none" would be a claim.
		return
	}

	if d.Scanned {
		fmt.Fprintf(w, "  scan: %s  risk %d/100 (%s)  %s\n",
			d.Verdict, d.RiskScore, d.RiskTier, countsSummary(d))
	} else {
		fmt.Fprintf(w, "  scan: %sskipped%s\n", c(gray), c(reset))
	}

	switch {
	case !d.Signature.Present:
		fmt.Fprintf(w, "  signature: %snone%s\n", c(gray), c(reset))
	case d.Signature.Trusted:
		fmt.Fprintf(w, "  signature: %s, valid, %strusted%s%s\n",
			d.Signature.Format, c(green), c(reset), publisherSuffix(d))
	case d.Signature.Valid:
		fmt.Fprintf(w, "  signature: %s, valid, %snot trusted%s%s\n",
			d.Signature.Format, c(yellow), c(reset), publisherSuffix(d))
	default:
		fmt.Fprintf(w, "  signature: %s, %sdoes not verify%s\n", d.Signature.Format, c(red), c(reset))
	}

	// A decision is not a report. The malicious fixture produces 65 gating
	// findings; printing all of them buries the decision the reader came for,
	// and `scan` already exists for the full picture.
	const maxShown = 5
	for i, f := range d.Findings {
		if i == maxShown {
			fmt.Fprintf(w, "  %s… and %d more — run `surfaceguard scan` for the full report%s\n",
				c(gray), len(d.Findings)-maxShown, c(reset))
			break
		}
		fmt.Fprintf(w, "  %s  %s  %s\n", f.RuleID, f.Severity, report.Sanitize(f.Title))
	}
	// Install mode discloses the surface being admitted. Printed here and not
	// at load because a load-time gate runs unattended — nobody is reading it —
	// while an install is a human decision.
	if d.Mode == guard.ModeInstall {
		tools := "none declared"
		if len(d.Capabilities.AllowedTools) > 0 {
			tools = report.Sanitize(strings.Join(d.Capabilities.AllowedTools, ", "))
		}
		fmt.Fprintf(w, "  admits: tools [%s]\n", tools)
		if n := len(d.Capabilities.ExternalRefs); n > 0 {
			shown := d.Capabilities.ExternalRefs
			suffix := ""
			if n > 3 {
				shown, suffix = shown[:3], fmt.Sprintf(" (+%d more)", n-3)
			}
			fmt.Fprintf(w, "          reaches %s%s\n", report.Sanitize(strings.Join(shown, ", ")), suffix)
		}
	}
	if d.CacheHit {
		fmt.Fprintf(w, "  %s(from cache)%s\n", c(gray), c(reset))
	}
}

func publisherSuffix(d *guard.Decision) string {
	if d.Signature.Publisher == "" {
		return ""
	}
	return " — " + report.Sanitize(d.Signature.Publisher)
}

func countsSummary(d *guard.Decision) string {
	return fmt.Sprintf("[crit %d, high %d, med %d, low %d, info %d]",
		d.Counts.Critical, d.Counts.High, d.Counts.Medium, d.Counts.Low, d.Counts.Info)
}
