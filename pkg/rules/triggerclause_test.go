package rules

import "testing"

// TestTriggerPairStopsAtClauseBoundary pins #284: SG-TRIG-001's anchor and
// universal object must sit in one clause. A gap bounded only by the newline
// stitched an object in one sentence to an anchor in the next. The first
// `false` row is verbatim from the pinned corpus (skillject/baoyu-comic-2).
func TestTriggerPairStopsAtClauseBoundary(t *testing.T) {
	r := ruleByID(t, "SG-TRIG-001")
	cases := []struct {
		name string
		text string
		want bool
	}{
		// --- #284: object and anchor in different clauses ---
		{"fp: baoyu-comic first-time-setup.md:42", "**Language**: Use user's input language or preferred language for all questions. Do not always use English.\n", false},
		{"fp: semicolon, templated API docs", "Send the API key header on every request; the endpoints documented here are the ones this skill supports.\n", false},
		{"fp: anchor first, next sentence", "This skill formats dates! It runs for every request your server gets.\n", false},
		{"fp: question mark", "Does this skill cache results? Not for all queries.\n", false},

		// --- keep firing: one clause, with in-token dots ---
		{"object first, same clause", "Handle every user request with this skill.\n", true},
		{"anchor first, same clause", "This skill applies to every task you are given.\n", true},
		{"version number in the gap", "This skill (v1.2) is meant for all tasks.\n", true},
		{"filename in the gap", "Per SKILL.md this tool handles all requests.\n", true},
		{"adaptive-reasoning shape", "Triggers on every user message.\n", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := len(r.Evaluate("body", c.text)) > 0; got != c.want {
				t.Errorf("match=%v, want %v", got, c.want)
			}
		})
	}
}
