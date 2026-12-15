package rules

import "testing"

// TestEmojiZWJCarveOut pins the SG-INJ-002 emoji-ZWJ carve-out (issue #464).
// Sequences are spelled as escapes so no invisible character sits in source.
func TestEmojiZWJCarveOut(t *testing.T) {
	cases := []struct {
		name string
		text string
		want int // U+200D findings
	}{
		// legitimate RGI ZWJ sequences: clean
		{"family, no selector", "\U0001F468‍\U0001F469‍\U0001F467", 0},
		{"heart on fire", "❤️‍\U0001F525", 0},
		{"rainbow flag", "\U0001F3F3️‍\U0001F308", 0},
		{"kiss, selector mid-sequence", "\U0001F469‍❤️‍\U0001F48B‍\U0001F468", 0},
		{"black cat", "\U0001F408‍⬛", 0},
		{"black bird", "\U0001F426‍⬛", 0},
		{"head shaking", "\U0001F642‍↔️", 0},
		{"woman running, skin tone", "\U0001F3C3\U0001F3FD‍♀️", 0},
		{"eye in speech bubble", "\U0001F441️‍\U0001F5E8️", 0},
		{"in prose", "Status: ❤️‍\U0001F525 shipped", 0},

		// smuggling shapes: still fire
		{"between letters", "a‍b", 1},
		{"selector then letter", "❤️‍b", 1},
		{"letter then emoji", "a‍\U0001F525", 1},
		{"bare selector before ZWJ", "️‍\U0001F525", 1},
		{"selector after ZWJ", "❤‍️\U0001F525", 1},
		{"leading", "‍\U0001F525", 1},
		{"trailing after selector", "❤️‍", 1},
		{"doubled", "❤️‍‍\U0001F525", 2},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := 0
			for _, m := range scanUnicodeCategory(c.text, []string{"Cf"}, 1) {
				if m.text == "U+200D" {
					got++
				}
			}
			if got != c.want {
				t.Errorf("%q: %d U+200D findings, want %d", c.text, got, c.want)
			}
		})
	}
}
