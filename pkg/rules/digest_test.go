package rules

import (
	"reflect"
	"strings"
	"testing"
	"testing/fstest"
)

// One changed pack byte must move the digest even when `version:` does not.
func TestPackDigestMovesWithAnyByte(t *testing.T) {
	pack := func(name, body string) string {
		return digestPacks(fstest.MapFS{"packs/" + name: {Data: []byte(body)}})
	}
	base := pack("a.yaml", "version: 1.0.0\nregex: abc\n")
	if base != pack("a.yaml", "version: 1.0.0\nregex: abc\n") {
		t.Fatal("digest is not stable")
	}
	if base == pack("a.yaml", "version: 1.0.0\nregex: abd\n") {
		t.Error("a changed pack byte left the digest unchanged")
	}
	if base == pack("b.yaml", "version: 1.0.0\nregex: abc\n") {
		t.Error("a renamed pack left the digest unchanged")
	}
	if BuiltinDigest() != digestPacks(builtinFS) || BuiltinDigest() == base {
		t.Error("BuiltinDigest does not describe the embedded packs")
	}
}

const digestPack = `
apiVersion: surfaceguard.svgreg.net/rulepack.v1
name: d
rules:
  - id: X-1
    severity: high
    confidence: 0.9
    targets: [scripts]
    match:
      any:
        - regex: 'abc'
          confidence: 0.7
        - homoglyph_ratio: { min_count: 1 }
    suppress: ['zzz']
  - id: CTX-1
    kind: context
    scope: file
    paths: ['^vendor/']
    effect: { max_severity: low }
`

func digestOf(t *testing.T, src string) string {
	t.Helper()
	p, err := LoadPack([]byte(src))
	if err != nil {
		t.Fatalf("LoadPack: %v", err)
	}
	return Digest(p.Rules, p.Contexts)
}

// Same rule count, different content: the old key could not tell these apart.
func TestDigestSeparatesRuleContent(t *testing.T) {
	base := digestOf(t, digestPack)
	if base != digestOf(t, digestPack) {
		t.Fatal("digest differs between two compilations of the same pack")
	}
	for _, edit := range [][2]string{
		{"'abc'", "'abd'"},
		{"severity: high", "severity: low"},
		{"confidence: 0.7", "confidence: 0.6"},
		{"min_count: 1", "min_count: 2"},
		{"'zzz'", "'zzy'"},
		{"[scripts]", "[body]"},
		{"'^vendor/'", "'^lib/'"},
		{"max_severity: low", "max_severity: medium"},
		{"max_severity: low", "max_severity: low, except_rules: [SG-EVA-005]"},
	} {
		if digestOf(t, strings.Replace(digestPack, edit[0], edit[1], 1)) == base {
			t.Errorf("changing %s to %s left the digest unchanged", edit[0], edit[1])
		}
	}
}

// A field added to one of these types without a matching line in digest.go
// would bring the stale-cache bug back silently. Update both together.
func TestDigestCoversEveryField(t *testing.T) {
	for _, c := range []struct {
		v    any
		want int
	}{{Rule{}, 13}, {Condition{}, 13}, {ContextRule{}, 11}, {homoglyphCond{}, 2}} {
		if got := reflect.TypeOf(c.v).NumField(); got != c.want {
			t.Errorf("%T has %d fields, digest.go was written for %d: cover the new field, then update this count", c.v, got, c.want)
		}
	}
}
