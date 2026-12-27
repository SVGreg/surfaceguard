package rules

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"hash"
	"io/fs"
	"math"
	"regexp"
	"sort"
	"sync"
)

// BuiltinDigest identifies the embedded rule packs by their bytes. A cached
// decision must carry it: the same bundle under the same policy can verdict
// differently once a rule is added, and before this a skill cached by an older
// binary kept its old answer after an upgrade. The bytes are hashed rather than
// the packs' `version:` fields, because a forgotten bump must not leave a stale
// answer in place.
var BuiltinDigest = sync.OnceValue(func() string { return digestPacks(builtinFS) })

func digestPacks(fsys fs.FS) string {
	d := digester{sha256.New()}
	entries, err := fs.Glob(fsys, "packs/*.yaml")
	if err != nil {
		d.str(err.Error())
	}
	sort.Strings(entries)
	d.num(len(entries))
	for _, e := range entries {
		data, err := fs.ReadFile(fsys, e)
		if err != nil {
			d.str(err.Error())
		}
		d.str(e)
		d.str(string(data))
	}
	return d.sum()
}

// Digest identifies a compiled rule set by content, for a caller that supplies
// its own. It covers every field that can change a finding, in order; a new
// field on Rule, Condition or ContextRule must be added here
// (TestDigestCoversEveryField fails until it is).
func Digest(rs []*Rule, cs []*ContextRule) string {
	d := digester{sha256.New()}
	d.num(len(rs))
	for _, r := range rs {
		d.rule(r)
	}
	d.num(len(cs))
	for _, c := range cs {
		d.context(c)
	}
	return d.sum()
}

// digester writes length-prefixed values, so adjacent fields cannot run
// together and hash alike.
type digester struct{ h hash.Hash }

func (d digester) sum() string { return hex.EncodeToString(d.h.Sum(nil)) }

func (d digester) num(n int) {
	var b [8]byte
	binary.LittleEndian.PutUint64(b[:], uint64(n))
	d.h.Write(b[:])
}

func (d digester) float(f float64) {
	var b [8]byte
	binary.LittleEndian.PutUint64(b[:], math.Float64bits(f))
	d.h.Write(b[:])
}

func (d digester) flag(v bool) {
	if v {
		d.num(1)
	} else {
		d.num(0)
	}
}

func (d digester) str(s string) {
	d.num(len(s))
	d.h.Write([]byte(s))
}

func (d digester) strs(ss []string) {
	d.num(len(ss))
	for _, s := range ss {
		d.str(s)
	}
}

func (d digester) regexes(res []*regexp.Regexp) {
	d.num(len(res))
	for _, re := range res {
		d.str(re.String())
	}
}

func (d digester) rule(r *Rule) {
	d.flag(r != nil)
	if r == nil {
		return
	}
	d.str(r.ID)
	d.str(r.Title)
	d.strs(r.AST)
	d.num(int(r.Severity))
	d.str(r.Engine)
	d.str(r.Layer)
	d.float(r.Confidence)
	d.strs(r.Languages)
	d.strs(r.Targets)
	d.cond(r.Match)
	d.regexes(r.Suppress)
	d.str(r.Rationale)
	d.str(r.Fix)
}

func (d digester) context(c *ContextRule) {
	d.flag(c != nil)
	if c == nil {
		return
	}
	d.str(c.ID)
	d.str(c.Title)
	d.str(c.Scope)
	d.num(int(c.MaxSeverity))
	d.strs(c.Layers)
	d.strs(c.ExceptRules)
	d.strs(c.Targets)
	d.str(c.Rationale)
	d.regexes(c.paths)
	d.flag(c.pathOnly)
	d.rule(c.matcher)
}

func (d digester) cond(c Condition) {
	for _, set := range [][]Condition{c.Any, c.All, c.Not} {
		d.num(len(set))
		for _, sub := range set {
			d.cond(sub)
		}
	}
	// c.pre is derived from c.regex, so the pattern covers it.
	d.flag(c.regex != nil)
	if c.regex != nil {
		d.str(c.regex.String())
	}
	d.str(c.substring)
	// Nil and empty differ for these two: structural() tests them against nil.
	d.flag(c.unicodeCategory != nil)
	d.strs(c.unicodeCategory)
	d.flag(c.urlHost != nil)
	d.strs(c.urlHost)
	d.flag(c.bidiControl)
	d.flag(c.tagBlock)
	d.flag(c.escapeSequence)
	d.flag(c.homoglyph != nil)
	if c.homoglyph != nil {
		d.float(c.homoglyph.Gt)
		d.num(c.homoglyph.MinCount)
	}
	d.flag(c.confidence != nil)
	if c.confidence != nil {
		d.float(*c.confidence)
	}
}
