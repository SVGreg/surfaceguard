package guard

import (
	"strings"
	"testing"
	"time"
)

// TestTimeoutDenies: a skill that cannot be judged in time must not load,
// whatever it is. The benign fixture proves the deny comes from the clock.
func TestTimeoutDenies(t *testing.T) {
	c := NewMemoryCache()
	opt := Options{Cache: c, Timeout: time.Nanosecond, Mode: ModeInstall}
	d, err := Guard(fixture(t, "benign"), opt)
	if err != nil {
		t.Fatalf("a timeout must be a decision, not an error: %v", err)
	}
	if d.Outcome != Deny || !d.TimedOut || d.Scanned || d.Mode != ModeInstall {
		t.Errorf("got %+v, want an unscanned, timed-out deny in install mode", d)
	}
	if !strings.Contains(d.Reason, "1ns") {
		t.Errorf("reason %q does not name the limit", d.Reason)
	}

	// The next call with enough time must judge the skill afresh.
	opt.Timeout, opt.Mode = time.Minute, ModeLoad
	d, err = Guard(fixture(t, "benign"), opt)
	if err != nil {
		t.Fatal(err)
	}
	if d.TimedOut || d.CacheHit || !d.Scanned || d.Outcome == Deny {
		t.Errorf("after a timeout got %+v, want a fresh full decision", d)
	}
}

// TestTimeoutServesPreapprovedSkill: a decision made with no limit answers a
// later call that has one. This is how a large trusted skill is admitted.
func TestTimeoutServesPreapprovedSkill(t *testing.T) {
	c := NewMemoryCache()
	if _, err := Guard(fixture(t, "benign"), Options{Cache: c}); err != nil {
		t.Fatal(err)
	}
	d, err := Guard(fixture(t, "benign"), Options{Cache: c, Timeout: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	if !d.CacheHit {
		t.Error("the time limit changed the cache key")
	}
}

// TestTimeoutKeepsOtherErrors: a path that is not a skill stays an error.
func TestTimeoutKeepsOtherErrors(t *testing.T) {
	if d, err := Guard(t.TempDir(), Options{Timeout: time.Minute}); err == nil {
		t.Errorf("got %+v, want an error", d)
	}
}
