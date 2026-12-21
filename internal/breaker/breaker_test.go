package breaker

import (
	"fmt"
	"path/filepath"
	"testing"
	"time"
)

var t0 = time.Date(2026, 3, 2, 9, 0, 0, 0, time.UTC)

const rule, route = "GET /search|query:page", "GET /search"

func fresh(t *testing.T) *Breaker {
	b, err := Load(filepath.Join(t.TempDir(), "breaker.json"))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// day has n regulars use the route, of whom the first bad are refused.
func day(b *Breaker, at time.Time, n, bad, networks int) {
	for i := range n {
		b.Seen(route, fmt.Sprint("c", i), at)
	}
	for i := range bad {
		b.Refused(rule, 1, route, fmt.Sprint("c", i), fmt.Sprint("n", i%networks), at)
	}
}

func TestOpens(t *testing.T) {
	for _, c := range []struct {
		n, bad, networks int
		want             bool
	}{{10, 3, 3, true}, {10, 2, 2, false}, {10, 9, 2, false}, {30, 3, 3, false}, {15, 3, 3, true}} {
		b := fresh(t)
		day(b, t0, c.n, c.bad, c.networks)
		if got := b.Open(rule, 1); got != c.want {
			t.Errorf("%+v: open = %t", c, got)
		}
	}
}

func TestOnlyWithinTenMinutes(t *testing.T) {
	b := fresh(t)
	for i := range 3 {
		day(b, t0.Add(time.Duration(i)*6*time.Minute), 5, 0, 1)
		b.Refused(rule, 1, route, fmt.Sprint("c", i), fmt.Sprint("n", i), t0.Add(time.Duration(i)*6*time.Minute))
	}
	if b.Open(rule, 1) {
		t.Error("three refusals over 12 minutes opened it")
	}
}

func TestSamePersonDoesNotCountTwice(t *testing.T) {
	b := fresh(t)
	for i := range 20 {
		b.Refused(rule, 1, route, "c1", fmt.Sprint("n", i), t0)
	}
	if b.Open(rule, 1) {
		t.Error("one person opened it")
	}
}

func TestOnceAWeekAndAcrossRestarts(t *testing.T) {
	path := filepath.Join(t.TempDir(), "breaker.json")
	b, _ := Load(path)
	day(b, t0, 5, 3, 3)
	if b, _ = Load(path); !b.Open(rule, 1) || b.Open(rule, 2) {
		t.Fatal("should stay open for this version of the rule only, also after a restart")
	}
	again := t0.Add(3 * 24 * time.Hour)
	for i := range 5 {
		b.Refused(rule, 2, route, fmt.Sprint("c", i), fmt.Sprint("n", i), again)
	}
	if b.Open(rule, 2) {
		t.Error("opened twice in a week")
	}
	f, err := Read(path)
	if err != nil || len(f.Trips) != 2 || f.Trips[0].Held || !f.Trips[1].Held {
		t.Errorf("the operator should hear about the second time: %+v %v", f, err)
	}
	later := t0.Add(9 * 24 * time.Hour)
	for i := range 5 {
		b.Refused(rule, 3, route, fmt.Sprint("c", i), fmt.Sprint("n", i), later)
	}
	if !b.Open(rule, 3) {
		t.Error("should open again after a week")
	}
}

func TestRelease(t *testing.T) {
	path := filepath.Join(t.TempDir(), "breaker.json")
	b, _ := Load(path)
	if b.Releasing(t0) {
		t.Fatal("no release yet")
	}
	b.Release(t0.Add(24 * time.Hour))
	if b, _ = Load(path); !b.Releasing(t0.Add(23*time.Hour)) || b.Releasing(t0.Add(25*time.Hour)) {
		t.Error("the window should last a day")
	}
}
