package limits

import (
	"fmt"
	"math/rand/v2"
	"testing"
	"time"

	"openwaf/internal/policy"
)

var orders = policy.Items{Max: 25, Mean: 3, Own: map[string]int{"c_boss": 500, "a_carrier": 900}}

// open returns how many of the items 1 to n a visitor gets to see.
func open(s *Items, l policy.Items, v Visitor, from, n int, now time.Time) (seen int) {
	for i := range n {
		c := s.Look(v, "/orders/{int}", uint64(from+i), now)
		if over, _ := Over(l, v, c); over && c.New {
			continue
		}
		s.Add(v, "/orders/{int}", uint64(from+i), now)
		seen++
	}
	return
}

func TestHowManyOneGets(t *testing.T) {
	for name, c := range map[string]struct {
		v    Visitor
		want int
	}{
		"newcomer":        {Visitor{Key: "c_new", Addr: "a_1", Cookie: true}, 25},
		"without cookies": {Visitor{Key: "a_1", Addr: "a_1"}, 25},
		"regular":         {Visitor{Key: "c_old", Addr: "a_1", Cookie: true, Regular: true}, 100},
		"program":         {Visitor{Key: "a_1", Addr: "a_1", Regular: true}, 100},
		"needs more":      {Visitor{Key: "c_boss", Addr: "a_1", Cookie: true, Regular: true}, 500},
	} {
		s := NewItems()
		if got := open(s, orders, c.v, 0, 1000, t0); got != c.want {
			t.Errorf("%s: %d, want %d", name, got, c.want)
		}
		if got := open(s, orders, c.v, 0, 20, t0.Add(10*time.Minute)); got != 20 {
			t.Errorf("%s: can't go back to what they opened: %d of 20", name, got)
		}
		if got := open(s, orders, c.v, 5000, 1000, t0.Add(20*time.Minute)); got != 0 {
			t.Errorf("%s: %d more within the hour", name, got)
		}
		if got := open(s, orders, c.v, 7000, 1000, t0.Add(65*time.Minute)); got != c.want {
			t.Errorf("%s: %d after an hour, want %d", name, got, c.want)
		}
	}
}

func TestNewCookieEachTime(t *testing.T) {
	s, seen := NewItems(), 0
	for n := range 400 { // one item for each cookie
		v := Visitor{Key: fmt.Sprint("c_", n), Addr: "a_1", Cookie: true}
		seen += open(s, orders, v, n*10, 10, t0)
	}
	if seen > 25+3*3*100 {
		t.Errorf("%d items with 400 cookies", seen)
	}
	s, seen = NewItems(), 0
	for n := range 3000 { // fetched without, and the cookie thrown away
		seen += open(s, orders, Visitor{Key: "a_1", Addr: "a_1"}, n, 1, t0)
	}
	if seen != 25 {
		t.Errorf("%d items without cookies", seen)
	}
}

// Hundreds of phones share an address. Most people look at the same few things,
// and one in three never comes back.
func TestMobileNetwork(t *testing.T) {
	s, rng, refused, total := NewItems(), rand.New(rand.NewPCG(1, 2)), 0, 0
	for n := range 400 {
		at := t0.Add(time.Duration(n) * 9 * time.Second)
		item := func() int { return int(2000 * rng.Float64() * rng.Float64() * rng.Float64()) }
		total++
		refused += 1 - open(s, orders, Visitor{Key: "a_1", Addr: "a_1"}, item(), 1, at)
		if n%3 == 0 {
			continue
		}
		v := Visitor{Key: fmt.Sprint("c_", n), Addr: "a_1", Cookie: true}
		for range 1 + rng.IntN(5) {
			total++
			refused += 1 - open(s, orders, v, item(), 1, at)
		}
	}
	if refused > 0 {
		t.Errorf("%d of %d refused", refused, total)
	}
}

func TestHowFarItCounts(t *testing.T) {
	for name, c := range map[string]struct {
		v    Visitor
		c    Count
		over bool
		upTo int
	}{
		"newcomer":                {Visitor{Key: "c_1", Addr: "a_1", Cookie: true}, Count{Own: 26, All: 26}, true, 4},
		"regular":                 {Visitor{Key: "c_1", Addr: "a_1", Cookie: true, Regular: true}, Count{Own: 101}, true, 1},
		"regular with neighbours": {Visitor{Key: "c_1", Addr: "a_1", Cookie: true, Regular: true}, Count{Own: 1, All: 9999}, false, 0},
		"no cookies":              {Visitor{Key: "a_1", Addr: "a_1"}, Count{All: 26}, true, 4},
		"many people":             {Visitor{Key: "a_1", Addr: "a_1"}, Count{All: 300, People: 20}, true, 2},
		"room for people":         {Visitor{Key: "a_1", Addr: "a_1"}, Count{All: 200, People: 20}, false, 0},
		"known address":           {Visitor{Key: "a_carrier", Addr: "a_carrier"}, Count{All: 899}, false, 0},
	} {
		if over, upTo := Over(orders, c.v, c.c); over != c.over || upTo != c.upTo {
			t.Errorf("%s: %t %d", name, over, upTo)
		}
	}
}

func TestItemsForgetsAndStaysSmall(t *testing.T) {
	s := NewItems()
	for n := range 20_000 {
		open(s, policy.Items{Max: 1 << 30}, Visitor{Key: fmt.Sprint("c_", n), Addr: fmt.Sprint("a_", n), Cookie: true}, 0, 5, t0)
	}
	for n := range 30_000 {
		s.Add(Visitor{Key: "a", Addr: "a"}, fmt.Sprint(n), 1, t0.Add(2*time.Hour))
	}
	if len(s.who) > 100 || s.all > 1000 {
		t.Errorf("%d visitors and %d items remembered long after", len(s.who), s.all)
	}
	n := 0
	for _, x := range s.who {
		for _, o := range x.pages {
			n += len(o.cur) + len(o.prev)
		}
	}
	if n != s.all {
		t.Errorf("says %d, holds %d", s.all, n)
	}
}
