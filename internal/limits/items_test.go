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
	s.Came(v, now)
	for i := range n {
		if _, ok := s.Take(v, "/orders/{int}", uint64(from+i), now, func(c Count) bool { return Over(l, v, c) != Fine }); ok {
			seen++
		}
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
		"needs more":      {Visitor{Key: "c_boss", Addr: "a_1", Cookie: true, Regular: true, Alone: true}, 500},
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
	if seen > 25+12*100 {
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
		v       Visitor
		c       Count
		refused int
		how     Verdict
		upTo    int
	}{
		"newcomer":                {Visitor{Key: "c_1", Addr: "a_1", Cookie: true}, Count{Own: 26, All: 26}, 1, OneTooFar, 4},
		"newcomer in a crowd":     {Visitor{Key: "c_1", Addr: "a_1", Cookie: true}, Count{Own: 26, All: 90, People: 30}, 1, OneTooFar, 4},
		"regular":                 {Visitor{Key: "c_1", Addr: "a_1", Cookie: true, Regular: true}, Count{Own: 101}, 9999, OneTooFar, 1},
		"regular with neighbours": {Visitor{Key: "c_1", Addr: "a_1", Cookie: true, Regular: true}, Count{Own: 1, All: 9999, People: 400}, 0, Fine, 0},
		"who knows":               {Visitor{Key: "a_1", Addr: "a_1"}, Count{All: 26}, 50, AllTooFar, 1},
		"no doubt left":           {Visitor{Key: "a_1", Addr: "a_1"}, Count{All: 26}, 250, AllTooFar, 4},
		"many people":             {Visitor{Key: "a_1", Addr: "a_1"}, Count{All: 400, People: 20}, 9999, AllTooFar, 1},
		"room for people":         {Visitor{Key: "a_1", Addr: "a_1"}, Count{All: 200, People: 20}, 0, Fine, 0},
		"known address":           {Visitor{Key: "a_carrier", Addr: "a_carrier", Alone: true}, Count{Own: 899}, 0, Fine, 0},
		"program with a token":    {Visitor{Key: "t_1", Addr: "a_carrier", Cookie: true, Token: true}, Count{Own: 899, All: 899}, 0, Fine, 0},
	} {
		how := Over(orders, c.v, c.c)
		if how != c.how || (how != Fine && Blame(orders, "/orders/{int}", c.v, c.c, how, c.refused) != c.upTo) {
			t.Errorf("%s: %d, up to stage %d", name, how, Blame(orders, "/orders/{int}", c.v, c.c, how, c.refused))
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
	if len(s.who) > 100 || s.units > 10_000 {
		t.Errorf("%d visitors and %d items remembered long after", len(s.who), s.units)
	}
	n := 0
	for _, x := range s.who {
		for _, o := range x.pages {
			n += len(o.cur) + len(o.prev)
		}
		for name := range x.pages {
			n += cost(name)
		}
		if x.people != nil {
			n += len(x.people.cur) + len(x.people.prev)
		}
		n += subjectCost
	}
	if n != s.units {
		t.Errorf("says %d, holds %d", s.units, n)
	}
}

func TestSchoolReads(t *testing.T) {
	s, l, rng := NewItems(), policy.Items{Max: 25, Mean: 1.2}, rand.New(rand.NewPCG(3, 4))
	for n := range 180 { // thirty pupils read six articles each
		v := Visitor{Key: fmt.Sprint("c_", n%30), Addr: "a_school", Cookie: true}
		if open(s, l, v, rng.IntN(1000), 1, t0.Add(time.Duration(n)*5*time.Second)) == 0 {
			t.Fatalf("article %d refused", n)
		}
	}
}

// A stock of old cookies helps, but not without end. An office has its room.
func TestManyRegularsAtOneAddress(t *testing.T) {
	s, seen := NewItems(), 0
	for n := range 60 {
		seen += open(s, orders, Visitor{Key: fmt.Sprint("c_", n), Addr: "a_1", Cookie: true, Regular: true}, n*1000, 100, t0)
	}
	if seen > 64*25 {
		t.Errorf("60 old cookies got %d", seen)
	}
	s = NewItems()
	for n := range 200 * 15 { // two hundred people, fifteen orders each
		v := Visitor{Key: fmt.Sprint("c_", n%200), Addr: "a_office", Cookie: true, Regular: true}
		if open(s, orders, v, n, 1, t0.Add(time.Duration(n)*time.Second)) == 0 {
			t.Fatalf("order %d refused", n)
		}
	}
}

func TestOffences(t *testing.T) {
	s, v, n := NewItems(), Visitor{Key: "a_1", Addr: "a_1"}, 0
	count := func(page string, item int, at time.Duration) {
		if counts, _ := s.Offence(v, page, uint64(item), t0.Add(at)); counts {
			n++
		}
	}
	for i := range 40 { // one page view
		count("/api/thing/{int}", i, time.Duration(i)*20*time.Millisecond)
	}
	for i := range 12 { // and the same page again, impatiently
		count("/api/thing/{int}", 3, time.Duration(20+20*i)*time.Second)
	}
	if n != 1 {
		t.Errorf("%d offences for one page", n)
	}
	n = 0
	for i := range 120 {
		count("/api/thing/{int}", 100+i, 10*time.Minute+time.Duration(i)*time.Second)
	}
	if n != 12 {
		t.Errorf("%d offences in two minutes of going on", n)
	}
	n = 0
	for i := range 100 {
		count(policy.Missing, i, 15*time.Minute+time.Duration(i)*time.Millisecond)
	}
	if n < 10 {
		t.Errorf("%d offences for a hundred guesses in a row", n)
	}
}

func TestTakenBack(t *testing.T) {
	s, v := NewItems(), Visitor{Key: "c_1", Addr: "a_1", Cookie: true}
	for i := range 50 {
		s.Add(v, "p", uint64(i%5), t0.Add(time.Duration(i)*time.Minute))
		s.Drop(v, "p", uint64(i%5), t0.Add(time.Duration(i)*time.Minute))
	}
	if c := s.Look(v, "p", 99, t0.Add(50*time.Minute)); c.Own > 6 || c.All > 6 {
		t.Errorf("%+v", c)
	}
	s.Add(v, "p", 7, t0.Add(50*time.Minute))
	s.Drop(v, "p", 7, t0.Add(50*time.Minute))
	if c := s.Look(v, "p", 7, t0.Add(50*time.Minute)); !c.New {
		t.Error("still counted")
	}
}

func TestHowLongToWait(t *testing.T) {
	s, v := NewItems(), Visitor{Key: "a_1", Addr: "a_1"}
	open(s, orders, v, 0, 25, t0.Add(5*time.Minute))
	at := t0.Add(6 * time.Minute)
	w := s.Look(v, "/orders/{int}", 999, at).Wait
	if open(s, orders, v, 500, 1, at.Add(w-time.Second)) != 0 || open(s, orders, v, 600, 1, at.Add(w+time.Second)) != 1 {
		t.Errorf("%v isn't how long it takes", w)
	}
}

func BenchmarkAfterAFlood(b *testing.B) {
	s := NewItems()
	for n := range 200_000 {
		s.Add(Visitor{Key: "a", Addr: fmt.Sprint(n)}, "p", 1, t0)
	}
	for n := range 400_000 {
		s.Add(Visitor{Key: "a", Addr: "a"}, "p", uint64(n%9), t0.Add(3*time.Hour))
	}
	b.ResetTimer()
	for n := range b.N {
		s.Add(Visitor{Key: "a", Addr: fmt.Sprint(n % 2)}, "p", uint64(n%9), t0.Add(3*time.Hour))
	}
}

// Someone who goes through hundreds a day doesn't use up a colleague's room.
func TestColleagueOfSomeoneBusy(t *testing.T) {
	s := NewItems()
	open(s, orders, Visitor{Key: "c_boss", Addr: "a_1", Cookie: true, Regular: true, Alone: true}, 0, 500, t0)
	if got := open(s, orders, Visitor{Key: "c_2", Addr: "a_1", Cookie: true, Regular: true}, 1000, 40, t0); got != 40 {
		t.Errorf("%d of 40", got)
	}
}

// Eighty people follow a link that is different for each of them, and go on from
// there. Their first visit has no cookie, so it can't show who they are.
func TestLinkOfOnesOwn(t *testing.T) {
	s, refused := NewItems(), 0
	for n := range 80 {
		at := t0.Add(time.Duration(n) * 20 * time.Second)
		refused += 1 - open(s, orders, Visitor{Key: "a_1", Addr: "a_1"}, n, 1, at)
		s.Came(Visitor{Key: fmt.Sprint("c_", n), Addr: "a_1", Cookie: true}, at.Add(5*time.Second)) // some other page
	}
	if refused > 0 {
		t.Errorf("%d refused", refused)
	}
}

func TestShopWithManyCategories(t *testing.T) {
	s, rng := NewItems(), rand.New(rand.NewPCG(5, 6))
	for n := range 2000 {
		v := Visitor{Key: fmt.Sprint("c_", n%60), Addr: "a_1", Cookie: true}
		now := t0.Add(time.Duration(n) * time.Second)
		s.Came(v, now)
		page := fmt.Sprintf("/c%d/{int}", rng.IntN(400))
		if _, ok := s.Take(v, page, uint64(n), now, func(c Count) bool { return Over(orders, v, c) != Fine }); !ok {
			t.Fatalf("request %d refused", n)
		}
	}
}

// A program that opens a lot doesn't use up the room of newcomers at its address.
func TestProgramNextToNewcomers(t *testing.T) {
	s := NewItems()
	open(s, orders, Visitor{Key: "a_1", Addr: "a_1", Regular: true}, 0, 90, t0)
	if got := open(s, orders, Visitor{Key: "c_1", Addr: "a_1", Cookie: true}, 500, 10, t0); got != 10 {
		t.Errorf("%d of 10", got)
	}
}
