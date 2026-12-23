package tuner

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"openwaf/internal/breaker"
	"openwaf/internal/events"
	counting "openwaf/internal/limits"
	"openwaf/internal/policy"
	"openwaf/internal/proxy"
)

const orders = "/orders/{int}"

// opens is person p looking at n different orders within an hour. The proxy's
// counting is left out; only what it would write down for the last one matters.
func (s *site) opens(p, n int, opt ...func(*events.Event)) {
	key := fmt.Sprintf("%016x", p+1)
	e := events.Event{T: s.now, Ref: events.NewRef(s.now), Client: "c_" + key, Addr: "a_" + key, Net: fmt.Sprintf("n_%016x", p/2+1), Est: p < 5000,
		Action: "pass", Method: "GET", Route: "/orders/{int}", Status: 200, Policy: s.pol.Current().Version, Items: []events.Items{{Page: orders, N: n}}}
	for _, f := range opt {
		f(&e)
	}
	for range 5 {
		s.w.Write(e)
	}
}

func (s *site) max() int { return s.pol.Current().Items[orders].Max }

// week lets people look at orders for some days, one to four in an hour.
func (s *site) orderDays(d float64, people int, also func()) {
	for range int(d * 4) {
		for p := range people {
			s.opens(p, 1+p%4)
		}
		if also != nil {
			also()
		}
		s.step(6 * time.Hour)
	}
}

func TestLimitIsLearned(t *testing.T) {
	s := newSite(t)
	s.orderDays(3, 60, nil)
	if m := s.max(); m != 0 {
		t.Fatalf("a limit of %d after three days", m)
	}
	s.orderDays(2, 60, nil)
	if m := s.max(); m != leastItems {
		t.Fatalf("%d\n%s", m, s.log())
	}
	if mean := s.pol.Current().Items[orders].Mean; mean < 2 || mean > 3 {
		t.Errorf("mean %v", mean)
	}
	s.restart()
	s.orderDays(0.5, 60, nil)
	if m := s.max(); m != leastItems {
		t.Errorf("%d after a restart", m)
	}
}

func TestLimitFollowsWhatPeopleDo(t *testing.T) {
	s := newSite(t)
	for range 5 * 4 {
		for p := range 60 {
			s.opens(p, 10+p%10)
		}
		s.step(6 * time.Hour)
	}
	if m := s.max(); m < 5*17 || m > 5*19 {
		t.Errorf("%d\n%s", m, s.log())
	}
}

func TestFewNetworksGetNoLimit(t *testing.T) {
	s := newSite(t)
	s.orderDays(10, 8, nil) // four networks
	if m := s.max(); m != 0 {
		t.Errorf("%d", m)
	}
}

// Attackers who look like good visitors, in four networks, open ever more.
func TestLimitIsHardToRaise(t *testing.T) {
	s := newSite(t)
	s.orderDays(5, 60, nil)
	s.orderDays(10, 60, func() {
		for p := range 8 {
			s.opens(6000+p, s.max()+1)
		}
	})
	if m := s.max(); m != leastItems {
		t.Errorf("%d\n%s", m, s.log())
	}
	s.orderDays(6, 60, func() { // now they have many
		for p := range 60 {
			s.opens(6000+p, s.max()+1)
		}
	})
	if m := s.max(); m < 2*leastItems || m > 4*leastItems {
		t.Errorf("raised to %d in six days\n%s", m, s.log())
	}
}

// Whoever took bait or tried attacks has no say in what is normal.
func TestAttackersDontCount(t *testing.T) {
	s := newSite(t)
	s.orderDays(6, 60, func() {
		for p := range 60 {
			s.opens(6000+p, 200)
			s.asks(6000+p, "/.env", false, "decoy:/.env")
		}
	})
	if m := s.max(); m != leastItems {
		t.Errorf("%d\n%s", m, s.log())
	}
}

// Someone at the back office goes through hundreds a day, and so do all the
// people behind one address.
func TestRoomForThoseWhoNeedIt(t *testing.T) {
	s := newSite(t)
	shared := func(e *events.Event) { e.Client, e.Addr = "a_00000000000000aa", "a_00000000000000aa" }
	inOffice := func(e *events.Event) { e.Addr = "a_00000000000000aa" }
	s.orderDays(6, 60, func() {
		s.opens(3, 300)
		s.opens(6001, 300) // not a regular
		s.opens(6500, 200, shared)
		for p := range 4 {
			s.opens(70+p, 2, inOffice)
		}
	})
	own := s.pol.Current().Items[orders].Own
	if own["c_0000000000000004"] != 600 || own["a_00000000000000aa"] != 400 || len(own) != 2 {
		t.Errorf("%v\n%s", own, s.log())
	}
	if m := s.max(); m != leastItems {
		t.Errorf("%d", m)
	}
}

// A regular whose work changes is held up at most a day or two.
func TestRegularWhoNeedsMoreLater(t *testing.T) {
	s := newSite(t)
	s.orderDays(6, 60, nil)
	limited := func(e *events.Event) { e.Action, e.Status, e.Reasons = "limit", 429, []string{"items:" + orders} }
	s.orderDays(2, 60, func() { s.opens(3, counting.RegularShare*leastItems+1, limited) })
	if own := s.pol.Current().Items[orders].Own["c_0000000000000004"]; own < 2*counting.RegularShare*leastItems {
		t.Errorf("%d\n%s", own, s.log())
	}
}

func TestLimitThatHeldUpRegularsIsLearnedAnew(t *testing.T) {
	s := newSite(t)
	s.orderDays(6, 60, nil)
	b, err := breaker.Load(proxy.BreakerPath(s.cfg))
	if err != nil {
		t.Fatal(err)
	}
	name, rev := breaker.Items+orders, s.pol.Current().Items[orders].Rev
	for p := range 4 {
		b.Refused(name, rev, name, fmt.Sprint("c_", p), fmt.Sprint("n_", p), s.now)
	}
	busy := func() {
		for p := range 60 {
			s.opens(p, 60)
		}
	}
	busy()
	s.step(time.Hour)
	if m := s.max(); m != counting.Paused*leastItems { // wide, but not open
		t.Fatalf("now %d\n%s", m, s.log())
	}
	s.orderDays(2, 0, busy)
	if m := s.max(); m != counting.Paused*leastItems {
		t.Errorf("%d too soon", m)
	}
	s.orderDays(2, 0, busy)
	if m := s.max(); m != 300 {
		t.Errorf("%d in the end\n%s", m, s.log())
	}
	if r := s.pol.Current().Items[orders].Rev; r == rev {
		t.Error("the new limit is still paused")
	}
}

func TestLimitsGoBackWithTheRest(t *testing.T) {
	s := newSite(t)
	s.days(6, 60, 2, small)
	before := s.pol.Current().Version
	s.orderDays(6, 60, nil)
	if s.max() == 0 {
		t.Fatal("setup")
	}
	if err := s.tuner.Rollback(before); err != nil {
		t.Fatal(err)
	}
	s.pol.Reload()
	s.orderDays(2, 60, nil)
	if m := s.max(); m != 0 && m != policy.NoLimit {
		t.Errorf("back within two days: %d", m)
	}
	if !strings.Contains(s.log(), "back to version") {
		t.Error(s.log())
	}
}

func TestMissingHasALimitToo(t *testing.T) {
	s := newSite(t)
	missing := func(e *events.Event) { e.Status, e.Items[0].Page = 404, policy.Missing }
	for range 5 * 4 {
		for p := range 60 {
			s.opens(p, 1, missing)
			s.visit(p, "1")
		}
		s.step(6 * time.Hour)
	}
	if m := s.pol.Current().Items[policy.Missing].Max; m != leastMissing {
		t.Errorf("%d\n%s", m, s.log())
	}
}

func at(page string) func(*events.Event) {
	return func(e *events.Event) { e.Route, e.Items[0].Page = page, page }
}

// rare is a page without a limit of its own, which counts among all of those.
func rare(page string) func(*events.Event) {
	return func(e *events.Event) {
		e.Route, e.Items = page, []events.Items{{Page: policy.Other, N: e.Items[0].N}, {Page: page, N: e.Items[0].N}}
	}
}

// An attacker takes the road that nobody uses. Staff who do have their room.
func TestPagesThatFewPeopleUse(t *testing.T) {
	s := newSite(t)
	s.orderDays(6, 60, func() {
		for p := range 60 {
			s.opens(p, 1+p%3, rare(fmt.Sprintf("/rare%d/{int}", p%20)))
		}
		for p := range 3 {
			s.opens(p, 400, rare("/admin/orders/{int}"))
		}
	})
	pol := s.pol.Current().Items
	if l := pol[policy.Other]; l.Max != leastItems || len(l.Own) != 3 || l.Own["c_0000000000000001"] != 800 { // three of the same office don't make it normal
		t.Errorf("other pages: %+v\n%s", l, s.log())
	}
	if _, ok := pol["/admin/orders/{int}"]; ok {
		t.Error("a page that three people use has a limit of its own")
	}
	s.restart()
	s.orderDays(1, 60, nil)
	if now := s.pol.Current().Items; now[policy.Other].Max != pol[policy.Other].Max || len(now) != len(pol) {
		t.Errorf("after a restart: %v, was %v", now, pol)
	}
}

// What the operator writes in the policy file stays.
func TestLimitSetByHand(t *testing.T) {
	for _, raise := range []int{0, 1, 20_261_223} { // the version, which some people do too
		t.Run(fmt.Sprint("version raised by ", raise), func(t *testing.T) {
			s := newSite(t)
			s.orderDays(6, 60, nil)
			pol := *s.pol.Current()
			pol.Version += raise
			pol.Items = map[string]policy.Items{orders: {Max: 500, Own: map[string]int{"a_partner": 9000}}}
			b, _ := json.Marshal(pol)
			os.WriteFile(filepath.Join(s.cfg.DataDir, "policy", "current.json"), b, 0o600)
			s.restart()
			s.orderDays(6, 60, nil)
			os.WriteFile(s.tuner.statePath(), []byte("{broken"), 0o600) // what they decided is kept apart
			s.restart()
			s.orderDays(6, 60, nil)
			if l := s.pol.Current().Items[orders]; l.Max != 500 || l.Own["a_partner"] != 9000 {
				t.Errorf("%+v\n%s", l, s.log())
			}
		})
	}
}

// Regulars who each go one over their own limit, day after day.
func TestRoomIsHardToStretch(t *testing.T) {
	s := newSite(t)
	s.orderDays(6, 60, nil)
	s.orderDays(6, 60, func() {
		l := s.pol.Current().Items[orders]
		for p := range 10 {
			s.opens(p, max(4*l.Max, l.Own[fmt.Sprintf("c_%016x", p+1)])+1)
		}
	})
	l := s.pol.Current().Items[orders]
	if l.Max > 4*leastItems {
		t.Errorf("the limit went up to %d\n%s", l.Max, s.log())
	}
	for who, n := range l.Own {
		if n > maxRoom*leastItems*2 {
			t.Errorf("%s has room for %d after six days", who, n)
		}
	}
}

func TestProgramWithATokenGetsRoom(t *testing.T) {
	s := newSite(t)
	s.orderDays(6, 60, func() {
		s.opens(3, 600, func(e *events.Event) { e.Client = "t_" + e.Client[2:] })
	})
	if own := s.pol.Current().Items[orders].Own; own["a_0000000000000004"] != 1200 {
		t.Errorf("%v", own)
	}
}

func TestPageWithSoMuchThatItHasNoLimit(t *testing.T) {
	s := newSite(t)
	s.orderDays(6, 60, func() {
		for p := range 60 {
			s.opens(p, 3000, at("/tiles/{int}"))
			s.opens(p, 2, rare("/rare/{int}"))
		}
	})
	if m := s.pol.Current().Items["/tiles/{int}"].Max; m != policy.NoLimit {
		t.Errorf("%d\n%s", m, s.log())
	}
	if m := s.max(); m != leastItems {
		t.Errorf("orders: %d", m)
	}
}

// Openwaf was off when a limit was about to be learned anew. That is no choice
// of the operator, and neither is a memory that got lost.
func TestLimitsAfterARestartAtABadMoment(t *testing.T) {
	s := newSite(t)
	s.orderDays(6, 60, nil)
	s.tuner.relearn(orders, s.pol.Current().Items[orders].Rev, s.now)
	if err := s.tuner.publish(); err != nil {
		t.Fatal(err)
	}
	s.tuner.save()
	s.now = s.now.Add(4 * day)
	s.clock.set(s.now)
	s.restart()
	s.orderDays(2, 60, nil)
	if l := s.tuner.st.Items[orders]; l.Fixed || l.Max != leastItems {
		t.Errorf("%+v\n%s", l, s.log())
	}
	before, _ := os.ReadFile(s.tuner.statePath()) // killed before it could write this again
	s.tuner.st.Items["/new/{int}"] = &limit{Items: policy.Items{Max: 60}}
	if err := s.tuner.publish(); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(s.tuner.statePath(), before, 0o600)
	s.restart()
	if l := s.tuner.st.Items["/new/{int}"]; l == nil || l.Fixed || l.Max != 60 {
		t.Errorf("after a crash: %+v", l)
	}
	os.WriteFile(s.tuner.statePath(), []byte("{broken"), 0o600)
	s.restart()
	if l := s.tuner.st.Items[orders]; l == nil || l.Fixed || l.Max != leastItems {
		t.Errorf("with a damaged memory: %+v", l)
	}
}

func TestLimitStaysAfterARollback(t *testing.T) {
	s := newSite(t)
	s.orderDays(6, 60, nil)
	before := s.pol.Current().Version
	more := func() {
		for p := range 60 {
			s.opens(p, 40)
		}
	}
	s.orderDays(5, 60, more)
	if s.max() <= leastItems {
		t.Fatal("setup")
	}
	if err := s.tuner.Rollback(before); err != nil {
		t.Fatal(err)
	}
	s.pol.Reload()
	s.orderDays(12, 60, more)
	if m := s.max(); m != leastItems {
		t.Errorf("%d within two weeks\n%s", m, s.log())
	}
	s.orderDays(4, 60, more)
	if m := s.max(); m == leastItems {
		t.Error("never learned again")
	}
}
