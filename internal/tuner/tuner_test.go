package tuner

import (
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"openwaf/internal/breaker"
	"openwaf/internal/config"
	"openwaf/internal/events"
	"openwaf/internal/features"
	"openwaf/internal/learn"
	"openwaf/internal/mapper"
	"openwaf/internal/policy"
	"openwaf/internal/proxy"
	"openwaf/internal/request"
)

func TestMain(m *testing.M) {
	slog.SetDefault(slog.New(slog.DiscardHandler))
	os.Exit(m.Run())
}

var ex = features.New([]byte("k"))

const page = "GET /search|query:page"

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) get() time.Time  { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) set(t time.Time) { c.mu.Lock(); c.t = t; c.mu.Unlock() }

// site plays an app with regular visitors. It writes the events a proxy would,
// checking each request against the policy in force.
type site struct {
	t     *testing.T
	cfg   *config.Config
	now   time.Time
	clock clock // the same time, for others to read
	w     *events.Writer
	tuner *Tuner
	pol   *policy.Store
	reply func(value string) int // the app's status for a page number
	net   string                 // instead of the visitor's own network
}

func newSite(t *testing.T) *site {
	t.Helper()
	if racing {
		t.Skip("weeks take too long with the race detector; internal/sim and cmd/openwaf cover what it looks for")
	}
	t.Parallel()
	return setUp(t)
}

func setUp(t *testing.T) *site {
	t.Helper()
	s := &site{t: t, cfg: config.Default(), now: time.Date(2026, 3, 2, 0, 0, 0, 0, time.UTC), reply: func(string) int { return 200 }}
	s.cfg.Upstream, s.cfg.DataDir = "http://127.0.0.1:1", t.TempDir()
	s.cfg.Analyst = false // most tests are about what happens without
	if err := s.cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	s.clock.set(s.now)
	var err error
	if s.w, err = events.NewWriter(filepath.Join(s.cfg.DataDir, "events"), s.clock.get, 1<<30); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.w.Close() })
	s.pol = policy.NewStore(filepath.Join(s.cfg.DataDir, "policy", "current.json"))
	s.restart()
	return s
}

func (s *site) restart() {
	s.t.Helper()
	var err error
	if s.tuner, err = New(s.cfg, s.clock.get); err != nil {
		s.t.Fatal(err)
	}
}

// visit is one request by person n, each in a network of two. It returns the status.
func (s *site) visit(n int, value string) int { return s.visitAs(n, value, false) }

// visitTo opens a page without the field.
func (s *site) visitTo(path string, n int, _ string) {
	s.w.Write(events.Event{T: s.now, Ref: events.NewRef(s.now), Client: fmt.Sprintf("c_%016x", n+1), Addr: fmt.Sprintf("a_%016x", n+1), Net: fmt.Sprintf("n_%016x", n/2+1),
		Action: "pass", Method: "GET", Route: path, Status: 200, Policy: s.pol.Current().Version})
}

// junk sends made-up fields.
func (s *site) junk(route string, n int, names []string) {
	e := events.Event{T: s.now, Ref: events.NewRef(s.now), Client: fmt.Sprintf("c_%016x", n+1), Addr: fmt.Sprintf("a_%016x", n+1), Net: fmt.Sprintf("n_%016x", n/2+1),
		Action: "pass", Method: "GET", Route: route, Status: 200, Policy: s.pol.Current().Version}
	for _, name := range names {
		e.Fields = append(e.Fields, events.Field{Loc: "query", Name: name, Features: ex.Extract(name, "1")})
	}
	s.w.Write(e)
}

func (s *site) visitFrom(net string, n int, value string) int {
	s.net = net
	defer func() { s.net = "" }()
	return s.visit(n, value)
}

func (s *site) visitAs(n int, value string, trusted bool) int {
	e := events.Event{T: s.now, Ref: events.NewRef(s.now), Client: fmt.Sprintf("c_%016x", n+1), Addr: fmt.Sprintf("a_%016x", n+1), Net: fmt.Sprintf("n_%016x", n/2+1),
		Est: s.now.Sub(time.Date(2026, 3, 3, 0, 0, 0, 0, time.UTC)) > 0 && (n < 5000 || n >= 6000), Trusted: trusted, Action: "pass", Method: "GET", Route: request.RouteShape("/search"), Status: s.reply(value)}
	if s.net != "" {
		e.Net = s.net
	}
	f := events.Field{Loc: "query", Name: "page", Features: ex.Extract("page", value)}
	e.Fields = []events.Field{f}
	pol := s.pol.Current()
	e.Policy = pol.Version
	_, e.Mis = pol.Check(e.Method, e.Route, []policy.Value{{Loc: f.Loc, Name: f.Name, F: f.Features}}, nil)
	for i, m := range e.Mis {
		if trusted {
			e.Mis[i].Mode = policy.Shadow
		} else if m.Mode == policy.Block {
			e.Action, e.Status = "baseline", 403
		}
	}
	s.w.Write(e)
	return e.Status
}

// days lets time pass. Every six hours each of n people makes a few visits and
// the tuner takes a step.
func (s *site) days(d float64, n, visits int, value func(person, visit int) string) {
	s.t.Helper()
	for range int(d * 4) {
		for p := range n {
			for v := range visits {
				s.visit(p, value(p, v))
			}
		}
		s.step(6 * time.Hour)
	}
}

func (s *site) step(d time.Duration) {
	s.t.Helper()
	s.w.Sync()
	s.now = s.now.Add(d)
	s.clock.set(s.now)
	s.w.Sync()
	if err := s.tuner.Step(); err != nil {
		s.t.Fatal(err)
	}
	if err := s.pol.Reload(); err != nil {
		s.t.Fatal(err)
	}
}

func (s *site) rule(key string) *policy.Rule {
	route, field, _ := strings.Cut(key, "|")
	r := s.pol.Current().Routes[route]
	if r == nil {
		return nil
	}
	switch field {
	case "params":
		return r.Params
	case "path":
		return r.Path
	}
	return r.Fields[field]
}

func (s *site) mode(key string) policy.Mode {
	if r := s.rule(key); r != nil {
		return r.Mode
	}
	return policy.Learn
}

func small(p, v int) string { return fmt.Sprint(1 + (p+v)%20) }

// settled returns a site whose rule for page has reached block.
func settled(t *testing.T) *site {
	t.Helper()
	s := newSite(t)
	s.days(6, 200, 2, small)
	if m := s.mode(page); m != policy.Block {
		t.Fatalf("setup: rule is in %s\n%s", m, s.log())
	}
	return s
}

func (s *site) log() string {
	var b strings.Builder
	for _, c := range s.tuner.Status().Log {
		fmt.Fprintf(&b, "%s %s: %s (%s)\n", c.At.Format("Jan 2 15:04"), c.Rule, c.What, c.Why)
	}
	return b.String()
}

func TestRulesTightenInSteps(t *testing.T) {
	s := newSite(t)
	since := map[policy.Mode]time.Time{}
	for range 6 * 4 {
		s.days(0.25, 200, 2, small)
		if m := s.mode(page); since[m].IsZero() {
			since[m] = s.now
		}
	}
	for _, step := range [][2]policy.Mode{{policy.Shadow, policy.Score}, {policy.Score, policy.Block}} {
		if a, b := since[step[0]], since[step[1]]; a.IsZero() || b.IsZero() || b.Sub(a) < 24*time.Hour {
			t.Errorf("%s at %v, %s at %v\n%s", step[0], a, step[1], b, s.log())
		}
	}
	if s.mode("GET /search|params") != policy.Score {
		t.Errorf("unknown parameters are in %s, which should end at score", s.mode("GET /search|params"))
	}
	if s.visit(1, "2 or 1=1") != 403 || s.visit(1, "7") != 200 {
		t.Error("the rule doesn't do its job")
	}
}

func TestThinRulesStopAtScore(t *testing.T) {
	s := newSite(t)
	s.days(8, 12, 1, small)
	if m := s.mode(page); m != policy.Shadow {
		t.Errorf("after 8 days: %s\n%s", m, s.log())
	}
	s.days(8, 12, 1, small)
	if m := s.mode(page); m != policy.Score {
		t.Errorf("after 16 days: %s\n%s", m, s.log())
	}
}

func TestReplayRefusesARuleThatWouldHurt(t *testing.T) {
	s := newSite(t)
	s.days(3, 40, 1, func(p, v int) string { return map[bool]string{true: "123456", false: "1"}[p < 3] })
	s.days(0.25, 8, 1, func(p, v int) string { return "red-shoes" }) // eight people search by name
	w, err := s.tuner.store.Window(s.now)
	if err != nil {
		t.Fatal(err)
	}
	bad := policy.Rule{Types: []features.Type{features.Int}, MaxLen: 3}
	good := policy.Rule{Types: []features.Type{features.Int}, MaxLen: 6}
	for name, c := range map[string]struct {
		rule policy.Rule
		want bool
	}{"too short": {bad, false}, "numbers only": {good, false}, "good": {policy.Rule{Allow: learn.Harmless, MaxLen: 20}, true}} {
		got, err := s.tuner.replay(w, map[string]policy.Rule{page: c.rule})
		if err != nil || (got[page] == "") != c.want {
			t.Errorf("%s: %q %v", name, got[page], err)
		}
	}
}

func (s *site) trip(b *breaker.Breaker) {
	r := s.rule(page)
	for i := range 5 {
		b.Refused(page, r.Rev, "GET /search", fmt.Sprint(i), fmt.Sprint(i), s.now)
	}
}

func TestBreakerTrip(t *testing.T) {
	s := settled(t)
	b, _ := breaker.Load(proxy.BreakerPath(s.cfg))
	s.days(2, 200, 2, small)
	rev := s.rule(page).Rev
	s.trip(b)
	s.step(time.Minute)
	if r := s.rule(page); !r.Lenient || r.Mode != policy.Block || r.Rev == rev {
		t.Fatalf("after the trip: %+v", r)
	}
	if s.visit(1, "7'") != 403 {
		t.Error("a paused rule let an attack through")
	}
	// The new version of the app uses long numbers.
	s.days(1.5, 200, 2, func(p, v int) string { return fmt.Sprint(700_000 + p) })
	if s.mode(page) != policy.Block || s.visit(1, "700001") != 200 || s.visit(1, "7'") != 403 {
		t.Errorf("%s %+v\n%s", s.mode(page), s.rule(page), s.log())
	}
}

func TestARuleThatFailsAtOnceStaysLenient(t *testing.T) {
	s := newSite(t)
	for s.mode(page) != policy.Block {
		s.days(0.25, 200, 2, small)
	}
	b, _ := breaker.Load(proxy.BreakerPath(s.cfg))
	s.trip(b)
	s.step(time.Minute)
	s.days(12, 200, 2, small)
	if r := s.rule(page); !r.Lenient || s.visit(1, "1234567") != 200 || s.visit(1, "1'") != 403 {
		t.Errorf("12 days later: %+v\n%s", r, s.log())
	}
	s.days(3, 200, 2, small)
	if r := s.rule(page); r.Lenient {
		t.Errorf("15 days later: %+v\n%s", r, s.log())
	}
}

// Ten of 200 regulars start sending something new and harmless.
func longFor10(p, v int) string {
	if p < 10 {
		return "1234567"
	}
	return small(p, v)
}

func TestAHarmlessMistakeIsMended(t *testing.T) {
	s := settled(t)
	if s.visit(3, "1234567") != 403 {
		t.Fatal("setup: nothing to mend")
	}
	s.days(2, 200, 2, longFor10)
	if s.visit(3, "1234567") != 200 || s.mode(page) != policy.Block || s.visit(3, "1'") != 403 {
		t.Errorf("%s %+v\n%s", s.mode(page), s.rule(page), s.log())
	}
}

func TestAMistakeTheAppAgreesWithStays(t *testing.T) {
	s := settled(t)
	s.reply = func(v string) int {
		if len(v) > 5 {
			return 400
		}
		return 200
	}
	s.days(2, 200, 2, longFor10)
	if s.visit(3, "1234567") != 403 || s.mode(page) != policy.Block {
		t.Errorf("%s\n%s", s.mode(page), s.log())
	}
	s.days(4, 200, 2, longFor10)
	if n := strings.Count(s.log(), "going easy"); n != 1 {
		t.Errorf("tried %d times\n%s", n, s.log())
	}
}

func quoteFor(n int) func(p, v int) string {
	return func(p, v int) string {
		if p < n {
			return "a&b"
		}
		return small(p, v)
	}
}

func TestRiskyChangesAreHeld(t *testing.T) {
	s := settled(t)
	s.days(3, 200, 2, quoteFor(60))
	if s.visit(1, "a&b") != 403 {
		t.Fatalf("60 people in 30 networks loosened the rule\n%s", s.log())
	}
	held := s.tuner.Status().Held
	if len(held) != 1 || held[0].Rule != page || held[0].Clients != 60 {
		t.Fatalf("held: %+v", held)
	}
	if err := s.tuner.Accept("nope"); err == nil {
		t.Error("accepted something that isn't there")
	}
	if err := s.tuner.Accept(held[0].ID); err != nil {
		t.Fatal(err)
	}
	s.pol.Reload()
	if s.visit(1, "a&b") != 200 || s.visit(1, "<script>") != 403 {
		t.Errorf("after accepting: %+v", s.rule(page))
	}
	s.step(time.Hour)
	if len(s.tuner.Status().Held) != 0 {
		t.Error("still held")
	}
}

func TestDismissedStaysDismissedUntilItHappensAgain(t *testing.T) {
	s := settled(t)
	s.days(1, 200, 2, quoteFor(60))
	held := s.tuner.Status().Held
	if len(held) != 1 {
		t.Fatalf("held: %+v", held)
	}
	if err := s.tuner.Dismiss(held[0].ID); err != nil {
		t.Fatal(err)
	}
	s.days(1, 200, 2, small)
	if h := s.tuner.Status().Held; len(h) != 0 {
		t.Errorf("back without anything new: %+v", h)
	}
	s.days(0.5, 200, 2, quoteFor(60))
	if h := s.tuner.Status().Held; len(h) != 1 {
		t.Error("should come back when visitors send it again")
	}
}

// A wrong rule must come to light whoever it hurts.
func TestPeopleWhoAreNotRegularsCount(t *testing.T) {
	s := settled(t)
	for d := range 8 {
		for i := range 5 {
			n := 5000 + 50*d + i // new faces every time
			for range 6 {
				s.visitTo("/", n, "")
			}
			s.visit(n, "a&b")
			s.visit(n, "3.5")
		}
		s.days(0.25, 200, 2, small)
	}
	if len(s.tuner.Status().Held) != 1 {
		t.Errorf("forty newcomers were refused and nobody hears of it\n%s", s.log())
	}
	if s.visit(1, "3.5") != 200 {
		t.Errorf("the harmless part wasn't mended: %+v\n%s", s.rule(page), s.log())
	}
}

func TestCookiesAtOneAddressCannotPauseARule(t *testing.T) {
	s := settled(t)
	for i := range 12 {
		for _, v := range []string{"3.5", "-1", "2026-01-01"} {
			s.visitFrom("n_00000000000000ff", 6000+i, v)
		}
	}
	s.step(time.Hour)
	if r := s.rule(page); r.Lenient || s.visit(1, "3.5") != 403 {
		t.Errorf("%+v\n%s", r, s.log())
	}
}

func TestAHabitOfHundredsIsBelieved(t *testing.T) {
	s := settled(t)
	s.days(2, 260, 1, quoteFor(220)) // 110 networks
	if s.visit(1, "a&b") != 200 || s.visit(1, "<b>") != 403 {
		t.Errorf("%+v\n%s", s.rule(page), s.log())
	}
}

func TestATrustedSourceCanTeachARuleInForce(t *testing.T) {
	s := settled(t)
	s.visitAs(900, "a;b", true)
	s.step(time.Hour)
	if s.visit(1, "c;d") != 200 || s.visit(1, "<b>") != 403 {
		t.Errorf("%+v\n%s", s.rule(page), s.log())
	}
}

func TestOperatorHasTheLastWord(t *testing.T) {
	s := settled(t)
	var old int
	for _, c := range s.tuner.Status().Log {
		if c.Rule == page && strings.Contains(c.What, "shadow") {
			old = c.Version
		}
	}
	if err := s.tuner.Rollback(old); err != nil {
		t.Fatal(err)
	}
	s.pol.Reload()
	if m := s.mode(page); m != policy.Shadow {
		t.Fatalf("after rolling back to %d: %s\n%s", old, m, s.log())
	}
	s.restart()
	s.days(5, 200, 2, small)
	if m := s.mode(page); m != policy.Shadow {
		t.Errorf("the tuner undid the rollback: %s", m)
	}
	s.days(16, 200, 2, small)
	if m := s.mode(page); m != policy.Block {
		t.Errorf("three weeks later the rule should have made its way again: %s", m)
	}
	if err := s.tuner.Rollback(1); err != nil { // from before there were any rules worth the name
		t.Fatal(err)
	}
	s.days(20, 200, 2, small)
	if m := s.mode(page); m != policy.Block {
		t.Errorf("a rule newer than the version returned to never came back: %s\n%s", m, s.log())
	}
	if s.tuner.Rollback(99999) == nil {
		t.Error("rolled back to a version that never was")
	}

	s = settled2(t)
	if err := s.tuner.Pin(page, true); err != nil {
		t.Fatal(err)
	}
	s.restart()
	s.days(3, 200, 2, longFor10)
	if s.visit(3, "1234567") != 403 {
		t.Error("a pinned rule changed")
	}
	if s.tuner.Pin("GET /nothing|query:x", true) == nil {
		t.Error("pinned a rule that isn't there")
	}
	s.tuner.Pin(page, false)

	s.tuner.Freeze(true)
	s.restart()
	v := s.pol.Current().Version
	s.days(3, 200, 2, longFor10)
	if s.pol.Current().Version != v {
		t.Error("a frozen tuner changed the policy")
	}
	s.tuner.Freeze(false)
	s.days(2, 200, 2, longFor10)
	if s.visit(3, "1234567") != 200 {
		t.Error("didn't pick up again after the freeze")
	}
}

// settled2 is settled for a test that already runs in parallel.
func settled2(t *testing.T) *site {
	s := &site{t: t, cfg: config.Default(), now: time.Date(2026, 3, 2, 0, 0, 0, 0, time.UTC), reply: func(string) int { return 200 }}
	s.cfg.Upstream, s.cfg.DataDir = "http://127.0.0.1:1", t.TempDir()
	s.cfg.Validate()
	s.clock.set(s.now)
	s.w, _ = events.NewWriter(filepath.Join(s.cfg.DataDir, "events"), s.clock.get, 1<<30)
	t.Cleanup(func() { s.w.Close() })
	s.pol = policy.NewStore(filepath.Join(s.cfg.DataDir, "policy", "current.json"))
	s.restart()
	s.days(6, 200, 2, small)
	return s
}

func TestDeclaredFieldsStartInShadow(t *testing.T) {
	s := newSite(t)
	m := &mapper.Result{Fields: []mapper.Field{
		{Route: "GET /search", Name: "query:page", Types: []features.Type{features.Int}, Source: "openapi"},
		{Route: "GET /search", Name: "query:q", Source: "form"},
	}}
	if err := m.Save(s.cfg.DataDir); err != nil {
		t.Fatal(err)
	}
	s.step(time.Hour)
	if s.mode(page) != policy.Shadow || s.rule("GET /search|query:q") != nil {
		t.Errorf("%+v", s.pol.Current().Routes["GET /search"])
	}
	if k := s.pol.Current().Routes["GET /search"].Known; len(k) != 1 || k[0] != "query:q" {
		t.Errorf("known: %v", k)
	}
}

func TestAPinnedRuleRecoversFromAPause(t *testing.T) {
	s := settled(t)
	s.tuner.Pin(page, true)
	b, _ := breaker.Load(proxy.BreakerPath(s.cfg))
	s.trip(b)
	s.days(3, 200, 2, small)
	if r := s.rule(page); r.Lenient {
		t.Error("a pinned rule was changed")
	}
	s.tuner.Pin(page, false)
	s.days(3, 200, 2, small)
	if r := s.rule(page); b.Open(page, r.Rev) || r.Lenient || r.Mode != policy.Block {
		t.Errorf("still paused after unpinning: %+v\n%s", r, s.log())
	}
}

// Pages whose names turn out to be data are merged, along with their rules. A
// rule the operator has pinned must not disappear that way.
func TestPinnedRulesAreNotMergedAway(t *testing.T) {
	const pinned = "GET /shop/search|query:n"
	s := newSite(t)
	os.WriteFile(filepath.Join(s.cfg.DataDir, "policy", "current.json"),
		[]byte(`{"version":3,"routes":{"GET /shop/search":{"fields":{"query:n":{"mode":"block","rev":1,"types":["int"],"max_len":4}}}}}`), 0o600)
	s.restart()
	if err := s.tuner.Pin(pinned, true); err != nil {
		t.Fatal(err)
	}
	browse := func() {
		for range 2 {
			for n := range 100 {
				for k := range 6 {
					i := (n*3 + k) % 300
					s.visitTo("/shop/"+string([]byte{'a' + byte(i%26), 'a' + byte(i/26), 'x'}), n, "")
				}
			}
			s.step(13 * time.Hour)
		}
		s.step(31 * time.Hour)
	}
	browse()
	if s.mode(pinned) != policy.Block || len(s.pol.Current().Collapse) != 0 {
		t.Errorf("%s, collapse %v", s.mode(pinned), s.pol.Current().Collapse)
	}
	s.tuner.Pin(pinned, false)
	browse()
	if c := s.pol.Current().Collapse; len(c) != 1 || s.mode("GET /shop/{any}|query:n") != policy.Block {
		t.Errorf("without the pin the pages should be merged and keep the rule: %v\n%s", c, s.log())
	}
}

func TestPinsAndFreezeSurviveADamagedState(t *testing.T) {
	s := settled(t)
	s.tuner.Pin(page, true)
	s.tuner.Freeze(true)
	os.WriteFile(filepath.Join(s.cfg.DataDir, "tuner", "state.json"), []byte("{oops"), 0o600)
	s.restart()
	st := s.tuner.Status()
	if !st.Frozen || !st.Rules[page].Pinned || st.Rules[page].Rule.Mode != policy.Block {
		t.Errorf("frozen %t, %+v", st.Frozen, st.Rules[page])
	}
}

func TestACrashBetweenPolicyAndState(t *testing.T) {
	s := newSite(t)
	s.days(1.5, 200, 2, small)
	state := filepath.Join(s.cfg.DataDir, "tuner", "state.json")
	for s.mode(page) != policy.Shadow {
		s.days(0.25, 200, 2, small)
	}
	// As if the policy had been written, but the state only half-way.
	b, _ := os.ReadFile(state)
	os.WriteFile(state, []byte(regexp.MustCompile(`"born":\d+`).ReplaceAllString(string(b), `"born":0`)), 0o600)
	s.restart()
	s.days(3, 200, 2, small)
	if m := s.mode(page); m != policy.Block {
		t.Errorf("%s\n%s", m, s.log())
	}
}

func TestRuleCountIsLimited(t *testing.T) {
	s := newSite(t)
	for i := range 6 {
		for p := range 120 {
			route := fmt.Sprintf("/p%c%c", 'a'+p%26, 'a'+p/26)
			for k := range 2 {
				var names []string
				for f := range 150 {
					names = append(names, fmt.Sprintf("j%c%c%c", 'a'+k, 'a'+f%26, 'a'+f/26))
				}
				s.junk(route, 3000+i, names)
			}
		}
		if i == 2 {
			s.step(13 * time.Hour)
		}
	}
	s.step(40 * time.Hour)
	s.days(4, 200, 2, small)
	if n := len(s.tuner.Status().Rules); n > maxLearned {
		t.Errorf("%d rules", n)
	}
	if m := s.mode(page); m != policy.Block {
		t.Errorf("the real rule is in %s\n%s", m, s.log()[:min(2000, len(s.log()))])
	}
}

func TestCommandsDoNotWaitForAStep(t *testing.T) {
	s := settled(t)
	s.tuner.stepping.Lock() // a step that takes its time
	defer s.tuner.stepping.Unlock()
	done := make(chan error, 1)
	go func() { done <- s.tuner.Freeze(true) }()
	select {
	case err := <-done:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("freeze waited for the step to finish")
	}
}

// A password has no shape to learn, but it still belongs to its form.
func TestPasswordsAreKnownFields(t *testing.T) {
	s := newSite(t)
	for range 8 {
		for n := range 60 {
			s.send(n, "POST", "/login", "form:password", "hunter2")
		}
		s.step(6 * time.Hour)
	}
	r := s.pol.Current().Routes["POST /login"]
	if r == nil || !slices.Contains(r.Known, "form:password") || r.Fields["form:password"] != nil {
		t.Errorf("%+v", r)
	}
}

func TestLostStateIsRebuiltWithoutLoosening(t *testing.T) {
	s := settled(t)
	os.RemoveAll(filepath.Join(s.cfg.DataDir, "tuner"))
	s.restart()
	s.step(time.Hour)
	if m := s.mode(page); m != policy.Block {
		t.Errorf("after losing its state the tuner put the rule in %s", m)
	}
}

func TestOperatorsOwnSettingsSurvive(t *testing.T) {
	s := newSite(t)
	os.MkdirAll(filepath.Join(s.cfg.DataDir, "policy"), 0o700)
	os.WriteFile(filepath.Join(s.cfg.DataDir, "policy", "current.json"), []byte(`{"version":4,"decoys":["/old-admin"],"exclusions":[{"rule":942100,"route":"/x"}]}`), 0o600)
	s.restart()
	s.days(3, 200, 1, small)
	p := s.pol.Current()
	if p.Version <= 4 || len(p.Decoys) != 1 || p.Decoys[0] != "/old-admin" || len(p.Exclusions) != 1 || s.mode(page) == policy.Learn {
		t.Errorf("%+v", p)
	}
}

// oppose is a value that the attack rules recognised, next to being unusual.
func (s *site) oppose(n int, value string, foreign bool) {
	s.w.Write(events.Event{T: s.now, Ref: events.NewRef(s.now), Client: fmt.Sprintf("c_%016x", n+1), Addr: fmt.Sprintf("a_%016x", n+1), Net: fmt.Sprintf("n_%016x", n/2+1),
		Est: n < 5000, Action: "baseline", Method: "GET", Route: "/search", Status: 403, Policy: s.pol.Current().Version, Rules: []int{942190}, Points: 5, Foreign: foreign,
		Fields: []events.Field{{Loc: "query", Name: "page", Features: ex.Extract("page", value)}},
		Mis:    []policy.Mismatch{{Rule: page, Rev: s.rule(page).Rev, Kind: "attack", Risky: true, Mode: policy.Block}}})
}

// The second opinion can be wrong about a field. Then it has no say there for a
// while, and the rule itself stays as it is.
func TestASecondOpinionThatRefusesRegularsIsDropped(t *testing.T) {
	newcomers := func(n int) (out []int) {
		for i := range n {
			out = append(out, 5001+2*i)
		}
		return out
	}
	for _, c := range []struct {
		name          string
		who           []int
		foreign       bool
		dropped, asks bool
	}{
		{"one regular, once", []int{1}, false, false, false},
		{"one regular, often", []int{1, 1, 1}, false, false, true},
		{"three in one or two networks", []int{2, 3, 4}, false, false, true},
		{"three regulars", []int{1, 9, 17}, false, true, false},
		{"three regulars with three texts each", []int{1, 9, 17, 1, 9, 17, 1, 9, 17}, false, true, false},
		{"three regulars, sent by another website", []int{1, 9, 17}, true, false, false},
		{"regulars everywhere who come back from paying", []int{1, 9, 17, 25, 33, 41, 49, 57, 65, 73}, true, true, false},
		{"five invented visitors", newcomers(5), false, false, false},
		{"a crowd of newcomers", newcomers(12), false, true, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := settled(t)
			for _, n := range c.who {
				for range 6 {
					if n > 5000 {
						s.visit(n, "3")
					}
				}
			}
			before := *s.rule(page)
			for i, n := range c.who {
				s.oppose(n, []string{"select 5 from 1", "f(x) {y}", "<b> = 7"}[i/3%3], c.foreign)
			}
			s.step(6 * time.Hour)
			r, held := s.rule(page), s.tuner.Status().Held
			if r.Alone != c.dropped || (len(held) == 1) != c.asks {
				t.Fatalf("dropped: %t, asks: %+v\n%s", r.Alone, held, s.log())
			}
			if !same(*r, before) || r.Mode != policy.Block || r.Rev != before.Rev {
				t.Errorf("the rule itself changed: %+v, was %+v", *r, before)
			}
			if c.asks {
				if err := s.tuner.Accept(held[0].ID); err != nil {
					t.Fatal(err)
				}
				s.step(6 * time.Hour)
				s.days(31, 20, 1, small)
				if !s.rule(page).Alone || len(s.tuner.Status().Held) != 0 {
					t.Errorf("the operator's answer didn't last\n%s", s.log())
				}
			}
			if c.dropped {
				s.days(29, 20, 1, small)
				if !s.rule(page).Alone {
					t.Error("asked again too soon")
				}
				s.days(2, 20, 1, small)
				if s.rule(page).Alone {
					t.Errorf("never asked again\n%s", s.log())
				}
			}
		})
	}
}

// What the operator said about second opinions outlives trouble with the tuner's
// memory, and goes back with a rollback.
func TestTheOperatorsWordOnSecondOpinions(t *testing.T) {
	s := settled(t)
	before := s.tuner.Status().Version
	for range 3 {
		s.oppose(1, "select 5 from 1", false)
	}
	s.step(6 * time.Hour)
	held := s.tuner.Status().Held
	if len(held) != 1 || !held[0].Opinion {
		t.Fatalf("%+v", held)
	}
	if err := s.tuner.Accept(held[0].ID); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(s.cfg.DataDir, "tuner", "state.json"), []byte("{oops"), 0o600)
	s.restart()
	s.step(6 * time.Hour)
	if !s.rule(page).Alone {
		t.Error("forgotten with the damaged state")
	}
	if err := s.tuner.Rollback(before); err != nil {
		t.Fatal(err)
	}
	s.step(6 * time.Hour)
	if s.rule(page).Alone {
		t.Error("still there after going back")
	}
}

func TestAPinnedRuleCanDoWithoutASecondOpinion(t *testing.T) {
	s := settled(t)
	if err := s.tuner.Pin(page, true); err != nil {
		t.Fatal(err)
	}
	for _, n := range []int{1, 9, 17} {
		s.oppose(n, "select 5 from 1", false)
	}
	s.step(6 * time.Hour)
	if !s.rule(page).Alone {
		t.Error(s.log())
	}
}

func TestRulesKeepTrackOfTheSignsPeopleUse(t *testing.T) {
	s := newSite(t)
	texts := func(p, v int) string { return []string{"red shoes", "size 10-12", "blue lamp"}[(p+v)%3] }
	s.days(4, 60, 2, texts)
	was := *s.rule(page)
	if was.Seen != policy.Plain {
		t.Fatalf("%+v", was)
	}
	s.days(3, 60, 2, func(p, v int) string {
		if p < 12 {
			return "shoes (red)"
		}
		return texts(p, v)
	})
	if r := s.rule(page); r.Seen != policy.Plain|policy.Groups(features.Paren) || r.Rev != was.Rev {
		t.Errorf("seen %b rev %d, was %b rev %d\n%s", r.Seen, r.Rev, was.Seen, was.Rev, s.log())
	}
	s.days(32, 60, 1, texts)
	if r := s.rule(page); r.Seen != policy.Plain {
		t.Errorf("nobody has used it for a month, and it still counts as usual: %b", r.Seen)
	}
}

// On a busy site a handful of invented visitors doesn't decide what is usual.
func TestAFewVisitorsDoNotMakeASignUsual(t *testing.T) {
	s := newSite(t)
	texts := func(p, v int) string { return []string{"red shoes", "size 10-12", "blue lamp"}[(p+v)%3] }
	for range 5 * 4 {
		for n := range 5 {
			for range 5 {
				s.visit(5001+2*n, "i <b it, kids(only) {y}")
			}
		}
		s.days(0.25, 300, 1, texts)
	}
	if r := s.rule(page); r == nil || r.Seen != policy.Plain {
		t.Errorf("%+v\n%s", r, s.log())
	}
}
