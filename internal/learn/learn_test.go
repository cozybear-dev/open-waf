package learn

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"openwaf/internal/events"
	"openwaf/internal/features"
	"openwaf/internal/policy"
	"openwaf/internal/request"
)

var t0 = time.Date(2026, 3, 2, 0, 0, 0, 0, time.UTC)
var ex = features.New([]byte("k"))

// bench writes events and reads them back through a Store.
type bench struct {
	t      *testing.T
	dir    string
	mu     sync.Mutex // the event writer reads the time too
	now    time.Time
	w      *events.Writer
	store  *Store
	client int
}

func newBench(t *testing.T) *bench {
	b := &bench{t: t, dir: t.TempDir(), now: t0}
	var err error
	if b.w, err = events.NewWriter(filepath.Join(b.dir, "events"), func() time.Time { b.mu.Lock(); defer b.mu.Unlock(); return b.now }, 1<<30); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { b.w.Close() })
	b.open()
	return b
}

func (b *bench) open() {
	b.t.Helper()
	var err error
	if b.store, err = Open(filepath.Join(b.dir, "learn")); err != nil {
		b.t.Fatal(err)
	}
}

type who struct {
	key, net string
	est      bool
}

// person n is a browser in network n/perNet.
func person(n, perNet int) who {
	return who{key: fmt.Sprintf("c_%016x", n+1), net: fmt.Sprintf("n_%016x", n/perNet+1)}
}

func (b *bench) send(p who, method, path string, kv ...string) *events.Event {
	e := &events.Event{T: b.now, Ref: events.NewRef(b.now), Client: p.key, Addr: "a_" + p.key[2:], Net: p.net, Est: p.est, Action: "pass", Method: method, Status: 200,
		Route: request.RouteShape(path)}
	for i := 0; i+1 < len(kv); i += 2 {
		loc, name, _ := strings.Cut(kv[i], ":")
		e.Fields = append(e.Fields, events.Field{Loc: loc, Name: name, Features: ex.Extract(name, kv[i+1])})
	}
	return e
}

func (b *bench) write(es ...*events.Event) {
	for _, e := range es {
		b.w.Write(*e)
	}
}

// browse makes a person look like a real visitor: a few good requests.
func (b *bench) browse(p who) {
	for range 5 {
		b.write(b.send(p, "GET", "/"))
	}
}

func (b *bench) pass(d time.Duration) { b.w.Sync(); b.skip(d); b.w.Sync() }

func (b *bench) skip(d time.Duration) { b.mu.Lock(); b.now = b.now.Add(d); b.mu.Unlock() }

func (b *bench) window() *Window {
	b.t.Helper()
	b.pass(11 * time.Minute)
	if _, err := b.store.Ingest(filepath.Join(b.dir, "events")); err != nil {
		b.t.Fatal(err)
	}
	w, err := b.store.Window(b.now)
	if err != nil {
		b.t.Fatal(err)
	}
	return w
}

// habit has n people send a field over a day, one value each, then waits until
// the events are old enough to count.
func (b *bench) habit(n int, method, path, field string, value func(i int) string) {
	for i := range n {
		if i == n/2 {
			b.pass(13 * time.Hour)
		}
		p := person(i, 2)
		b.browse(p)
		b.write(b.send(p, method, path, field, value(i)))
	}
	b.pass(31 * time.Hour)
}

func (b *bench) rule(route, field string) *policy.Rule {
	b.t.Helper()
	w := b.window()
	r := w.Routes[route]
	if r == nil || r.Fields[field] == nil {
		b.t.Fatalf("no evidence for %s %s", route, field)
	}
	return Derive(r.Fields[field], w.Need)
}

func TestRulesPeopleWouldExpect(t *testing.T) {
	pick := func(vs ...string) func(int) string { return func(i int) string { return vs[i%len(vs)] } }
	names := pick("Ann", "Mary Jones", "Zoë", "Jean-Luc", "李小龙")
	for _, c := range []struct {
		what       string
		value      func(int) string
		ok, attack []string
	}{
		{"quantity", pick("1", "2", "10"), []string{"3", "999"}, []string{"1 OR 1=1", "1;ls", "sleep(5)"}},
		{"id", func(i int) string { return fmt.Sprintf("%08x-4f89-11d3-9a0c-0305e82c3301", i) }, []string{"3f2504e0-4f89-11d3-9a0c-0305e82c3301"}, []string{"3f2504e0' --", "../x"}},
		{"email", func(i int) string { return fmt.Sprintf("p%d@example.com", i) }, []string{"new.person@mail.example.org"}, []string{"' or 1=1--", "a@b.co'<x>"}},
		{"date", pick("2026-03-01", "2025-12-24"), []string{"2027-01-01"}, []string{"2026-01-01'"}},
		{"name", names, []string{"Bob", "J. R. Smith", "Åsa Öberg"}, []string{"<script>", "a;b", "' OR '1'='1' --", "${x}"}},
		{"address", pick("10 Main St.", "Flat 4, 2 High Rd", "Unit #5"), []string{"99 New Street, York"}, []string{"<img src=x>", "a'--"}},
		{"comment", func(i int) string {
			return []string{"It's great, thanks!", "Good value & fast. 100% happy.", "Nice; would buy again, really.", "He said \"wow\", so I'm happy!"}[i%4]
		}, []string{"5 < 6, isn't it? {smile}", strings.Repeat("Long, but fine. ", 40)}, []string{"a\x00b"}},
	} {
		t.Run(c.what, func(t *testing.T) {
			b := newBench(t)
			b.habit(24, "POST", "/form", "form:x", c.value)
			r := b.rule("POST /form", "form:x")
			if r == nil {
				t.Fatal("no rule")
			}
			for _, v := range c.ok {
				if got := r.Check(ex.Extract("x", v)); got.Kind != "" {
					t.Errorf("%q refused: %+v by %+v", v, got, r)
				}
			}
			for _, v := range c.attack {
				if got := r.Check(ex.Extract("x", v)); got.Kind == "" || !got.Risky || got.Soft {
					t.Errorf("%q: %+v by %+v", v, got, r)
				}
			}
		})
	}
}

func TestNotEnoughEvidence(t *testing.T) {
	b := newBench(t)
	b.habit(4, "POST", "/form", "form:x", func(int) string { return "1" })
	if r := b.rule("POST /form", "form:x"); r != nil {
		t.Errorf("four people are too few: %+v", r)
	}
	b = newBench(t)
	for i := range 30 { // one office
		p := person(i, 100)
		b.browse(p)
		b.write(b.send(p, "POST", "/form", "form:x", "1"))
	}
	b.pass(40 * time.Hour)
	if r := b.rule("POST /form", "form:x"); r != nil {
		t.Errorf("one network is not enough: %+v", r)
	}
	b = newBench(t)
	for i := range 30 { // all within the hour
		p := person(i, 1)
		b.browse(p)
		b.write(b.send(p, "POST", "/form", "form:x", "1"))
	}
	b.pass(40 * time.Hour)
	if r := b.rule("POST /form", "form:x"); r != nil {
		t.Errorf("a burst is not a habit: %+v", r)
	}
}

func TestOneNetworkCountsForThreeAtMost(t *testing.T) {
	b := newBench(t)
	b.habit(400, "GET", "/", "query:v", func(int) string { return "1" }) // a site where 8 people make a habit
	b.skip(-20 * time.Hour)
	for i := range 12 {
		p := person(1000+i, 1)
		if i >= 2 {
			p.net = "n_00000000000000ff" // ten of the twelve share a network
		}
		b.browse(p)
		b.write(b.send(p, "POST", "/form", "form:x", "1"))
		if i == 5 {
			b.pass(13 * time.Hour)
		}
	}
	b.skip(60 * time.Hour)
	if r := b.rule("POST /form", "form:x"); r != nil {
		t.Errorf("one network carried the vote: %+v", r)
	}
}

func TestATrustedSourceIsEnough(t *testing.T) {
	b := newBench(t)
	e := b.send(person(1, 1), "POST", "/form", "form:x", "a;b")
	e.Trusted = true
	b.write(e)
	b.pass(40 * time.Hour)
	r := b.rule("POST /form", "form:x")
	if r == nil || r.Check(ex.Extract("x", "a;c")).Kind != "" || !r.Check(ex.Extract("x", "<b>")).Risky {
		t.Errorf("%+v", r)
	}
}

func TestTooFreshToCount(t *testing.T) {
	b := newBench(t)
	b.habit(24, "POST", "/form", "form:x", func(int) string { return "1" })
	b.pass(40 * time.Hour)
	for i := range 24 {
		p := person(100+i, 1)
		b.browse(p)
		b.write(b.send(p, "POST", "/form", "form:x", "a'b"))
	}
	b.pass(20 * time.Hour)
	if r := b.rule("POST /form", "form:x"); r == nil || len(r.Types) == 0 {
		t.Errorf("values under a day old changed the rule: %+v", r)
	}
}

// Nobody should be refused for being called O'Brien, even if they are the first.
func TestApostrophesAreAlwaysTolerated(t *testing.T) {
	b := newBench(t)
	b.habit(24, "POST", "/form", "form:name", func(i int) string { return []string{"Smith", "Ann Lee"}[i%2] })
	r := b.rule("POST /form", "form:name")
	for _, name := range []string{"O'Brien", "Smith & Sons", `Ann "Red" Lee`} {
		if got := r.Check(ex.Extract("name", name)); !got.Soft {
			t.Errorf("%s: %+v by %+v", name, got, r)
		}
	}
}

func TestRareCharacters(t *testing.T) {
	for _, c := range []struct {
		users      int
		soft, pass bool
	}{{0, false, false}, {5, true, false}, {12, false, true}} {
		b := newBench(t)
		b.habit(400, "POST", "/form", "form:name", func(i int) string {
			if i%33 == 0 && i/33 < c.users {
				return "Smith {Co}"
			}
			return "Smith"
		})
		r := b.rule("POST /form", "form:name")
		got := r.Check(ex.Extract("name", "Lee {Sons}"))
		if got.Soft != c.soft || (got.Kind == "") != c.pass {
			t.Errorf("%d people: %+v by %+v", c.users, got, r)
		}
	}
}

func TestScannersTeachNothing(t *testing.T) {
	b := newBench(t)
	b.habit(24, "GET", "/search", "query:page", func(int) string { return "2" })
	b.skip(-20 * time.Hour)
	for i := range 40 { // one-off requests, answered 200 as many apps do
		b.write(b.send(who{key: fmt.Sprintf("a_%016x", 900+i), net: fmt.Sprintf("n_%016x", 900+i)}, "GET", "/search", "query:page", "2' or 1=1"))
	}
	b.skip(60 * time.Hour)
	if r := b.rule("GET /search", "query:page"); r != nil && !r.Check(ex.Extract("page", "2'")).Risky {
		t.Errorf("one-off requests loosened the rule: %+v", r)
	}
}

func TestFlaggedClientsLoseTheirSay(t *testing.T) {
	b := newBench(t)
	b.habit(24, "POST", "/form", "form:name", func(i int) string {
		if i%2 == 0 {
			return "a&b"
		}
		return "Smith"
	})
	if r := b.rule("POST /form", "form:name"); r.Check(ex.Extract("name", "a&b")).Kind != "" {
		t.Fatalf("setup: %+v", r)
	}
	for i := range 12 {
		e := b.send(person(2*i, 2), "GET", "/.env")
		e.Action, e.Status, e.Reasons = "decoy", 404, []string{"decoy:/.env"}
		b.write(e)
	}
	if r := b.rule("POST /form", "form:name"); r == nil || !r.Check(ex.Extract("name", "a&b")).Risky {
		t.Errorf("attackers' values still count: %+v", r)
	}
}

func TestRefusedAndFailedRequestsDoNotTeach(t *testing.T) {
	b := newBench(t)
	b.habit(24, "POST", "/form", "form:x", func(int) string { return "1" })
	b.skip(-20 * time.Hour)
	for i := range 24 {
		e := b.send(person(i, 2), "POST", "/form", "form:x", "a'b")
		e.Status = 400
		b.write(e)
		e = b.send(person(i, 2), "POST", "/form", "form:x", "c'd")
		e.Status, e.Action = 403, "baseline"
		b.write(e)
	}
	b.skip(60 * time.Hour)
	if r := b.rule("POST /form", "form:x"); r == nil || len(r.Types) != 1 {
		t.Errorf("%+v", r)
	}
}

func TestEachSegmentCountsOnce(t *testing.T) {
	b := newBench(t)
	p := person(1, 1)
	b.now = t0.Add(Period - 5*time.Minute) // one segment, two digests
	for range 5 {
		b.write(b.send(p, "GET", "/a"))
	}
	b.pass(8 * time.Minute)
	for range 5 {
		b.write(b.send(p, "GET", "/a"))
	}
	count := func() int {
		n := 0
		for _, r := range b.window().Routes {
			n += r.N
		}
		return n
	}
	b.pass(30 * time.Hour)
	if n := count(); n != 10 {
		t.Fatalf("%d", n)
	}
	b.open() // a restart
	if n := count(); n != 10 {
		t.Errorf("after a restart: %d", n)
	}
	// A crash after some digests were saved but not all.
	list, _ := filepath.Glob(filepath.Join(b.dir, "learn", "*"))
	if len(list) < 2 {
		t.Fatalf("setup: %v", list)
	}
	for _, f := range list[1:] {
		os.Remove(f)
	}
	b.open()
	if n := count(); n != 10 {
		t.Errorf("after losing a digest: %d", n)
	}
	os.RemoveAll(filepath.Join(b.dir, "learn"))
	b.open()
	if n := count(); n != 10 {
		t.Errorf("rebuilt from events: %d", n)
	}
}

func TestProductPagesCollapse(t *testing.T) {
	b := newBench(t)
	word := func(i int) string { return "item-" + string(rune('a'+i%26)) + string(rune('a'+i/26)) }
	b.habit(120, "GET", "/shop/buy", "query:n", func(int) string { return "1" })
	b.skip(-20 * time.Hour)
	for i := range 120 {
		if i == 60 {
			b.pass(13 * time.Hour)
		}
		p := person(i, 2)
		b.write(b.send(p, "GET", "/products/"+word(i)), b.send(p, "GET", "/about/"+[]string{"us", "jobs", "press"}[i%3]))
	}
	b.skip(60 * time.Hour)
	w := b.window()
	if !slices.Contains(w.Collapse, "/products/*") || len(w.Collapse) != 1 {
		t.Errorf("collapse = %v", w.Collapse)
	}
	if r := w.Routes["GET /products/{any}"]; r == nil || r.N != 120 {
		t.Errorf("%+v", r)
	}
	if w.Routes["GET /about/jobs"] == nil {
		t.Error("a few fixed pages should stay apart")
	}
}

func TestStrangersCannotCollapsePages(t *testing.T) {
	b := newBench(t)
	b.habit(24, "GET", "/account/email", "query:n", func(int) string { return "1" })
	b.skip(-20 * time.Hour)
	for i := range 200 {
		b.write(b.send(who{key: fmt.Sprintf("a_%016x", 900+i), net: fmt.Sprintf("n_%016x", 900+i)}, "GET", "/account/x"+string(rune('a'+i%26))+string(rune('a'+i/26))))
	}
	b.skip(60 * time.Hour)
	if w := b.window(); len(w.Collapse) != 0 {
		t.Errorf("collapse = %v", w.Collapse)
	}
}

func letters(i int) string {
	return string([]byte{'a' + byte(i%26), 'a' + byte(i/26%26), 'a' + byte(i/676%26)})
}

func TestThreeCookiesAtOneAddressTeachNothing(t *testing.T) {
	b := newBench(t)
	b.habit(24, "GET", "/search", "query:page", func(int) string { return "2" })
	b.skip(-20 * time.Hour)
	for i := range 3 {
		b.browse(who{fmt.Sprintf("c_%016x", 900+i), "n_00000000000000ee", true})
		b.write(b.send(who{fmt.Sprintf("c_%016x", 900+i), "n_00000000000000ee", true}, "GET", "/search", "query:page", "1 or 1=1"))
	}
	b.skip(60 * time.Hour)
	if r := b.rule("GET /search", "query:page"); r == nil || !r.Check(ex.Extract("page", "1 or 1=1")).Risky {
		t.Errorf("%+v", r)
	}
}

func TestOneStrangerDoesNotWidenANumber(t *testing.T) {
	b := newBench(t)
	b.habit(24, "GET", "/search", "query:page", func(int) string { return "2" })
	b.skip(-20 * time.Hour)
	b.write(b.send(person(900, 1), "GET", "/search", "query:page", "9f86d081884c7d659a2feaa0c55ad015"))
	b.write(b.send(person(900, 1), "GET", "/search", "query:page", strings.Repeat("9", 40)))
	b.write(b.send(person(900, 1), "GET", "/search", "query:page", "-1"))
	b.skip(60 * time.Hour)
	if r := b.rule("GET /search", "query:page"); r == nil || len(r.Types) != 1 || r.MaxLen > 5 || r.Neg {
		t.Errorf("%+v", r)
	}
}

func TestATrustedSourceSpeaksOnlyForItself(t *testing.T) {
	b := newBench(t)
	e := b.send(person(500, 1), "POST", "/form", "form:x", "plain words")
	e.Trusted = true
	b.write(e)
	b.habit(24, "POST", "/form", "form:x", func(i int) string { return map[bool]string{true: "a;b", false: "plain words"}[i < 3] })
	if r := b.rule("POST /form", "form:x"); r == nil || r.Check(ex.Extract("x", "c;d")).Kind == "" {
		t.Errorf("three strangers got a semicolon accepted because a trusted source once used the field: %+v", r)
	}
}

func TestOneVisitorCannotCollapsePages(t *testing.T) {
	b := newBench(t)
	b.habit(24, "GET", "/account/email", "query:n", func(int) string { return "1" })
	b.skip(-20 * time.Hour)
	p := person(1, 2)
	p.est = true
	b.browse(p)
	for i := range 200 {
		b.write(b.send(p, "GET", "/account/"+letters(i)))
	}
	b.skip(60 * time.Hour)
	if w := b.window(); len(w.Collapse) != 0 {
		t.Errorf("collapse = %v", w.Collapse)
	}
}

func TestRedirectsAreNotPages(t *testing.T) {
	b := newBench(t)
	for i := range 120 {
		if i == 60 {
			b.pass(13 * time.Hour)
		}
		p := person(i, 2)
		b.browse(p)
		e := b.send(p, "GET", "/account/"+letters(i))
		e.Status = 302 // to the login
		b.write(e)
	}
	b.pass(31 * time.Hour)
	if w := b.window(); len(w.Collapse) != 0 {
		t.Errorf("collapse = %v", w.Collapse)
	}
}

func TestJunkCannotCrowdOutRealFields(t *testing.T) {
	b := newBench(t)
	flood := func() {
		var kv []string
		for i := range 400 {
			kv = append(kv, "query:junk"+letters(i), "1")
		}
		b.write(b.send(person(900, 1), "GET", "/search", kv...))
	}
	flood()
	for i := range 24 {
		if i == 12 {
			b.pass(13 * time.Hour)
			flood()
		}
		p := person(i, 2)
		b.browse(p)
		b.write(b.send(p, "GET", "/search", "query:page", "2"))
	}
	b.pass(31 * time.Hour)
	if r := b.rule("GET /search", "query:page"); r == nil {
		t.Error("the real field was never learned")
	}
}

func TestInventedVisitorsDoNotRaiseTheBar(t *testing.T) {
	b := newBench(t)
	for i := range 3000 {
		b.write(b.send(who{key: fmt.Sprintf("t_%016x", i), net: "n_00000000000000dd"}, "GET", "/"))
	}
	if w := b.window(); w.Need != 5 {
		t.Errorf("3000 tokens from one network make %d people the bar", w.Need)
	}
}

// Someone caught trying one attack after another has no say. Someone refused
// again and again for the same name does.
func TestAttackersLoseTheirSay(t *testing.T) {
	b := newBench(t)
	mis := []policy.Mismatch{{Rule: "GET /search|query:page", Kind: "type", Risky: true, Mode: policy.Block}}
	refused := func(p who, values ...string) {
		for _, v := range values {
			e := b.send(p, "GET", "/search", "query:page", v)
			e.Mis, e.Action, e.Status = mis, "baseline", 403
			b.write(e)
		}
	}
	bad, unlucky := person(1, 1), person(2, 1)
	b.browse(bad)
	b.browse(unlucky)
	refused(bad, "1'", "<b>", "a;b", "$(id)")
	refused(unlucky, "O'Brien", "O'Brien", "O'Brien", "O'Brien", "O'Brien")
	w := b.window()
	if w.Person(bad.key).Clean() || !w.Person(unlucky.key).Clean() {
		t.Errorf("attacker clean: %t, unlucky clean: %t", w.Person(bad.key).Clean(), w.Person(unlucky.key).Clean())
	}
}

func TestDigestsStaySmall(t *testing.T) {
	b := newBench(t)
	for i := range 100_000 {
		b.write(b.send(who{key: fmt.Sprintf("a_%016x", i), net: fmt.Sprintf("n_%016x", i/4)}, "GET", "/p/"+letters(i%9000), "query:q", "hello"))
		if i%4000 == 0 {
			b.w.Sync()
		}
	}
	b.window()
	var size int64
	list, _ := filepath.Glob(filepath.Join(b.dir, "learn", "*"))
	for _, f := range list {
		st, _ := os.Stat(f)
		size = max(size, st.Size())
	}
	if size == 0 || size > 20<<20 {
		t.Errorf("largest digest is %d bytes", size)
	}
}

func TestResultsOfARule(t *testing.T) {
	b := newBench(t)
	mis := policy.Mismatch{Rule: "GET /search|query:page", Rev: 4, Kind: "type", Mode: policy.Shadow}
	for i := range 30 {
		p := person(i, 1)
		p.est = i < 10
		e := b.send(p, "GET", "/search", "query:page", "2")
		e.Policy = 6 + i%2
		if i < 3 {
			e.Fields[0].Features = ex.Extract("page", "2.5")
			e.Mis = []policy.Mismatch{mis}
		}
		b.write(e)
	}
	w := b.window()
	got := w.Result("GET /search|query:page", 4, 7)
	if got.N != 15 || len(got.Misses) != 3 {
		t.Fatalf("%d requests, %d misses", got.N, len(got.Misses))
	}
	if m := got.Misses[0]; !m.Est || !m.OK || m.F.Type != features.Decimal || m.Net == 0 {
		t.Errorf("%+v", m)
	}
	if len(w.Result("GET /search|query:page", 5, 7).Misses) != 0 {
		t.Error("misses of an older version of the rule counted")
	}
}

func (b *bench) lost(p who, path string, reasons ...string) {
	e := b.send(p, "GET", path)
	e.Status, e.Reasons = 404, reasons
	b.write(e)
}

func TestAddressesOnlyAttackersAskFor(t *testing.T) {
	b := newBench(t)
	attacker := func(n int) who { return person(1000+n, 1) }
	for n := range 40 {
		for _, p := range []string{"/x.zip", "/y.zip"} {
			b.lost(attacker(n), p)
		}
		if n < 4 {
			b.lost(attacker(n), "/z.zip")
			b.lost(attacker(n), "/a.zip")
		}
		if n < 2 {
			b.lost(attacker(n), "/two.zip")
		}
	}
	b.lost(person(5, 1), "/z.zip") // a stranger
	b.lost(person(6, 1), "/y.zip") // the 41st to ask, so not noted by name
	regular := person(7, 1)
	regular.est = true
	b.lost(regular, "/y.zip") // but regulars always are
	for n := range 40 {
		b.lost(attacker(n), "/.env", "decoy:/.env")
	}
	w := b.window()
	got := w.OnlyAttackers()
	if len(got) != 1 || got["/a.zip"] != 4 {
		t.Errorf("%v", got) // x.zip had more askers than are noted, so someone else may be among them
	}
	if !w.Visited("/y.zip") {
		t.Error("a regular was overlooked")
	}
}

func TestRegularsLedIntoATrap(t *testing.T) {
	b := newBench(t)
	regular := func(n int) who { p := person(n, 1); p.est = true; return p }
	for n := range 3 {
		b.browse(regular(n))
		b.lost(regular(n), "/old-page", "decoy:/old-page")
	}
	for n := range 2 {
		b.browse(regular(10 + n))
		b.lost(regular(10+n), "/admin.bak", "decoy:/admin.bak")
	}
	b.browse(regular(20))
	b.lost(regular(20), "/old-page", "decoy:/old-page")
	b.lost(regular(20), "/.env", "decoy:/.env")
	w := b.window()
	for n := range 3 {
		b.browse(regular(30 + n))
		b.lost(regular(30+n), "/.git/x", "decoy:/.git/x")
		b.browse(regular(40 + n))
		b.lost(regular(40+n), "/dump.sql") // asked for by another website on their behalf
	}
	w = b.window()
	if w.Astray("/.git/x") > 0 || w.Astray("/dump.sql") > 0 || !w.Person(regular(30).key).Bad {
		t.Error("hidden files and other people's links are no reason to retire bait")
	}
	if a, b, c := w.Astray("/old-page"), w.Astray("/admin.bak"), w.Astray("/.env"); a != 3 || b != 0 || c != 0 {
		t.Errorf("old-page %d, admin.bak %d, .env %d", a, b, c)
	}
	for n, bad := range map[int]bool{0: false, 10: true, 20: true} {
		if p := w.Person(regular(n).key); p.Bad != bad {
			t.Errorf("regular %d counts as an attacker: %t", n, p.Bad)
		}
	}
	if got := w.OnlyAttackers(); len(got) != 0 {
		t.Errorf("a trap for regulars would come back: %v", got)
	}
}

func TestAddressesThatOnlyRedirectAreInUse(t *testing.T) {
	b := newBench(t)
	for n := range 5 {
		p := person(n, 1)
		b.browse(p)
		e := b.send(p, "POST", "/cart/add")
		e.Status = 303
		b.write(e)
		a := person(1000+n, 1)
		b.lost(a, "/cart/add")
		b.lost(a, "/.env", "decoy:/.env")
	}
	if w := b.window(); !w.Visited("/cart/add") || w.OnlyAttackers()["/cart/add"] != 0 || w.OnlyAttackers()["/.env"] != 5 {
		t.Errorf("%v", w.OnlyAttackers())
	}
}

func TestAttacksEarnNobodyAGoodName(t *testing.T) {
	b := newBench(t)
	a, h := person(1, 1), person(2, 1)
	for range 30 {
		e := b.send(a, "POST", "/c", "form:text", "${x}")
		e.Rules, e.Points = []int{944150}, 5
		b.write(e, b.send(h, "POST", "/c", "form:text", "hello"))
	}
	w := b.window()
	if p := w.Person(a.key); p == nil || w.Real(p) {
		t.Errorf("thirty attacks make a real visitor: %+v", p)
	}
	if !w.Real(w.Person(h.key)) {
		t.Error("an honest visitor doesn't count")
	}
}

func TestTheAttackedFieldIsNoted(t *testing.T) {
	field := func(name, value string) events.Field {
		return events.Field{Loc: "form", Name: name, Features: ex.Extract(name, value)}
	}
	r := &route{Fields: map[string]map[int]*seen{"form:text": {1: {}, 2: {}, 3: {}}}}
	e := &events.Event{Fields: []events.Field{field("ok", "fine"), field("text", "${x}")}}
	for i := range 10 {
		e.Fields = append(e.Fields, field(fmt.Sprintf("junk%c", 'a'+i), "<"+strings.Repeat("x", 100+i)+">"))
	}
	got := suspicious(e, r)
	if len(got) != 3 || got[0].Name != "text" || got[0].Hash != "" || !got[1].Risky {
		t.Errorf("%+v", got)
	}
	if got := suspicious(&events.Event{}, r); len(got) != 1 || got[0].Name != "" {
		t.Errorf("no fields: %+v", got)
	}
}

func TestOldListsOfAskersMayBeIncomplete(t *testing.T) {
	b := newBench(t)
	for n := range 5 {
		b.lost(person(n, 1), "/x.zip")
		b.lost(person(n, 1), "/.env", "decoy:/.env")
	}
	if got := b.window().OnlyAttackers(); got["/x.zip"] != 5 {
		t.Fatalf("setup: %v", got)
	}
	// The same file, but as an earlier version wrote it.
	at := b.store.periods()[0]
	d := b.store.load(at)
	d.Askers = 0
	if err := b.store.save(d); err != nil {
		t.Fatal(err)
	}
	b.open()
	w, err := b.store.Window(b.now)
	if err != nil {
		t.Fatal(err)
	}
	if got := w.OnlyAttackers(); len(got) != 0 {
		t.Errorf("there may have been others: %v", got)
	}
}

func TestTheNewestHitsAreKept(t *testing.T) {
	defer func(n int) { maxHits = n }(maxHits)
	maxHits = 10
	b := newBench(t)
	for i := range 8 {
		for n := range 4 {
			e := b.send(person(100*i+n, 1), "POST", "/c", "form:text", "<x>")
			e.Rules = []int{i + 1}
			b.write(e)
		}
		b.pass(6 * time.Hour)
	}
	w := b.window()
	if len(w.Hits) != 10 || w.Hits[9].Rules[0] != 8 || w.Hits[0].Rules[0] < 5 {
		t.Errorf("%d hits, the last of rule %v", len(w.Hits), w.Hits[len(w.Hits)-1].Rules)
	}
}

func TestRefusalsAreCounted(t *testing.T) {
	b := newBench(t)
	refuse := func(p who, times int, action string) {
		for range times {
			e := b.send(p, "GET", "/")
			e.Action, e.Status = action, 403
			b.write(e)
		}
	}
	refuse(person(1, 1), 9, "block") // longer than a week ago
	b.pass(8 * 24 * time.Hour)
	regular, baited := person(2, 1), person(3, 1)
	regular.est, baited.est = true, true
	b.browse(regular)
	refuse(regular, 1, "baseline")
	refuse(person(4, 1), 5, "slow")
	refuse(person(4, 1), 2, "strict")
	refuse(person(5, 1), 3, "error") // our trouble, not theirs
	bait := b.send(baited, "GET", "/.env")
	bait.Action, bait.Reasons = "decoy", []string{"decoy:/.env"}
	b.write(bait)
	refuse(baited, 4, "block")
	if got, want := b.window().Refused, (Refusals{Requests: 12, Visitors: 3, Regulars: 1}); got != want {
		t.Errorf("%+v, want %+v", got, want)
	}
}

// Before openwaf told tags and calls apart, they were noted as < and (.
func TestOldEvidenceOfTagsAndCalls(t *testing.T) {
	b := newBench(t)
	b.habit(24, "POST", "/form", "form:html", func(int) string { return `<b>x</b> (see f(1)), "y"` })
	b.window()
	for _, at := range b.store.periods() {
		d := b.store.load(at)
		d.Signs = 0
		for _, r := range d.Routes {
			for _, who := range r.Fields {
				for _, s := range who {
					s.Groups &^= features.Markup | features.Call
				}
			}
		}
		if err := b.store.save(d); err != nil {
			t.Fatal(err)
		}
	}
	if r := b.rule("POST /form", "form:html"); r.Seen&policy.Groups(features.Markup|features.Call) != policy.Groups(features.Markup|features.Call) {
		t.Errorf("%+v", r)
	}
}
