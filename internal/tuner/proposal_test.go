package tuner

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"openwaf/internal/events"
	"openwaf/internal/features"
	"openwaf/internal/learn"
	"openwaf/internal/policy"
	"openwaf/internal/request"
)

// sendFrom is send from the network in s.net.
func (s *site) sendFrom(n int, method, path, field, value string) int {
	return s.send(n, method, path, field, value)
}

// send writes one request with a text field, as the proxy would after checking it.
func (s *site) send(n int, method, path, field, value string, rules ...int) int {
	est := n < 5000
	e := events.Event{T: s.now, Ref: events.NewRef(s.now), Client: fmt.Sprintf("c_%016x", n+1), Addr: fmt.Sprintf("a_%016x", n+1), Net: fmt.Sprintf("n_%016x", n/2+1),
		Est: est, Action: "pass", Method: method, Route: request.RouteShape(path), Status: 200, Rules: rules, Points: 5 * len(rules)}
	if s.net != "" {
		e.Net = s.net
	}
	loc, name, _ := strings.Cut(field, ":")
	pol := s.pol.Current()
	e.Policy = pol.Version
	if field != "" {
		f := ex.Extract(name, value)
		e.Fields = []events.Field{{Loc: loc, Name: name, Features: f}}
		v := []policy.Value{{Loc: loc, Name: name, F: f}}
		var page string
		page, e.Mis = pol.Check(method, e.Route, v, nil)
		e.Mis = append(e.Mis, pol.Matches(s.now, page, v)...)
		for _, m := range e.Mis {
			if m.Mode == policy.Block {
				e.Action, e.Status = "baseline", 403
				e.Checked = e.Checked || m.Kind == "pattern"
			}
		}
		if e.Status == 403 && !e.Checked { // the attack rules don't get to see it
			e.Rules, e.Points = nil, 0
		}
	}
	s.w.Write(e)
	return e.Status
}

// market is a site with a sort order, comments and product pages, and some
// attackers who try the comments.
func (s *site) market(days float64) {
	s.t.Helper()
	for range int(days * 4) {
		for n := range 200 {
			for v := range 2 {
				s.send(n, "GET", "/list", "query:sort", []string{"price", "name", "newest"}[(n+v)%3])
			}
			s.send(n, "GET", "/products/"+string([]byte{'a' + byte(n%20), 'x'}), "", "")
			text := []string{"It's great, thanks!", "Fast & cheap; good, really.", "100% happy, {really}!"}[n%3]
			if n%10 == 0 {
				s.send(n, "POST", "/comments", "form:text", text, 942100) // a false alarm of the attack rules
			} else {
				s.send(n, "POST", "/comments", "form:text", text)
			}
		}
		for n := range 8 {
			for _, v := range []string{"${jndi:ldap://x}", "$(id)", "<x>;", "'\"`"} {
				s.send(9000+n, "POST", "/comments", "form:text", v, 944150)
			}
			e := events.Event{T: s.now, Ref: events.NewRef(s.now), Client: fmt.Sprintf("c_%016x", 9000+n+1), Addr: fmt.Sprintf("a_%016x", 9000+n+1), Net: fmt.Sprintf("n_%016x", (9000+n)/2+1),
				Action: "decoy", Reasons: []string{"decoy:/.env"}, Method: "GET", Route: "/.env", Status: 404}
			s.w.Write(e)
		}
		s.step(6 * time.Hour)
	}
}

func (s *site) propose(p Proposal) Filed {
	s.t.Helper()
	p.Why = "test"
	answer := s.tuner.Propose([]Proposal{p})
	if len(answer) != 1 {
		s.t.Fatalf("%v", answer)
	}
	st := s.tuner.Status()
	if strings.HasPrefix(answer[0], "refused") {
		return Filed{Status: "refused", Note: answer[0]}
	}
	return st.Proposals[len(st.Proposals)-1]
}

func (s *site) outcome(id string) Filed {
	for _, f := range s.tuner.Status().Proposals {
		if f.ID == id {
			return f
		}
	}
	return Filed{}
}

const sorting = "GET /list|query:sort"

func TestTightenARule(t *testing.T) {
	s := newSite(t)
	s.market(6)
	if r := s.rule(sorting); r == nil || r.Mode != policy.Block || len(r.Types) != 0 {
		t.Fatalf("setup: %+v\n%s", r, s.log())
	}
	if s.send(9501, "GET", "/list", "query:sort", "two/words") != 200 {
		t.Fatal("setup: text should pass")
	}
	p := s.propose(Proposal{Kind: "tighten", Rule: sorting, Types: []string{"word"}, MaxLen: 20})
	s.market(0.5)
	if got := s.outcome(p.ID); got.Status != "testing" {
		t.Fatalf("%+v", got)
	}
	if s.send(9500, "GET", "/list", "query:sort", "two/words") != 200 {
		t.Error("a rule on trial refused someone")
	}
	s.market(1.5)
	if got := s.outcome(p.ID); got.Status != "in force" || s.send(1, "GET", "/list", "query:sort", "two/words") != 403 || s.send(1, "GET", "/list", "query:sort", "price") != 200 {
		t.Errorf("%+v %+v\n%s", got, s.rule(sorting), s.log())
	}
	s.market(2)
	if r := s.rule(sorting); len(r.Types) != 1 {
		t.Errorf("undone by learning: %+v", r)
	}
}

func TestTighteningThatWouldHurt(t *testing.T) {
	s := newSite(t)
	s.market(6)
	p := s.propose(Proposal{Kind: "tighten", Rule: sorting, Types: []string{"int"}})
	s.market(2.5)
	if got := s.outcome(p.ID); got.Status != "refused" || s.send(1, "GET", "/list", "query:sort", "price") != 200 {
		t.Errorf("%+v\n%s", got, s.log())
	}
	if again := s.propose(Proposal{Kind: "tighten", Rule: sorting, Types: []string{"int"}}); again.Status != "refused" || !strings.Contains(again.Note, "14 days") {
		t.Errorf("the same idea again: %+v", again)
	}
}

// Attackers taught a field to accept anything. The operator decides about them.
func TestAPoisonedFieldIsHeldForTheOperator(t *testing.T) {
	s := newSite(t)
	for range 7 * 4 {
		for n := range 200 {
			s.send(n, "GET", "/list", "query:limit", fmt.Sprint(10+n%50))
			s.send(n, "GET", "/list", "query:limit", "20")
		}
		for n := range 8 {
			for range 5 {
				s.send(300+3*n, "GET", "/", "", "")
			}
			s.send(300+3*n, "GET", "/list", "query:limit", "1 or 1=1;")
		}
		s.step(6 * time.Hour)
	}
	const limit = "GET /list|query:limit"
	if s.send(1, "GET", "/list", "query:limit", "2 or 1=1;") != 200 {
		t.Fatalf("setup: the field isn't poisoned: %+v", s.rule(limit))
	}
	p := s.propose(Proposal{Kind: "tighten", Rule: limit, Types: []string{"int"}, MaxLen: 6})
	for range 8 {
		for n := range 200 {
			s.send(n, "GET", "/list", "query:limit", fmt.Sprint(10+n%50))
		}
		for n := range 8 {
			s.send(300+3*n, "GET", "/list", "query:limit", "1 or 1=1;")
		}
		s.step(6 * time.Hour)
	}
	held := s.tuner.Status().Held
	if len(held) != 1 || held[0].Rule != limit || s.outcome(p.ID).Status != "waiting for you" {
		t.Fatalf("held %+v, proposal %+v\n%s", held, s.outcome(p.ID), s.log())
	}
	if err := s.tuner.Accept(held[0].ID); err != nil {
		t.Fatal(err)
	}
	s.pol.Reload()
	if s.send(1, "GET", "/list", "query:limit", "2 or 1=1;") != 403 || s.send(1, "GET", "/list", "query:limit", "20") != 200 {
		t.Errorf("%+v", s.rule(limit))
	}
}

func TestExcludeAnAttackRule(t *testing.T) {
	s := newSite(t)
	s.market(4)
	good := s.propose(Proposal{Kind: "exclude", Page: "POST /comments", AttackRule: 942100})
	bad := s.propose(Proposal{Kind: "exclude", Page: "POST /comments", AttackRule: 944150})
	never := s.propose(Proposal{Kind: "exclude", Page: "POST /comments", AttackRule: 941100})
	// Set off by ten real visitors, but by eight attackers as well.
	for n := range 10 {
		s.send(n, "POST", "/comments", "form:text", "fine", 942300)
	}
	for n := range 8 {
		s.send(9000+n, "POST", "/comments", "form:text", "fine", 942300)
	}
	s.step(time.Hour)
	mixed := s.propose(Proposal{Kind: "exclude", Page: "POST /comments", AttackRule: 942300})
	s.step(time.Hour)
	if got := s.outcome(mixed.ID); got.Status != "refused" || !strings.Contains(got.Note, "attackers") {
		t.Errorf("%+v", got)
	}
	if s.outcome(good.ID).Status != "in force" || s.outcome(bad.ID).Status != "refused" || s.outcome(never.ID).Status != "refused" {
		t.Errorf("%+v\n%+v\n%+v", s.outcome(good.ID), s.outcome(bad.ID), s.outcome(never.ID))
	}
	if p := s.pol.Current(); !p.Excluded(942100, "/comments") || p.Excluded(944150, "/comments") {
		t.Errorf("%+v", p.Exclusions)
	}
	s.restart()
	s.market(0.5)
	if !s.pol.Current().Excluded(942100, "/comments") {
		t.Error("lost after a restart")
	}
}

func TestBait(t *testing.T) {
	s := newSite(t)
	s.market(2)
	good := s.propose(Proposal{Kind: "add_bait", Path: "/list-admin"})
	page := s.propose(Proposal{Kind: "add_bait", Path: "/List"})
	early := s.propose(Proposal{Kind: "retire_bait", Path: "/dump.sql"})
	for n := range 3 { // too few to settle it
		s.asks(60+2*n, "/backup.sql", true, "decoy:/backup.sql")
	}
	for n := range 6 { // a link in a newsletter leads there
		s.asks(2*n, "/server-status", true, "decoy:/server-status")
		s.asks(20+2*n, "/.git/config", true, "decoy:/.git/config") // no link leads there
		s.asks(40+2*n, "/dump.sql", true)                          // embedded in someone else's website, so not their doing
	}
	s.asks(1, "/wp-login.php", true, "decoy:/wp-login.php") // someone curious
	s.step(time.Hour)
	gone := s.propose(Proposal{Kind: "retire_bait", Path: "/server-status"})
	var keep []Filed
	for _, p := range []string{"/wp-login.php", "/.git/config", "/dump.sql", "/backup.sql"} {
		keep = append(keep, s.propose(Proposal{Kind: "retire_bait", Path: p}))
	}
	s.step(time.Hour)
	for _, p := range keep {
		if got := s.outcome(p.ID); p.ID != "" && got.Status != "refused" {
			t.Errorf("that is no reason to retire bait: %+v", got)
		}
	}
	if got := s.outcome(early.ID); got.Status != "refused" {
		t.Errorf("good bait retired without a reason: %+v", got)
	}
	has := func(at string) bool {
		for _, d := range s.pol.Current().Decoys {
			if strings.EqualFold(d, at) {
				return true
			}
		}
		return false
	}
	if !has("/list-admin") || has("/list") || has("/server-status") || !has("/.env") {
		t.Errorf("%v\n%+v\n%+v\n%+v", s.pol.Current().Decoys, s.outcome(good.ID), s.outcome(page.ID), s.outcome(gone.ID))
	}
	// A broken link that real visitors follow is no bait, though the app has no such page.
	for n := range 3 {
		e := events.Event{T: s.now, Ref: events.NewRef(s.now), Client: fmt.Sprintf("c_%016x", n+1), Addr: fmt.Sprintf("a_%016x", n+1), Net: fmt.Sprintf("n_%016x", n/2+1),
			Est: true, Action: "pass", Method: "GET", Route: "/old-catalogue", Status: 404}
		s.w.Write(e)
	}
	s.step(time.Hour)
	broken := s.propose(Proposal{Kind: "add_bait", Path: "/Old-Catalogue"})
	s.step(time.Hour)
	if got := s.outcome(broken.ID); got.Status != "refused" || has("/old-catalogue") {
		t.Errorf("%+v", got)
	}
	for _, p := range []string{"/", "/a b", "admin", "/x?y=1"} {
		if f := s.propose(Proposal{Kind: "add_bait", Path: p}); f.Status != "refused" {
			t.Errorf("%q: %+v", p, f)
		}
	}
	for i := range 30 { // an attempt to replace all the good bait by junk
		s.propose(Proposal{Kind: "add_bait", Path: "/old-" + string([]byte{'a' + byte(i)})})
		s.propose(Proposal{Kind: "retire_bait", Path: policy.Default().Decoys[i%15]})
	}
	s.step(time.Hour)
	kept := 0
	for _, d := range policy.Default().Decoys {
		if has(d) {
			kept++
		}
	}
	if n := len(s.pol.Current().Decoys); n > 35 || kept < 14 {
		t.Errorf("%d bait paths, %d of them the original ones", n, kept)
	}
}

func TestTemporaryRule(t *testing.T) {
	s := newSite(t)
	s.market(2)
	p := s.propose(Proposal{Kind: "temporary", Page: "POST /comments", Field: "form:text", Signs: []string{"dollar", "brace"}, Days: 10})
	hurts := s.propose(Proposal{Kind: "temporary", Page: "POST /comments", Field: "form:text", Signs: []string{"brace"}, Days: 10})
	nobody := s.propose(Proposal{Kind: "temporary", Signs: []string{"backslash", "percent"}, Days: 10})
	s.step(time.Hour)
	if s.outcome(p.ID).Status != "in force" || s.outcome(hurts.ID).Status != "refused" || s.outcome(nobody.ID).Status != "refused" {
		t.Fatalf("%+v\n%+v\n%+v", s.outcome(p.ID), s.outcome(hurts.ID), s.outcome(nobody.ID))
	}
	if s.send(700, "POST", "/comments", "form:text", "${x} hello") != 200 {
		t.Error("should only raise suspicion on the first day")
	}
	s.market(1.5)
	if s.send(701, "POST", "/comments", "form:text", "${x} hello") != 403 || s.send(1, "POST", "/comments", "form:text", "Cost me $5, great!") != 200 {
		t.Errorf("%+v", s.pol.Current().Temporary)
	}
	for n := range 4 { // real visitors start writing about it
		s.send(10*n, "POST", "/comments", "form:text", "use ${name} here")
	}
	s.step(time.Hour)
	if len(s.pol.Current().Temporary) != 0 {
		t.Errorf("still there: %+v", s.pol.Current().Temporary)
	}
	p = s.propose(Proposal{Kind: "temporary", Page: "POST /comments", Signs: []string{"dollar", "paren", "brace"}, Days: 400})
	if p.Status != "refused" {
		t.Errorf("400 days: %+v", p)
	}
}

func TestMergePages(t *testing.T) {
	s := newSite(t)
	s.market(3)
	good := s.propose(Proposal{Kind: "merge", Path: "/products"})
	bad := s.propose(Proposal{Kind: "merge", Path: "/"})
	few := s.propose(Proposal{Kind: "merge", Path: "/account"})
	s.step(time.Hour)
	s.step(time.Hour)
	if c := s.pol.Current().Collapse; len(c) != 1 || c[0] != "/products/*" || s.outcome(good.ID).Status != "in force" || bad.Status != "refused" || s.outcome(few.ID).Status != "refused" {
		t.Errorf("%v %+v %+v %+v", c, s.outcome(good.ID), bad, s.outcome(few.ID))
	}
}

func TestLimitsOnProposals(t *testing.T) {
	s := newSite(t)
	s.market(1)
	var many []Proposal
	for i := range 100 {
		many = append(many, Proposal{Kind: "add_bait", Path: fmt.Sprintf("/x%c%c", 'a'+i%26, 'a'+i/26), Why: "x"})
	}
	n := 0
	for _, a := range s.tuner.Propose(many) {
		if !strings.HasPrefix(a, "refused") {
			n++
		}
	}
	if n > 20 {
		t.Errorf("%d proposals taken at once", n)
	}
	for _, p := range []Proposal{{Kind: "trust_client"}, {Kind: ""}, {Kind: "tighten", Rule: "GET /nothing|query:x", Types: []string{"int"}}, {Kind: "tighten", Rule: "GET /list|params", Types: []string{"int"}},
		{Kind: "tighten", Rule: sorting, Types: []string{"text"}}, {Kind: "tighten", Rule: sorting}, {Kind: "exclude", Page: "POST /comments"}} {
		if f := s.propose(p); f.Status != "refused" {
			t.Errorf("%+v: %+v", p, f)
		}
	}
	s.tuner.Freeze(true)
	if f := s.propose(Proposal{Kind: "add_bait", Path: "/zzz"}); f.Status != "refused" {
		t.Error("frozen, but still taking proposals")
	}
}

// A merge by which a careless page would loosen a careful one.
func TestMergingMustNotOpenAField(t *testing.T) {
	s := newSite(t)
	for range 7 * 4 {
		for n := range 200 {
			s.send(n, "GET", "/api/order", "query:id", fmt.Sprint(100+n))
			s.send(n, "GET", "/api/order", "query:id", "7")
			for k := range 2 {
				s.send(n, "GET", "/api/"+string([]byte{'a' + byte((n+k)%12), 'x'}), "", "")
			}
		}
		for n := range 12 {
			for range 5 {
				s.send(300+3*n, "GET", "/", "", "")
			}
			s.send(300+3*n, "GET", "/api/help", "query:id", "x; <y> or 1=1")
		}
		s.step(6 * time.Hour)
	}
	const id = "GET /api/order|query:id"
	if s.mode(id) != policy.Block {
		t.Fatalf("setup: %s", s.mode(id))
	}
	p := s.propose(Proposal{Kind: "merge", Path: "/api"})
	for range 3 {
		s.step(time.Hour)
	}
	if got := s.outcome(p.ID); got.Status != "refused" || s.send(1, "GET", "/api/order", "query:id", "1' or 1=1; <x>") != 403 {
		t.Errorf("%+v\n%s", got, s.log())
	}
}

// Forty people in one office use a field in their own way. Nobody else does.
func TestTighteningMustNotRefuseAnOffice(t *testing.T) { otherwise(t, 40, "refused") }

// Four are few enough to be attackers. That is for the operator to say.
func TestAHandfulIsHeld(t *testing.T) { otherwise(t, 4, "waiting for you") }

func otherwise(t *testing.T, office int, status string) {
	s := newSite(t)
	steps := func(n int) (refused int) {
		for range n {
			for n := range 200 {
				s.send(n, "GET", "/list", "query:ref", []string{"alpha", "beta"}[n%2])
				s.send(n, "GET", "/list", "query:ref", "gamma")
			}
			s.net = "n_00000000000000aa"
			for n := range office {
				if s.sendFrom(700+n, "GET", "/list", "query:ref", "our/own reference") == 403 {
					refused++
				}
			}
			s.net = ""
			s.step(6 * time.Hour)
		}
		return
	}
	steps(28)
	p := s.propose(Proposal{Kind: "tighten", Rule: "GET /list|query:ref", Types: []string{"word"}})
	if n := steps(12); n != 0 || s.outcome(p.ID).Status != status {
		t.Errorf("%d refused, %+v", n, s.outcome(p.ID))
	}
	if h := s.tuner.Status().Held; status == "waiting for you" && (len(h) != 1 || h[0].Clients != office) {
		t.Errorf("%+v", h)
	}
}

// People who only turn up after the stricter rule is in force.
func TestATightRuleIsTakenBack(t *testing.T) {
	s := newSite(t)
	s.market(6)
	p := s.propose(Proposal{Kind: "tighten", Rule: sorting, Types: []string{"word"}, MaxLen: 12})
	s.market(2.5)
	if s.outcome(p.ID).Status != "in force" {
		t.Fatalf("setup: %+v", s.outcome(p.ID))
	}
	if r := s.rule(sorting); r.MaxLen != 12 {
		t.Errorf("learning undid the limit: %+v", r)
	}
	s.net = "n_00000000000000aa"
	for n := range 3 {
		if s.sendFrom(n, "GET", "/list", "query:sort", "price/lowest first") != 403 {
			t.Fatal("setup: not refused")
		}
	}
	s.net = ""
	s.step(time.Hour)
	if s.send(1, "GET", "/list", "query:sort", "price/lowest first") != 200 || s.outcome(p.ID).Status != "refused" {
		t.Errorf("%+v\n%s", s.outcome(p.ID), s.log())
	}
}

func TestTheOperatorCanUndoAProposal(t *testing.T) {
	s := newSite(t)
	s.market(4)
	before := s.pol.Current().Version
	x := s.propose(Proposal{Kind: "exclude", Page: "POST /comments", AttackRule: 942100})
	b := s.propose(Proposal{Kind: "add_bait", Path: "/list-admin"})
	p := s.propose(Proposal{Kind: "temporary", Page: "POST /comments", Signs: []string{"dollar", "brace"}, Days: 10})
	s.step(time.Hour)
	for _, f := range []Filed{x, b, p} {
		if s.outcome(f.ID).Status != "in force" {
			t.Fatalf("setup: %+v", s.outcome(f.ID))
		}
		if err := s.tuner.Undo(f.ID); err != nil {
			t.Error(err)
		}
	}
	s.pol.Reload()
	clean := func(when string) {
		t.Helper()
		if c := s.pol.Current(); len(c.Exclusions) != 0 || len(c.Temporary) != 0 || slices.Contains(c.Decoys, "/list-admin") {
			t.Errorf("%s: %+v %+v %v", when, c.Exclusions, c.Temporary, c.Decoys)
		}
	}
	clean("after undoing each")
	if s.tuner.Undo(x.ID) == nil || s.tuner.Undo("P999") == nil {
		t.Error("undid something that wasn't in force")
	}
	if again := s.propose(Proposal{Kind: "add_bait", Path: "/list-admin"}); again.Status != "refused" {
		t.Errorf("the analyst may do right away what the operator has undone: %+v", again)
	}
	s.propose(Proposal{Kind: "exclude", Page: "POST /comments", AttackRule: 942100, Days: 1})
	s.propose(Proposal{Kind: "add_bait", Path: "/list-secret"})
	s.propose(Proposal{Kind: "temporary", Page: "POST /comments", Field: "form:text", Signs: []string{"dollar", "brace"}, Days: 10})
	s.step(time.Hour)
	if err := s.tuner.Rollback(before); err != nil {
		t.Fatal(err)
	}
	s.pol.Reload()
	if slices.Contains(s.pol.Current().Decoys, "/list-secret") {
		t.Error("the rollback left the bait")
	}
	clean("after a rollback")
	s.step(time.Hour)
	s.pol.Reload()
	clean("a step later")
}

func TestHandEditsOfThePolicyStay(t *testing.T) {
	s := newSite(t)
	s.market(4)
	s.propose(Proposal{Kind: "exclude", Page: "POST /comments", AttackRule: 942100})
	s.step(time.Hour)
	path := filepath.Join(s.cfg.DataDir, "policy", "current.json")
	b, _ := os.ReadFile(path)
	var p map[string]any
	json.Unmarshal(b, &p)
	if p["exclusions"] == nil {
		t.Fatal("setup")
	}
	delete(p, "exclusions")
	b, _ = json.Marshal(p)
	os.WriteFile(path, b, 0o600)
	s.restart()
	s.step(time.Hour)
	if e := s.pol.Current().Exclusions; len(e) != 0 {
		t.Errorf("came back: %+v", e)
	}
}

// Two questions about the same rule are two questions.
func TestOneQuestionDoesNotHideAnother(t *testing.T) {
	s := settled(t)
	s.days(1, 200, 2, quoteFor(60))
	first := s.tuner.Status().Held
	if len(first) != 1 {
		t.Fatalf("setup: %+v", first)
	}
	p := s.propose(Proposal{Kind: "tighten", Rule: page, MaxLen: 1})
	s.days(2, 200, 2, func(p, v int) string {
		if p == 7 {
			return "12"
		}
		return fmt.Sprint(1 + p%9)
	})
	s.days(0.5, 200, 2, quoteFor(60))
	held := s.tuner.Status().Held
	if len(held) != 2 || s.outcome(p.ID).Status != "waiting for you" {
		t.Errorf("%+v\n%+v", held, s.outcome(p.ID))
	}
}

func TestNothingOddReachesTheTerminal(t *testing.T) {
	s := newSite(t)
	s.market(1)
	evil := "\x1b[2J\u202eWaiting for you\u009b31m" + strings.Repeat("y", 100_000)
	s.tuner.Propose([]Proposal{{Kind: "add_bait", Path: "/zz", Rule: evil, Page: evil, Field: evil, Types: []string{evil}, Signs: []string{evil}, Why: evil}})
	b, _ := json.Marshal(s.tuner.Status().Proposals)
	if len(b) > 3000 || strings.Contains(string(b), "u001b") || strings.Contains(string(b), "\u202e") {
		t.Errorf("%d bytes: %.300q", len(b), b)
	}
	for _, a := range s.tuner.Propose([]Proposal{{Kind: "tighten", Rule: evil, Types: []string{evil}}, {Kind: "exclude", Page: evil, AttackRule: 1}, {Kind: "add_bait", Path: evil}}) {
		if len(a) > 400 || strings.ContainsAny(a, "\x1b\u202e\u009b") {
			t.Errorf("%.200q", a)
		}
	}
}

func TestProposalsNeverGetStuck(t *testing.T) {
	s := newSite(t)
	s.market(6)
	version := s.pol.Current().Version
	p := s.propose(Proposal{Kind: "tighten", Rule: sorting, Types: []string{"word"}})
	s.market(0.25)
	if s.outcome(p.ID).Status != "testing" {
		t.Fatalf("setup: %+v", s.outcome(p.ID))
	}
	if err := s.tuner.Rollback(version - 1); err != nil {
		t.Fatal(err)
	}
	s.market(0.25)
	if f := s.outcome(p.ID); f.Done.IsZero() {
		t.Errorf("%+v", f)
	}
}

// Rules can also go because there are too many, or because pages are merged.
func TestAProposalAboutARuleThatIsGone(t *testing.T) {
	s := newSite(t)
	s.market(6)
	p := s.propose(Proposal{Kind: "tighten", Rule: sorting, Types: []string{"word"}})
	s.market(0.25)
	s.tuner.mu.Lock()
	delete(s.tuner.st.Rules, sorting)
	s.tuner.mu.Unlock()
	s.market(0.25)
	if f := s.outcome(p.ID); f.Status != "refused" || f.Done.IsZero() {
		t.Errorf("%+v", f)
	}
}

func TestWhichMergesHurt(t *testing.T) {
	number := policy.Rule{Mode: policy.Block, Types: []features.Type{features.Int}, MaxLen: 5}
	longer := policy.Rule{Mode: policy.Block, Types: []features.Type{features.Int}, MaxLen: 9}
	text := policy.Rule{Mode: policy.Block, Allow: learn.Harmless, MaxLen: 64}
	watching := text
	watching.Mode = policy.Shadow
	for name, c := range map[string]struct {
		a, b          policy.Rule
		hurts, strict bool // for merges by code, and for those the analyst asks for
	}{
		"the same": {number, number, false, false}, "only length": {number, longer, false, false},
		"number and text": {number, text, true, true}, "text only watches": {number, watching, true, true},
		"both only watch": {watching, watching, false, false},
	} {
		tu := &Tuner{st: newState()}
		tu.st.Rules["GET /api/a|query:id"], tu.st.Rules["GET /api/b|query:id"] = &Life{Rule: c.a}, &Life{Rule: c.b}
		tu.st.Rules["GET /other|query:id"] = &Life{Rule: text}
		w := &learn.Window{Routes: map[string]*learn.RouteEvidence{}}
		if got := tu.mergeHurts(w, "/api/*", false); (got != "") != c.hurts {
			t.Errorf("%s: %q", name, got)
		}
		if got := tu.mergeHurts(w, "/api/*", true); (got != "") != c.strict {
			t.Errorf("%s, asked for by the analyst: %q", name, got)
		}
	}
}

func TestExclusionsAreLimited(t *testing.T) {
	s := newSite(t)
	for slot := range 16 {
		for n := range 200 {
			s.send(n, "POST", "/comments", "form:text", "It's great, thanks!")
		}
		for n := range 9 { // too few for a page with 200 regulars
			s.send(300+3*n, "POST", "/comments", "form:text", "a", 943100)
		}
		for n := range 30 { // established attackers trip rule after rule
			for k := range 3 {
				s.send(300+3*n, "POST", "/comments", "form:text", "a", 942100+10*((3*slot+k)%10))
			}
		}
		s.step(6 * time.Hour)
	}
	few := s.propose(Proposal{Kind: "exclude", Page: "POST /comments", AttackRule: 943100})
	s.step(time.Hour)
	if got := s.outcome(few.ID); got.Status != "refused" {
		t.Errorf("nine visitors were enough: %+v", got)
	}
	for r := 942100; r < 942200; r += 10 {
		s.propose(Proposal{Kind: "exclude", Page: "POST /comments", AttackRule: r})
	}
	s.step(time.Hour)
	if n := len(s.pol.Current().Exclusions); n != 3 {
		t.Errorf("%d attack rules switched off on one page, want the limit of 3", n)
	}
	s.step(31 * day)
	if n := len(s.pol.Current().Exclusions); n != 0 {
		t.Errorf("%d are still off a month later, without a new reason", n)
	}
}

// Refused by a temporary rule for several wordings, regulars still count.
func TestRegularsCanEndATemporaryRule(t *testing.T) {
	s := newSite(t)
	s.market(2)
	p := s.propose(Proposal{Kind: "temporary", Page: "POST /comments", Signs: []string{"dollar", "brace"}, Days: 10})
	s.market(1.5)
	for n := range 20 {
		for _, v := range []string{"${a}", "${a} & b", "${a}; <c>", `"${a}"`} {
			s.send(n, "POST", "/comments", "form:text", v)
		}
	}
	s.step(time.Hour)
	if len(s.pol.Current().Temporary) != 0 {
		t.Errorf("%+v", s.outcome(p.ID))
	}
	if f := s.propose(Proposal{Kind: "temporary", Page: "POST /comments", Signs: []string{"dollar", "brace"}, Days: 9}); f.Status != "refused" {
		t.Errorf("the same rule for a day less: %+v", f)
	}
}

// An attack that goes on keeps its rule; one that is over doesn't.
func TestATemporaryRuleLastsAsLongAsTheAttack(t *testing.T) {
	s := newSite(t)
	s.market(2)
	p := s.propose(Proposal{Kind: "temporary", Page: "POST /comments", Field: "form:text", Signs: []string{"dollar", "brace"}, Days: 2})
	s.market(5)
	if len(s.pol.Current().Temporary) != 1 || s.send(701, "POST", "/comments", "form:text", "${x} hello") != 403 {
		t.Fatalf("gone in the middle of the attack: %+v\n%s", s.outcome(p.ID), s.log())
	}
	for range 12 * 4 {
		for n := range 50 {
			s.send(n, "POST", "/comments", "form:text", "It's great, thanks!")
		}
		s.step(6 * time.Hour)
	}
	if len(s.pol.Current().Temporary) != 0 || s.outcome(p.ID).Status != "ended" {
		t.Errorf("still there: %+v", s.outcome(p.ID))
	}
}

func TestNegativeNumbersFitAStricterRule(t *testing.T) {
	r, err := tighter(policy.Rule{Allow: learn.Harmless, MaxLen: 64}, Proposal{Types: []string{"int"}, MaxLen: 20})
	if v := r.Check(ex.Extract("x", "-5")); err != nil || v.Kind != "" {
		t.Errorf("%+v %v", v, err)
	}
	r, _ = tighter(policy.Rule{Types: []features.Type{features.Int, features.Word}, MaxLen: 64}, Proposal{Types: []string{"int"}})
	if v := r.Check(ex.Extract("x", "-5")); v.Kind == "" {
		t.Error("looser than the rule before")
	}
}

func (s *site) caughtBefore(n int) { s.asks(n, "/.env", false, "decoy:/.env") }

// Who keeps a temporary rule alive, and who ends it.
func TestNewcomersAndATemporaryRule(t *testing.T) {
	write := func(s *site, n int, v string, rules ...int) int {
		return s.send(n, "POST", "/comments", "form:text", v, rules...)
	}
	for name, c := range map[string]struct {
		days func(s *site, slot int)
		end  string
	}{
		"newcomers write it, and set off no attack rule": {func(s *site, slot int) { write(s, 6000+10*slot, "use ${name} here") }, "refused"},
		"newcomers set off an attack rule with it":       {func(s *site, slot int) { write(s, 6000+10*slot, "${x}", 944150) }, "ended"},
		"three cookies in one network": {func(s *site, slot int) {
			s.net = "n_00000000000000aa"
			for n := range 3 {
				write(s, 7000+n, "${x}", 944150)
				s.caughtBefore(7000 + n)
			}
			s.net = ""
		}, "ended"},
		"attackers in three networks": {func(s *site, slot int) {
			for n := range 3 {
				write(s, 7000+10*n, "${x}", 944150)
				s.caughtBefore(7000 + 10*n)
			}
		}, "in force"},
	} {
		t.Run(name, func(t *testing.T) {
			s := newSite(t)
			s.market(2)
			p := s.propose(Proposal{Kind: "temporary", Page: "POST /comments", Field: "form:text", Signs: []string{"dollar", "brace"}, Days: 2})
			s.step(time.Hour)
			if s.outcome(p.ID).Status != "in force" {
				t.Fatalf("setup: %+v", s.outcome(p.ID))
			}
			for slot := range 8 * 4 {
				for n := range 50 {
					write(s, n, "It's great, thanks!")
				}
				c.days(s, slot)
				s.step(6 * time.Hour)
			}
			if got := s.outcome(p.ID); got.Status != c.end || (len(s.pol.Current().Temporary) == 1) != (c.end == "in force") {
				t.Errorf("%+v\n%s", got, s.log())
			}
		})
	}
}

// Signs that people use in ordinary sentences are no reason for such a rule.
func TestTemporaryRulesNeedAnUnusualSign(t *testing.T) {
	s := newSite(t)
	s.market(2)
	if p := s.propose(Proposal{Kind: "temporary", Page: "POST /comments", Signs: []string{"brace", "semicolon"}, Days: 5}); p.Status == "refused" {
		t.Fatalf("setup: %+v", p)
	}
	for _, signs := range [][]string{{"apostrophe", "quote"}, {"semicolon", "sequence"}, {"pipe", "percent", "dollar"}, {"equals"}} {
		if p := s.propose(Proposal{Kind: "temporary", Page: "POST /comments", Signs: signs, Days: 5}); p.Status != "refused" {
			t.Errorf("%v: %+v", signs, p)
		}
	}
}

// Newcomers who send two words, where regulars always send one.
func TestNewcomersStandAgainstAStricterRule(t *testing.T) {
	for _, when := range []string{"all along", "only during the trial", "only afterwards"} {
		t.Run(when, func(t *testing.T) {
			s := newSite(t)
			someone := 0
			market := func(days float64, newcomers bool) (refused int) {
				for range int(days * 4) {
					if newcomers {
						someone++
						if s.send(6000+10*someone, "GET", "/list", "query:sort", "lowest first") == 403 {
							refused++
						}
					}
					s.market(0.25)
				}
				return
			}
			market(6, when == "all along")
			p := s.propose(Proposal{Kind: "tighten", Rule: sorting, Types: []string{"word"}})
			market(3, when != "only afterwards")
			if got := s.outcome(p.ID); (got.Status == "in force") != (when == "only afterwards") {
				t.Fatalf("%+v\n%s", got, s.log())
			}
			if n := market(3, true); n > 3 {
				t.Errorf("%d of 12 newcomers were refused\n%s", n, s.log())
			}
		})
	}
}

func TestUnansweredQuestionsDoNotStopEverything(t *testing.T) {
	s := newSite(t)
	s.market(1)
	s.tuner.mu.Lock()
	for i := range 60 {
		id := fmt.Sprintf("q%d", i)
		s.tuner.st.Proposals = append(s.tuner.st.Proposals, Filed{ID: id, At: s.now, Proposal: Proposal{Kind: "tighten", Rule: fmt.Sprint(i)}, Status: "waiting for you"})
		s.tuner.st.Held[id] = &Held{ID: id, Rule: fmt.Sprint(i), Next: &policy.Rule{}, Proposal: id, Since: s.now, Last: s.now}
	}
	s.tuner.mu.Unlock()
	if p := s.propose(Proposal{Kind: "add_bait", Path: "/zzz"}); p.Status == "refused" {
		t.Errorf("%+v", p)
	}
	s.step(31 * day)
	if h := s.tuner.Status().Held; len(h) != 0 {
		t.Errorf("%d questions a month later", len(h))
	}
}

func TestTheOperatorCanUndoWhatTheyAccepted(t *testing.T) {
	s := newSite(t)
	s.market(6)
	l := s.tuner.st.Rules[sorting]
	next, _ := tighter(l.Rule, Proposal{Types: []string{"word"}, MaxLen: 20})
	s.tuner.mu.Lock()
	s.tuner.st.Proposals = append(s.tuner.st.Proposals, Filed{ID: "P1", At: s.now, Proposal: Proposal{Kind: "tighten", Rule: sorting}, Status: "waiting for you"})
	s.tuner.st.Held["q"] = &Held{ID: "q", Rule: sorting, Next: &next, Proposal: "P1", Since: s.now, Last: s.now}
	s.tuner.mu.Unlock()
	if err := s.tuner.Accept("q"); err != nil {
		t.Fatal(err)
	}
	s.pol.Reload()
	s.step(time.Hour)
	for n := range 3 { // the people it was accepted against don't get to end it
		if s.send(10*n, "GET", "/list", "query:sort", "price or 1=1") != 403 {
			t.Fatal("setup: not in force")
		}
	}
	s.step(time.Hour)
	if s.send(1, "GET", "/list", "query:sort", "price or 1=1") != 403 {
		t.Errorf("undone by those it is against: %s", s.rule(sorting))
	}
	if err := s.tuner.Undo("P1"); err != nil {
		t.Error(err)
	}
	s.pol.Reload()
	if s.send(1, "GET", "/list", "query:sort", "two/words") != 200 {
		t.Errorf("%s", s.rule(sorting))
	}
}

func TestRemarksOfTheOldAIAreDropped(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	os.WriteFile(path, []byte(`{"rules":{},"notes":[{"text":"x"}],"proposals":[{"id":"P1","kind":"note","status":"in force"},{"id":"P2","kind":"advise","status":"in force"},{"id":"P3","kind":"add_bait","path":"/x","status":"in force"}]}`), 0o600)
	s, found, err := loadState(path)
	if err != nil || !found || len(s.Proposals) != 1 || s.Proposals[0].ID != "P3" || s.Added == nil {
		t.Errorf("%+v %v", s, err)
	}
}

// One regular who sends a number where words go must not turn everyone else's
// two words into an attack.
func TestANumberAmongWordsChangesNothing(t *testing.T) {
	old := policy.Rule{Mode: policy.Block, Types: []features.Type{features.Email, features.Word}, MaxLen: 64}
	next, risky := merge(old, policy.Rule{Types: []features.Type{features.Int}, MaxLen: 64})
	if v := next.Check(ex.Extract("x", "John Smith")); risky || v.Risky || next.Check(ex.Extract("x", "12345")).Kind != "" {
		t.Errorf("%+v %+v", next, v)
	}
}

// Newcomers have written the same without setting off an attack rule, so it
// isn't only attackers who do.
func TestNewcomersBeforeATemporaryRule(t *testing.T) {
	s := newSite(t)
	s.market(1)
	s.send(6000, "POST", "/comments", "form:text", "use ${name} here")
	s.market(1)
	p := s.propose(Proposal{Kind: "temporary", Page: "POST /comments", Field: "form:text", Signs: []string{"dollar", "brace"}, Days: 2})
	s.step(time.Hour)
	if got := s.outcome(p.ID); got.Status != "refused" {
		t.Errorf("%+v", got)
	}
}

// A regular gets a single word accepted where email addresses go. That must not
// make code look harmless to the rule.
func TestAWordDoesNotOpenTheDoorForCode(t *testing.T) {
	s := newSite(t)
	const email = "POST /login|form:user_email"
	login := func(slots int, odd ...string) (last int) {
		for range slots {
			for n := range 200 {
				for range 2 {
					s.send(n, "POST", "/login", "form:user_email", fmt.Sprintf("person%d@example.com", n))
				}
			}
			for i, v := range odd {
				last = s.send(300+10*i, "POST", "/login", "form:user_email", v)
			}
			s.step(6 * time.Hour)
		}
		return
	}
	login(6 * 4)
	if s.mode(email) != policy.Block {
		t.Fatalf("setup: %s\n%s", s.mode(email), s.log())
	}
	login(4, "abc")
	if s.send(300, "POST", "/login", "form:user_email", "abc") != 200 {
		t.Fatalf("setup: %s\n%s", s.rule(email), s.log())
	}
	same := []string{"1 or 1=1", "1 or 1=1", "1 or 1=1", "1 or 1=1", "1 or 1=1", "1 or 1=1", "1 or 1=1"}
	if code := login(4*4, same...); code != 403 {
		t.Errorf("%s\n%s", s.rule(email), s.log())
	}
	// The same after some have sent harmless words with a space.
	login(4*4, "john smith", "ann lee", "bo li", "cy ma", "di xu", "ed wu", "fay ho")
	if s.send(390, "POST", "/login", "form:user_email", "1 or 1=1") != 403 {
		t.Errorf("%s\n%s", s.rule(email), s.log())
	}
}

// The old rule let an apostrophe pass, so regulars who are refused for one now
// bring it back.
func TestAnApostropheBringsTheOldRuleBack(t *testing.T) {
	s := newSite(t)
	s.market(6)
	p := s.propose(Proposal{Kind: "tighten", Rule: sorting, Types: []string{"word"}})
	s.market(2.5)
	if s.outcome(p.ID).Status != "in force" || s.send(10, "GET", "/list", "query:sort", "d'avant") != 403 {
		t.Fatalf("setup: %+v", s.outcome(p.ID))
	}
	s.send(20, "GET", "/list", "query:sort", "d'avant")
	s.step(time.Hour)
	if s.send(10, "GET", "/list", "query:sort", "d'avant") != 200 {
		t.Errorf("%s\n%s", s.rule(sorting), s.log())
	}
}

// Unknown attackers are refused by a temporary rule. That they are unknown
// doesn't make them honest.
func TestUnknownAttackersDoNotEndATemporaryRule(t *testing.T) {
	s := newSite(t)
	s.market(2)
	p := s.propose(Proposal{Kind: "temporary", Page: "POST /comments", Field: "form:text", Signs: []string{"dollar", "brace"}, Days: 10})
	for slot := range 4 * 4 {
		s.market(0.25)
		for n := range 4 {
			s.send(6000+100*slot+10*n, "POST", "/comments", "form:text", "${jndi:ldap://x}", 944150)
		}
	}
	if got := s.outcome(p.ID); got.Status != "in force" {
		t.Errorf("%+v\n%s", got, s.log())
	}
}

func TestRetiredBaitComesBack(t *testing.T) {
	s := newSite(t)
	s.market(2)
	for n := range 6 {
		s.asks(2*n, "/dump.sql", true, "decoy:/dump.sql")
	}
	s.step(time.Hour)
	p := s.propose(Proposal{Kind: "retire_bait", Path: "/dump.sql"})
	s.step(time.Hour)
	if slices.Contains(s.pol.Current().Decoys, "/dump.sql") {
		t.Fatalf("setup: %+v", s.outcome(p.ID))
	}
	s.step(32 * day)
	if !slices.Contains(s.pol.Current().Decoys, "/dump.sql") || s.outcome(p.ID).Status != "ended" {
		t.Errorf("%+v", s.outcome(p.ID))
	}
}

func TestUndoingTheEndOfLearnedBait(t *testing.T) {
	s := newSite(t)
	s.market(1)
	s.propose(Proposal{Kind: "add_bait", Path: "/list-admin"})
	s.step(time.Hour)
	p := s.propose(Proposal{Kind: "retire_bait", Path: "/list-admin"})
	s.step(time.Hour)
	if slices.Contains(s.pol.Current().Decoys, "/list-admin") {
		t.Fatal("setup")
	}
	if err := s.tuner.Undo(p.ID); err != nil {
		t.Fatal(err)
	}
	s.pol.Reload()
	if !slices.Contains(s.pol.Current().Decoys, "/list-admin") {
		t.Error("says it is undone, but isn't")
	}
}
