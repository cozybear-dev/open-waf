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
	"openwaf/internal/names"
	"openwaf/internal/policy"
)

// newAnalyzed is a site on which the analyst is at work.
func newAnalyzed(t *testing.T) *site {
	s := newSite(t)
	s.cfg.Analyst = true
	return s
}

// proposed lists what the analyst came up with, as "kind subject".
func (s *site) proposed(kind string) (out []string) {
	for _, f := range s.tuner.Status().Proposals {
		if f.Kind == kind {
			out = append(out, f.Rule+f.Page+f.Path+" "+f.Status)
		}
	}
	return
}

func (s *site) why(kind string) string {
	for _, f := range s.tuner.Status().Proposals {
		if f.Kind == kind {
			return f.Why
		}
	}
	return ""
}

// asks is a request for an address the app doesn't have.
func (s *site) asks(n int, path string, est bool, reasons ...string) {
	e := events.Event{T: s.now, Ref: events.NewRef(s.now), Client: fmt.Sprintf("c_%016x", n+1), Addr: fmt.Sprintf("a_%016x", n+1), Net: fmt.Sprintf("n_%016x", n/2+1),
		Est: est, Action: "pass", Method: "GET", Route: path, Status: 404, Reasons: reasons}
	if len(reasons) > 0 {
		e.Action = "decoy"
	}
	s.w.Write(e)
}

func TestTheAnalystRunsASite(t *testing.T) {
	s := newAnalyzed(t)
	s.market(9)
	r := s.rule(sorting)
	if len(r.Types) != 1 || r.Types[0] != features.Word || r.Mode != policy.Block {
		t.Errorf("sort order: %s %+v, %v\n%s", r.Mode, r, s.proposed("tighten"), s.log())
	}
	if why := s.why("tighten"); !strings.Contains(why, "3 different") {
		t.Errorf("why: %q", why)
	}
	if r := s.rule("POST /comments|form:text"); !r.Free {
		t.Errorf("comments: %+v", r)
	}
	p := s.pol.Current()
	if !p.Excluded(942100, "/comments") || p.Excluded(944150, "/comments") {
		t.Errorf("attack rules switched off: %+v", p.Exclusions)
	}
	if n := len(p.Temporary); n == 0 || n > 4 { // they try four things
		t.Fatalf("temporary rules: %+v %v", p.Temporary, s.proposed("temporary"))
	}
	for _, x := range p.Temporary {
		if x.Page != "POST /comments" || x.Mode != policy.Block {
			t.Errorf("%+v", x)
		}
	}
	if !slices.Contains(p.Collapse, "/products/*") {
		t.Errorf("merged: %v %v", p.Collapse, s.proposed("merge"))
	}
	if s.send(701, "POST", "/comments", "form:text", "${jndi:ldap://y}") != 403 || s.send(701, "GET", "/list", "query:sort", "price; drop") != 403 {
		t.Error("an attack got through")
	}
	for _, v := range []string{"It's great, thanks!", "Fast & cheap; good, really.", "100% happy, 5 < 6!", "Is it (really) $5?"} {
		if s.send(1, "POST", "/comments", "form:text", v) != 200 {
			t.Errorf("refused %q", v)
		}
	}
	for _, f := range s.tuner.Status().Proposals {
		if f.Why == "" {
			t.Errorf("no reason given: %+v", f)
		}
	}
}

// Fields that look regular so far, but aren't made for it.
func TestTheAnalystLeavesTextAlone(t *testing.T) {
	s := newAnalyzed(t)
	cities := []string{"Utrecht", "Paris", "Berlin", "Rome", "Madrid"}
	for range 7 * 4 {
		for n := range 200 {
			s.send(n, "GET", "/stores", "query:city", cities[n%5])
			s.send(n, "GET", "/people", "query:first_name", []string{"Ann", "Bob", "Zoë", "Lin"}[n%4])
			s.send(n, "GET", "/call", "query:phone", fmt.Sprint(30_000_000+n))
			s.send(n, "GET", "/label", "query:color", fmt.Sprintf("shade%c%c", 'a'+n%26, 'a'+n/26)) // always new ones
		}
		s.step(6 * time.Hour)
	}
	if got := s.proposed("tighten"); len(got) != 0 {
		t.Errorf("%v", got)
	}
}

// Attackers taught "limit" to accept anything. The name says what is wrong; the
// operator decides about them.
func TestTheAnalystSpotsAPoisonedField(t *testing.T) {
	s := newAnalyzed(t)
	const limit = "GET /list|query:limit"
	for range 9 * 4 {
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
	held := s.tuner.Status().Held
	if len(held) != 1 || held[0].Rule != limit || held[0].Next == nil || held[0].Advice != "accept" || !strings.Contains(held[0].AdviceWhy, "whole number") {
		t.Fatalf("%+v %v\n%s", held, s.proposed("tighten"), s.log())
	}
	if s.send(1, "GET", "/list", "query:limit", "2 or 1=1;") != 200 {
		t.Error("changed before the operator decided")
	}
}

// Words are a normal thing to send here, whatever the name suggests.
func TestTheNameIsNotTheLastWord(t *testing.T) {
	s := newAnalyzed(t)
	for range 9 * 4 {
		for n := range 200 {
			v := fmt.Sprint(10 + n%50)
			if n%10 == 0 {
				v = "all of them"
			}
			s.send(n, "GET", "/list", "query:limit", v)
			s.send(n, "GET", "/list", "query:limit", v)
		}
		s.step(6 * time.Hour)
	}
	if got, held := s.proposed("tighten"), s.tuner.Status().Held; len(got) != 0 || len(held) != 0 {
		t.Errorf("%v %+v", got, held)
	}
}

func TestBaitFromAttackers(t *testing.T) {
	s := newAnalyzed(t)
	long := strings.Repeat("/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.zip", 3)
	for range 3 * 4 {
		for n := range 200 {
			for range 2 {
				s.send(n, "GET", "/list", "query:sort", "price")
			}
		}
		for n := range 5 {
			for _, p := range []string{"/old-backup.zip", "/shop/export.sql", "/contact", "/old.php", "/summer-sale.zip", "/newsletter.zip", "/favicon.ico", "/.well-known/thing", long + "/a.zip", long + "/b.zip", long + "/c.zip", long + "/d.zip", long + "/e.zip"} {
				s.asks(9000+2*n, p, false)
			}
			s.asks(9000+2*n, "/.env", false, "decoy:/.env")
		}
		s.asks(9100, "/only-one.php", false)
		s.asks(9100, "/.env", false, "decoy:/.env")
		s.asks(3, "/summer-sale.zip", true)    // a regular
		s.asks(7000, "/newsletter.zip", false) // someone unknown
		s.step(6 * time.Hour)
	}
	bait := s.pol.Current().Decoys
	for path, want := range map[string]bool{"/old-backup.zip": true, "/shop/export.sql": true, "/contact": false, "/old.php": false, "/summer-sale.zip": false, "/newsletter.zip": false, "/only-one.php": false, "/favicon.ico": false, "/.well-known/thing": false, "/.env": true} {
		if slices.Contains(bait, path) != want {
			t.Errorf("%s is bait: %t\n%v", path, !want, s.proposed("add_bait"))
		}
	}
	// Later a link leads newcomers there.
	for n := range 4 {
		for range 5 {
			s.send(7100+10*n, "GET", "/list", "query:sort", "price")
		}
		s.send(7200+10*n, "GET", "/list", "query:sort", "price") // and scanners try another
		s.asks(7200+10*n, "/old-backup.zip", false, "decoy:/old-backup.zip")
		s.asks(7100+10*n, "/shop/export.sql", false, "decoy:/shop/export.sql")
	}
	s.market(1.5)
	if bait := s.pol.Current().Decoys; slices.Contains(bait, "/shop/export.sql") || !slices.Contains(bait, "/old-backup.zip") || !slices.Contains(bait, "/.env") {
		t.Errorf("%v\n%v", bait, s.proposed("retire_bait"))
	}
}

// Pages below one path that have nothing to do with each other.
func TestTheAnalystKeepsDifferentPagesApart(t *testing.T) {
	s := newAnalyzed(t)
	for range 4 * 4 {
		for n := range 200 {
			for k := range 3 {
				at := (n + k) % 12
				s.send(n, "GET", "/account/"+string([]byte{'a' + byte(at), 'x'}), "query:"+[]string{"tab", "month", "sort", "q", "from", "to"}[at/2], "7")
			}
		}
		s.step(6 * time.Hour)
	}
	if got := s.proposed("merge"); len(got) != 0 {
		t.Errorf("%v", got)
	}
}

func TestAdviceForTheOperator(t *testing.T) {
	s := settled(t)
	s.cfg.Analyst = true
	s.days(1.5, 200, 2, quoteFor(60))
	h := s.tuner.Status().Held
	if len(h) != 1 || h[0].Advice != "dismiss" || !strings.Contains(h[0].AdviceWhy, "whole number") {
		t.Errorf("%+v", h)
	}
	if s.visit(1, "a&b") != 403 {
		t.Error("advice alone changed the rule")
	}
}

func TestTheAnalystLooksOnceADay(t *testing.T) {
	s := newAnalyzed(t)
	s.market(1)
	first := s.tuner.Status().Looked
	if first.IsZero() {
		t.Fatal("never looked")
	}
	s.step(time.Hour)
	if got := s.tuner.Status().Looked; s.now.Sub(first) < day && !got.Equal(first) {
		t.Errorf("looked again after %s", got.Sub(first))
	}
	s.step(day)
	if got := s.tuner.Status().Looked; got.Equal(first) {
		t.Error("didn't look the next day")
	}
}

func TestTheAnalystCanBeSwitchedOff(t *testing.T) {
	for name, stop := range map[string]func(s *site){"off": func(s *site) { s.cfg.Analyst = false }, "frozen": func(s *site) { s.tuner.Freeze(true) }} {
		t.Run(name, func(t *testing.T) {
			s := newAnalyzed(t)
			stop(s)
			s.market(4)
			if st := s.tuner.Status(); len(st.Proposals) != 0 || !st.Looked.IsZero() {
				t.Errorf("%+v", st.Proposals)
			}
		})
	}
}

// The same evidence has to lead to the same ideas.
func TestTheAnalystIsPredictable(t *testing.T) {
	if racing {
		t.Skip("see newSite")
	}
	t.Parallel()
	ideas := func() string {
		s := setUp(t)
		s.cfg.Analyst = true
		s.market(5)
		var out []string
		for _, f := range s.tuner.Status().Proposals {
			out = append(out, fmt.Sprintf("%s %s %+v", f.ID, f.Status, f.Proposal))
		}
		return strings.Join(out, "\n")
	}
	if a, b := ideas(), ideas(); a != b || a == "" {
		t.Errorf("%s\n\nand then\n\n%s", a, b)
	}
}

// The model takes a house number for a whole number. For weeks all visitors
// agree, and then someone lives at 12a.
func TestAMistakeOfTheModel(t *testing.T) {
	s := newAnalyzed(t)
	const house = "POST /address|form:house_number"
	live := func(days int, odd ...int) (refused int) {
		for range days * 4 {
			for n := range 200 {
				v := fmt.Sprint(1 + n%80)
				if slices.Contains(odd, n) {
					v += "a"
				}
				s.send(n, "POST", "/address", "form:house_number", fmt.Sprint(1+n%80))
				if s.send(n, "POST", "/address", "form:house_number", v) == 403 {
					refused++
				}
			}
			s.step(6 * time.Hour)
		}
		return
	}
	live(6)
	if s.rule(house) == nil {
		t.Fatalf("setup: no rule\n%s", s.log())
	}
	if n := live(4, 7); n == 0 || n > 4 { // they insist for half a day
		t.Errorf("one visitor was refused %d times\n%s", n, s.log())
	}
	if n := live(4, 7, 20, 41); n > 0 {
		t.Errorf("three visitors were refused %d times\n%s", n, s.log())
	}
	if s.send(7, "POST", "/address", "form:house_number", "12a") != 200 {
		t.Errorf("still refused: %+v\n%s", s.rule(house), s.log())
	}
	for _, v := range []string{"12a' or 1=1", "1 or 1=1", "-5", strings.Repeat("1", 80)} {
		if s.send(7, "POST", "/address", "form:house_number", v) != 403 {
			t.Errorf("%q gets in now: %+v", v, s.rule(house))
		}
	}
}

// Everyone has typed plain digits so far.
func TestFieldsThatCanHoldMoreThanSeen(t *testing.T) {
	s := newAnalyzed(t)
	const phone, amount = "POST /address|form:phone", "POST /address|form:quantity"
	for range 6 * 4 {
		for n := range 200 {
			for range 2 {
				s.send(n, "POST", "/address", "form:phone", fmt.Sprint(612_000_000+n))
				s.send(n, "POST", "/address", "form:quantity", fmt.Sprint(1+n%9))
			}
		}
		s.step(6 * time.Hour)
	}
	if s.mode(phone) != policy.Block || s.mode(amount) != policy.Block {
		t.Fatalf("setup: %s %s\n%s", s.mode(phone), s.mode(amount), s.log())
	}
	for _, v := range []string{"c/o O'Brien", "Smith & Sons", "+31 6 1234 5678", "(020) 123-4567", "020/1234567", "0612345678 (evenings)"} {
		if s.send(5001, "POST", "/address", "form:phone", v) != 200 {
			t.Errorf("a newcomer was refused for %q: %s", v, s.rule(phone))
		}
	}
	// What the rule itself lets by has to get a second opinion.
	stopped := func(v string) bool {
		return s.send(5002, "POST", "/address", "form:phone", v) == 403 ||
			len(s.pol.Current().Doubts("POST", "/address", []policy.Value{{Loc: "form", Name: "phone", F: ex.Extract("phone", v)}})) > 0
	}
	for _, v := range []string{"1' or '1'='1", "1 or 1=1", "<script>", "1;drop table x", "1 -- x"} {
		if !stopped(v) || s.send(5002, "POST", "/address", "form:quantity", v) != 403 {
			t.Errorf("%q gets in", v)
		}
	}
	for range 3 * 4 { // many write it that way from now on, which mustn't open the field for more
		for n := range 200 {
			s.send(n, "POST", "/address", "form:phone", "+31 6 1234 5678")
		}
		s.step(6 * time.Hour)
	}
	if !stopped("1 or 1=1") || s.send(5002, "POST", "/address", "form:phone", "<script>") != 403 {
		t.Errorf("phone: %s", s.rule(phone))
	}
	if s.send(5003, "POST", "/address", "form:quantity", "many") != 403 {
		t.Errorf("quantity: %s", s.rule(amount))
	}
}

// Attackers fill fields of their own invention to draw attention away.
func TestNoiseDoesNotHideAnAttack(t *testing.T) {
	s := newAnalyzed(t)
	for slot := range 4 * 4 {
		for n := range 5 {
			s.caughtBefore(9000 + 10*n)
			for k := 3 * slot; k < 3*slot+3; k++ { // more isn't noted of anyone
				s.send(9000+10*n, "GET", "/list", fmt.Sprintf("query:a%c%c", 'a'+k%26, 'a'+k/26), "<x>${y}", 941100)
			}
		}
		s.market(0.25)
	}
	if s.send(701, "POST", "/comments", "form:text", "${jndi:ldap://y}") != 403 {
		t.Errorf("%v\n%s", s.proposed("temporary"), s.log())
	}
}

// Harmless things that a few send are no attack, and the advice says so.
func TestAdviceAboutHarmlessThings(t *testing.T) {
	h := &Held{Next: &policy.Rule{Types: []features.Type{features.Int}}, Harmless: 4, Nets: 3}
	if v, why := opinion(names.Guess("limit"), h); v != "unsure" || !strings.Contains(why, "real people") {
		t.Errorf("%s: %s", v, why)
	}
	h.Harmless, h.Nets = 0, 0
	if v, _ := opinion(names.Guess("limit"), h); v != "unsure" {
		t.Errorf("a question of an earlier version, which didn't count this: %s", v)
	}
	h.Nets = 3
	if v, _ := opinion(names.Guess("limit"), h); v != "accept" {
		t.Error(v)
	}
	if v, _ := opinion(names.Guess("message"), &Held{Next: &policy.Rule{MaxLen: 5}}); v != "unsure" {
		t.Errorf("only about the length: %s", v)
	}
	amp := &Held{Values: []features.Features{ex.Extract("x", "a & b")}}
	if v, why := opinion(names.Guess("company"), amp); v != "accept" {
		t.Errorf("%s: %s", v, why)
	}
	code := &Held{Values: []features.Features{ex.Extract("x", "'; <x> --")}}
	if v, why := opinion(names.Guess("company"), code); v != "unsure" {
		t.Errorf("%s: %s", v, why)
	}
}

// A newcomer from "New Zealand" now and then, where regulars pick from a few
// single words.
func TestNewCountry(t *testing.T) {
	s := newAnalyzed(t)
	refused, someone := 0, 0
	for range 10 * 4 {
		for n := range 200 {
			for range 2 {
				s.send(n, "POST", "/register", "form:order", []string{"France", "Spain", "Italy"}[n%3])
			}
		}
		someone++
		if s.send(6000+10*someone, "POST", "/register", "form:order", "New Zealand") == 403 {
			refused++
		}
		s.step(6 * time.Hour)
	}
	if got := s.proposed("tighten"); refused > 0 || len(got) > 0 {
		t.Errorf("%d refused, %v", refused, got)
	}
}

// Minus five of something is an attempt to cheat. For a server or a time zone it
// is just another number.
func TestNegativeNumbers(t *testing.T) {
	s := newAnalyzed(t)
	fields := map[string]int{"form:quantity": 403, "form:order[price]": 403, "form:aantal": 403, "form:svrid": 200, "form:tz": 200}
	for range 6 * 4 {
		for n := range 200 {
			for f := range fields {
				s.send(n, "POST", "/order", f, fmt.Sprint(1+n%9))
			}
		}
		s.step(6 * time.Hour)
	}
	for f, want := range fields {
		if m := s.mode("POST /order|" + f); m != policy.Block {
			t.Fatalf("setup: %s is in %s", f, m)
		}
		if got := s.send(5001, "POST", "/order", f, "-5"); got != want {
			t.Errorf("-5 in %s got %d, want %d: %s", f, got, want, s.rule("POST /order|"+f))
		}
		if got := s.send(5002, "POST", "/order", f, "1 or 1=1"); got != 403 {
			t.Errorf("an attack in %s got %d", f, got)
		}
	}
}

// Some fields never get a rule: one that is always empty, because the page
// searches by itself, and one that hardly anyone uses.
func TestFieldsWithoutARule(t *testing.T) {
	s := newAnalyzed(t)
	at := func(field string) (policy.Groups, bool) {
		r := s.pol.Current().Routes["GET /find"]
		if r == nil {
			return 0, false
		}
		seen, ok := r.Open[field]
		return seen, ok
	}
	for range 5 * 4 {
		for n := range 100 {
			s.send(n, "GET", "/find", "query:q", "")
			if n < 12 {
				s.send(n, "GET", "/find", "query:rare", []string{"", "a (b)"}[n%2])
			}
		}
		s.step(6 * time.Hour)
	}
	if s.rule("GET /find|query:q") != nil {
		t.Fatalf("setup: there is a rule: %s", s.rule("GET /find|query:q"))
	}
	if seen, ok := at("query:q"); !ok || seen != policy.Plain {
		t.Errorf("always empty: %b %t\n%s", seen, ok, s.log())
	}
	doubts := s.pol.Current().Doubts("GET", "/find", []policy.Value{{Loc: "query", Name: "q", F: ex.Extract("q", "apple')) UNION SELECT 1")}})
	if len(doubts) != 1 {
		t.Errorf("no second opinion: %+v", doubts)
	}
	// Three regulars it misjudges are enough here too.
	for _, n := range []int{1, 9, 17} {
		s.w.Write(events.Event{T: s.now, Ref: events.NewRef(s.now), Client: fmt.Sprintf("c_%016x", n+1), Addr: fmt.Sprintf("a_%016x", n+1), Net: fmt.Sprintf("n_%016x", n/2+1),
			Est: true, Action: "baseline", Method: "GET", Route: "/find", Status: 403, Policy: s.pol.Current().Version, Rules: []int{942190}, Points: 5,
			Fields: []events.Field{{Loc: "query", Name: "q", Features: ex.Extract("q", "a) UNION (b")}},
			Mis:    []policy.Mismatch{{Rule: "GET /find|query:q", Kind: "attack", Risky: true, Mode: policy.Block}}})
	}
	s.step(6 * time.Hour)
	if _, ok := at("query:q"); ok {
		t.Errorf("still asking\n%s", s.log())
	}
	for range 31 * 4 {
		for n := range 40 {
			s.send(n, "GET", "/find", "query:q", "")
		}
		s.step(6 * time.Hour)
	}
	if _, ok := at("query:q"); !ok {
		t.Errorf("never asked again\n%s", s.log())
	}
	// Once people use it, it gets a rule like any other field.
	for range 4 * 4 {
		for n := range 100 {
			s.send(n, "GET", "/find", "query:q", fmt.Sprint(n%9))
		}
		s.step(6 * time.Hour)
	}
	if _, ok := at("query:q"); ok || s.rule("GET /find|query:q") == nil {
		t.Errorf("no rule: %s", s.log())
	}
}

// Traps in pages are only given to newcomers, so newcomers decide about those.
func TestTrapsThatCatchPeople(t *testing.T) {
	s := newAnalyzed(t)
	s.cfg.Honeytokens.Paths = []string{"/Old-Prices", "/payroll"}
	s.market(1)
	for n := range 4 {
		for range 5 {
			s.send(7100+10*n, "GET", "/list", "query:sort", "price")
		}
		s.asks(7100+10*n, "/x", false, "decoy:link")
		s.send(7200+10*n, "GET", "/list", "query:sort", "price") // scanners hardly look around
		s.asks(7200+10*n, "/y", false, "decoy:comment")
		s.asks(7300+10*n, "/payroll", false, "decoy:/payroll")
	}
	for n := range 8 {
		s.asks(2*n, "/old-prices", true, "decoy:/old-prices")
	}
	s.market(1.5)
	if off := s.pol.Current().NoTraps; !slices.Equal(off, []string{"/Old-Prices", "link"}) {
		t.Fatalf("%v\n%v", off, s.proposed("retire_bait"))
	}
	s.restart()
	s.market(1)
	if off := s.pol.Current().NoTraps; len(off) != 2 {
		t.Errorf("%v after a restart", off)
	}
	id := ""
	for _, f := range s.tuner.Status().Proposals {
		if f.Path == "link" {
			id = f.ID
		}
	}
	if err := s.tuner.Undo(id); err != nil {
		t.Error(err)
	}
	s.pol.Reload()
	if off := s.pol.Current().NoTraps; !slices.Equal(off, []string{"/Old-Prices"}) {
		t.Errorf("%v after undoing one", off)
	}
	s.step(32 * day)
	if off := s.pol.Current().NoTraps; len(off) != 0 || slices.Contains(s.pol.Current().Decoys, "link") {
		t.Errorf("%v after a month", off)
	}
}

// What the operator switches off in the policy file stays off.
func TestTrapsSwitchedOffByHand(t *testing.T) {
	s := newAnalyzed(t)
	s.market(1)
	path := filepath.Join(s.cfg.DataDir, "policy", "current.json")
	pol := *s.pol.Current()
	pol.Version, pol.NoTraps = max(1, pol.Version), []string{"comment"}
	b, _ := json.Marshal(pol)
	os.WriteFile(path, b, 0o600)
	s.restart()
	s.market(1)
	s.step(32 * day)
	if off := s.pol.Current().NoTraps; !slices.Equal(off, []string{"comment"}) {
		t.Errorf("%v", off)
	}
}
