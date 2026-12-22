package tuner

import (
	"encoding/json"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"

	"openwaf/internal/events"
	"openwaf/internal/features"
	"openwaf/internal/learn"
	"openwaf/internal/policy"
	"openwaf/internal/request"
)

const (
	perRun       = 20 // proposals taken at a time
	maxWaiting   = 50
	keepFiled    = 200
	maxExtraBait = 20
	minBait      = 5 // of the original ones
	maxExcluded  = 50
	// Attackers can look like regulars, so their say is limited.
	maxExcludedPerPage = 3
	waitAtMost         = 3 * day
	lasts              = 30 * day // what is taken from attackers' or visitors' behaviour, unless renewed
	maxTemporary       = 20
	maxDays            = 14
	suspects           = 3 // networks an attack pattern must have been seen in
	hitMargin          = 5 // times as many real visitors as attackers
	minNames           = 10
	nextRevs           = 1_000_000 // revisions of rules on trial start here, apart from the others
	// One visitor in this many may be an attacker who taught a field badly.
	fewDoubt = 20 // if what they send is harmless
	fewHarsh = 5  // if it could be an attack
)

// Proposal is a change that the analyst suggests. Unused fields stay empty.
// Nothing in it is believed: each kind has a test it must pass.
type Proposal struct {
	Kind       string   `json:"kind"`
	Rule       string   `json:"rule,omitempty"`        // tighten: "GET /list|query:sort"
	Types      []string `json:"types,omitempty"`       // tighten: the only kinds of value to accept
	MaxLen     int      `json:"max_len,omitempty"`     // tighten
	Page       string   `json:"page,omitempty"`        // exclude, temporary: "POST /comments"
	AttackRule int      `json:"attack_rule,omitempty"` // exclude
	Field      string   `json:"field,omitempty"`       // temporary: "form:text"
	Signs      []string `json:"signs,omitempty"`       // temporary: character groups found together
	MinLen     int      `json:"min_len,omitempty"`     // temporary
	Days       int      `json:"days,omitempty"`        // temporary
	Path       string   `json:"path,omitempty"`        // add_bait, retire_bait, merge
	Why        string   `json:"why"`
}

// Filed is a proposal and what became of it.
type Filed struct {
	ID string    `json:"id"`
	At time.Time `json:"at"`
	Proposal
	Status string    `json:"status"` // waiting, testing, waiting for you, in force, refused or ended
	Note   string    `json:"note,omitempty"`
	Done   time.Time `json:"done,omitzero"`
}

// Temporary is an attack pattern in force.
type Temporary struct {
	policy.Pattern
	Since    time.Time `json:"since"`
	Proposal string    `json:"proposal"`
	Why      string    `json:"why,omitempty"`
}

// Clean makes text safe to show on a terminal: no control characters, nothing
// that changes the direction of text, and not too long.
func Clean(s string, limit int) string {
	if len(s) > 10*limit {
		s = s[:10*limit]
	}
	s = strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' {
			return ' '
		}
		if !unicode.IsPrint(r) {
			return -1
		}
		return r
	}, s)
	if r := []rune(s); len(r) > limit {
		s = string(r[:limit]) + "…"
	}
	return strings.TrimSpace(s)
}

// tidy keeps only what belongs to a kind of proposal, in a form that can be
// stored and shown.
func (p Proposal) tidy() Proposal {
	q := Proposal{Kind: Clean(p.Kind, 20), Why: Clean(p.Why, 500)}
	words := func(in []string) (out []string) {
		for _, s := range in[:min(len(in), 12)] {
			out = append(out, Clean(s, 20))
		}
		return
	}
	switch p.Kind {
	case "tighten":
		q.Rule, q.Types, q.MaxLen = Clean(p.Rule, 400), words(p.Types), p.MaxLen
	case "exclude":
		q.Page, q.AttackRule = Clean(p.Page, 300), p.AttackRule
	case "temporary":
		q.Page, q.Field, q.Signs, q.MinLen, q.Days = Clean(p.Page, 300), Clean(p.Field, 200), words(p.Signs), p.MinLen, p.Days
	case "add_bait", "retire_bait", "merge":
		q.Path = Clean(p.Path, 120)
	}
	return q
}

// same reports whether two proposals come down to the same thing.
func (p Proposal) same(q Proposal) bool {
	p.Why, p.Days, p.MinLen, q.Why, q.Days, q.MinLen = "", 0, 0, "", 0, 0
	a, _ := json.Marshal(p)
	b, _ := json.Marshal(q)
	return string(a) == string(b)
}

var (
	reBait     = regexp.MustCompile(`^(/[A-Za-z0-9._~-]{1,60}){1,6}$`)
	reTimedFor = regexp.MustCompile(`^(query|form|json|path|filename):[A-Za-z0-9_$.:\[\]{}-]{1,200}$`)
)

// unusual holds the signs that attacks are made of and ordinary sentences are
// not. Quotes, dashes, & and ; are in both.
const unusual = features.Angle | features.Brace | features.Backslash | features.Control

// tightTypes are the kinds of value a stricter rule can be limited to.
var tightTypes = []features.Type{features.Bool, features.Int, features.Decimal, features.UUID, features.Date, features.Email, features.Token, features.Word}

// Propose takes in proposals and says for each what happens next. The tests
// that need traffic run in the following steps.
func (t *Tuner) Propose(ps []Proposal) []string {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.now()
	out := make([]string, len(ps))
	taken := 0
	for i, p := range ps {
		p = p.tidy()
		err := t.check(p, now)
		if err == nil && taken >= perRun {
			err = fmt.Errorf("at most %d proposals at a time", perRun)
		}
		if err != nil {
			out[i] = "refused: " + err.Error()
			continue
		}
		taken++
		t.st.Filed++
		f := Filed{ID: fmt.Sprintf("P%d", t.st.Filed), At: now, Proposal: p, Status: "waiting"}
		t.st.Proposals = append(t.st.Proposals, f)
		out[i] = f.ID + ": will be tested against traffic"
	}
	if n := len(t.st.Proposals); n > keepFiled {
		t.st.Proposals = slices.Clone(t.st.Proposals[n-keepFiled:])
	}
	if err := t.save(); err != nil {
		t.warn("could not save proposals", err)
	}
	return out
}

// check refuses what can be refused without looking at traffic.
func (t *Tuner) check(p Proposal, now time.Time) error {
	if t.st.Frozen {
		return fmt.Errorf("the operator has stopped all changes")
	}
	waiting := 0
	for _, f := range t.st.Proposals {
		if f.Done.IsZero() {
			if f.Status != "waiting for you" {
				waiting++
			}
			if f.same(p) {
				return fmt.Errorf("already being tested as %s", f.ID)
			}
		} else if f.Status == "refused" && now.Sub(f.Done) < ban && f.same(p) {
			return fmt.Errorf("this failed less than 14 days ago: %s", f.Note)
		}
	}
	if waiting >= maxWaiting {
		return fmt.Errorf("%d proposals are still being tested", waiting)
	}
	switch p.Kind {
	case "tighten":
		l := t.st.Rules[p.Rule]
		_, field := split(p.Rule)
		switch {
		case l == nil || !strings.Contains(field, ":"):
			return fmt.Errorf("there is no such rule for a field")
		case t.handsOff(l, now):
			return fmt.Errorf("the operator has decided about this rule")
		case l.Next != nil || !l.Trial.IsZero():
			return fmt.Errorf("another change to this rule is being tested")
		case t.st.Held[heldID(p.Rule+tightQuestion)] != nil:
			return fmt.Errorf("a question about this rule is waiting for the operator")
		}
		if _, err := tighter(l.Rule, p); err != nil {
			return err
		}
	case "exclude":
		if t.page(p.Page) == "" || p.AttackRule < 1 {
			return fmt.Errorf("there is no such page or attack rule")
		}
	case "temporary":
		if _, err := t.pattern(p, "x", now); err != nil {
			return err
		}
	case "add_bait", "retire_bait":
		if !reBait.MatchString(p.Path) && !(p.Kind == "retire_bait" && t.separate(p.Path)) {
			return fmt.Errorf("the path must be plain, such as /old-admin")
		}
	case "merge":
		if !reBait.MatchString(p.Path) {
			return fmt.Errorf("the path must be plain and not the home page")
		}
	default:
		return fmt.Errorf("unknown kind of proposal")
	}
	return nil
}

// page returns the address of a page the tuner knows, or "".
func (t *Tuner) page(name string) string {
	if t.st.Rules[name+"|params"] == nil {
		return ""
	}
	_, path, _ := strings.Cut(name, " ")
	return path
}

// tighter builds the stricter rule a proposal describes.
func tighter(old policy.Rule, p Proposal) (policy.Rule, error) {
	r := policy.Rule{Mode: policy.Shadow, MaxLen: old.MaxLen, Neg: old.Neg || len(old.Types) == 0}
	for _, name := range p.Types {
		ty := features.Type(name)
		if !slices.Contains(tightTypes, ty) {
			return r, fmt.Errorf("%q is not a kind of value a rule can be limited to", Clean(name, 20))
		}
		if len(old.Types) > 0 && !slices.Contains(old.Types, ty) {
			return r, fmt.Errorf("the rule doesn't accept %s now, so that would loosen it", ty)
		}
		if !slices.Contains(r.Types, ty) {
			r.Types = append(r.Types, ty)
		}
	}
	if p.MaxLen > 0 {
		if old.MaxLen > 0 && p.MaxLen > old.MaxLen {
			return r, fmt.Errorf("the limit is %d characters now, so that would loosen it", old.MaxLen)
		}
		r.MaxLen = p.MaxLen
	}
	if len(r.Types) == 0 {
		r.Types, r.Allow, r.Soft, r.Free = old.Types, old.Allow, old.Soft, old.Free
	}
	r.Seen = old.Seen
	if same(r, policy.Rule{Types: old.Types, Allow: old.Allow, Soft: old.Soft, Free: old.Free, MaxLen: old.MaxLen, Neg: r.Neg}) {
		return r, fmt.Errorf("that is what the rule already says")
	}
	return r, nil
}

// pattern builds the temporary rule a proposal describes.
func (t *Tuner) pattern(p Proposal, id string, now time.Time) (policy.Pattern, error) {
	out := policy.Pattern{ID: id, Page: p.Page, Field: p.Field, MinLen: p.MinLen, Mode: policy.Score}
	if p.Page != "" && t.page(p.Page) == "" {
		return out, fmt.Errorf("there is no such page")
	}
	if p.Field != "" && !reTimedFor.MatchString(p.Field) {
		return out, fmt.Errorf("there is no such field")
	}
	if p.Days < 1 || p.Days > maxDays {
		return out, fmt.Errorf("it can last 1 to %d days", maxDays)
	}
	if p.MinLen < 0 {
		return out, fmt.Errorf("a length can't be negative")
	}
	out.Expires = now.Add(time.Duration(p.Days) * day)
	for _, s := range p.Signs {
		i := slices.Index(features.Names, s)
		if i < 0 {
			return out, fmt.Errorf("unknown sign %q", Clean(s, 20))
		}
		out.Signs |= 1 << i
	}
	if out.Signs&policy.Groups(unusual) == 0 {
		return out, fmt.Errorf("name at least one sign that people hardly ever use in a text")
	}
	if len(t.st.Temporary) >= maxTemporary {
		return out, fmt.Errorf("%d temporary rules are in force already", maxTemporary)
	}
	return out, nil
}

// settle records what became of a proposal.
func (t *Tuner) settle(id, status, note string) {
	for i := range t.st.Proposals {
		if f := &t.st.Proposals[i]; f.ID == id && id != "" {
			f.Status, f.Note = status, note
			if status != "testing" && status != "waiting" && status != "waiting for you" {
				f.Done = t.now()
			}
		}
	}
}

// consider tests the waiting proposals as far as the evidence at hand goes. It
// returns the attack patterns, which need last week's events.
func (t *Tuner) consider(w *learn.Window, now time.Time) map[string]policy.Pattern {
	patterns := map[string]policy.Pattern{}
	t.watchPatterns(w, now)
	t.expire(w, now)
	t.sweep(now)
	for i := range t.st.Proposals {
		f := &t.st.Proposals[i]
		if f.Status != "waiting" {
			continue
		}
		done := func(ok bool, note string) {
			t.settle(f.ID, map[bool]string{true: "in force", false: "refused"}[ok], note)
		}
		switch f.Kind {
		case "tighten":
			l := t.st.Rules[f.Rule]
			if l == nil || l.Next != nil || t.handsOff(l, now) {
				done(false, "the rule has changed meanwhile")
				continue
			}
			r, err := tighter(l.Rule, f.Proposal)
			if err != nil {
				done(false, err.Error())
				continue
			}
			l.Tries++
			r.Rev = nextRevs + l.Tries
			l.Next = &Candidate{Rule: r, Since: now, Proposal: f.ID}
			t.settle(f.ID, "testing", "running next to the rule in force")
			t.note(f.Rule, "trying a stricter rule: "+r.String(), "the analyst: "+f.Why)
		case "exclude":
			t.considerExclusion(w, f, done)
		case "add_bait":
			shape := request.RouteShape(f.Path)
			switch {
			case t.isBait(f.Path):
				done(false, "it is bait already")
			case len(t.st.Bait) >= maxExtraBait:
				done(false, fmt.Sprintf("%d paths have been added already", maxExtraBait))
			case w.Visited(shape) || w.Astray(f.Path) > 0:
				done(false, "real visitors ask for that address")
			default:
				t.st.Bait = append(t.st.Bait, f.Path)
				t.st.Added[baited(f.Path)] = now
				t.st.NoBait = slices.DeleteFunc(t.st.NoBait, func(d string) bool { return d == f.Path })
				t.note("", "new bait: "+f.Path, "the analyst: "+f.Why)
				done(true, "")
			}
		case "retire_bait":
			original := 0
			for _, d := range t.base.Decoys {
				if !slices.Contains(t.st.NoBait, d) {
					original++
				}
			}
			switch at := slices.Index(t.st.Bait, f.Path); {
			case t.separate(f.Path):
				switch {
				case slices.Contains(t.st.NoTraps, f.Path) || slices.Contains(t.base.NoTraps, f.Path):
					done(false, "it is off already")
				case !t.leadsAstray(w, f.Path):
					done(false, "hardly any real visitor ends up there, so it does little harm")
				default:
					t.st.NoTraps = append(t.st.NoTraps, f.Path)
					t.st.Added[unbaited(f.Path)] = now
					t.note("", "no longer bait: "+f.Path, "the analyst: "+f.Why)
					done(true, "")
				}
			case at >= 0:
				t.st.Bait = slices.Delete(t.st.Bait, at, at+1)
				t.note("", "no longer bait: "+f.Path, "the analyst: "+f.Why)
				done(true, "")
			case !slices.Contains(t.bait(), f.Path):
				done(false, "it is not bait")
			case original <= minBait:
				done(false, fmt.Sprintf("at least %d of the original ones have to stay", minBait))
			case w.Astray(f.Path) < w.Need:
				done(false, "hardly any regular visitor asks for it, so it does little harm")
			default:
				t.st.NoBait = append(t.st.NoBait, f.Path)
				t.st.Added[unbaited(f.Path)] = now
				t.note("", "no longer bait: "+f.Path, "the analyst: "+f.Why)
				done(true, "")
			}
		case "merge":
			n := w.Names[f.Path]
			at := f.Path + "/*"
			hurts := t.mergeHurts(w, at, true)
			switch {
			case slices.Contains(t.st.Collapse, at):
				done(false, "those pages are merged already")
			case t.apart(now)[at]:
				done(false, "the operator has decided about a rule there, or it did harm before")
			case n.Names < minNames || n.Visitors < w.Need:
				done(false, fmt.Sprintf("only %d names used by %d real visitors", n.Names, n.Visitors))
			case hurts != "":
				done(false, hurts)
			default:
				t.st.Merged = union(t.st.Merged, []string{at})
				t.note("", "merging the pages under "+f.Path, "the analyst: "+f.Why)
				done(true, "")
			}
		case "temporary":
			p, err := t.pattern(f.Proposal, strings.ToLower(f.ID), now)
			if err != nil {
				done(false, err.Error())
				continue
			}
			patterns[f.ID] = p
		}
	}
	return patterns
}

// sweep closes proposals that nothing will come of any more.
func (t *Tuner) sweep(now time.Time) {
	alive := map[string]bool{}
	for _, l := range t.st.Rules {
		if l.Next != nil {
			alive[l.Next.Proposal] = true
		}
	}
	for _, h := range t.st.Held {
		alive[h.Proposal] = true
	}
	for i := range t.st.Proposals {
		f := &t.st.Proposals[i]
		switch f.Status {
		case "testing", "waiting for you":
			if !alive[f.ID] {
				t.settle(f.ID, "refused", "the rule has changed meanwhile")
			}
		case "waiting":
			if now.Sub(f.At) > waitAtMost {
				t.settle(f.ID, "refused", "it could not be tested")
			}
		}
	}
}

// mergeHurts says why pages can't be treated as one: a rule in use would have
// to accept more than it does now. With strict, the pages also have to agree on
// every field that has such a rule, so nobody is held to the rule of another
// page.
func (t *Tuner) mergeHurts(w *learn.Window, at string, strict bool) string {
	now, then := policy.NewCollapser(t.st.Collapse), policy.NewCollapser(append(slices.Clone(t.st.Collapse), at))
	move := func(route string) (string, bool) {
		method, path, _ := strings.Cut(route, " ")
		to := then.Apply(path)
		return method + " " + to, to != now.Apply(path)
	}
	inUse := func(l *Life) bool { return policy.Stronger(l.Rule.Mode, policy.Shadow) }
	groups := map[string][]*Life{}
	for key, l := range t.st.Rules {
		route, field := split(key)
		if to, moves := move(route); moves && strings.Contains(field, ":") {
			groups[to+"|"+field] = append(groups[to+"|"+field], l)
		}
	}
	for _, key := range sortedKeys(groups) {
		_, field := split(key)
		all := groups[key][0].Rule
		for _, l := range groups[key][1:] {
			all, _ = merge(all, l.Rule)
		}
		for _, l := range groups[key] {
			if _, risky := merge(l.Rule, all); inUse(l) && risky {
				return "the pages there take different things as " + field
			}
			if strict && l.Rule.Mode != groups[key][0].Rule.Mode {
				return "the rules there about " + field + " are not equally far yet"
			}
		}
	}
	if !strict {
		return ""
	}
	for _, route := range sortedKeys(w.Routes) {
		to, moves := move(route)
		if !moves {
			continue
		}
		for field := range w.Routes[route].Fields {
			g := groups[to+"|"+field]
			if len(g) > 0 && t.st.Rules[route+"|"+field] == nil && slices.ContainsFunc(g, inUse) {
				return "not all pages there have a rule about " + field + " yet"
			}
		}
	}
	return ""
}

func (t *Tuner) considerExclusion(w *learn.Window, f *Filed, done func(bool, string)) {
	at := alarm{f.Page, f.AttackRule}
	if why := t.misjudges(w, at, alarms(w, t.now())[at]); why != "" {
		done(false, why)
		return
	}
	x := policy.Exclusion{Rule: f.AttackRule, Route: t.page(f.Page)}
	t.st.Exclusions = append(t.st.Exclusions, x)
	t.st.Added[excluded(x)] = t.now()
	t.note("", fmt.Sprintf("attack rule %d no longer counts on %s", f.AttackRule, f.Page), "the analyst: "+f.Why)
	done(true, "")
}

// hiddenPath reports whether part of a path starts with a dot.
func hiddenPath(path string) bool { return strings.Contains(path, "/.") }

func excluded(x policy.Exclusion) string { return fmt.Sprintf("exclude|%d|%s", x.Rule, x.Route) }

func baited(path string) string { return "bait|" + path }

func unbaited(path string) string { return "no bait|" + path }

// expire ends what the analyst brought about long ago. If the reason is still
// there, it comes back.
func (t *Tuner) expire(w *learn.Window, now time.Time) {
	old := func(key string) bool {
		at, known := t.st.Added[key]
		if !known {
			t.st.Added[key] = now // from before this was written down
		}
		return known && now.Sub(at) > lasts
	}
	t.st.Exclusions = slices.DeleteFunc(t.st.Exclusions, func(x policy.Exclusion) bool {
		if !old(excluded(x)) {
			return false
		}
		t.note("", fmt.Sprintf("attack rule %d counts again on %s", x.Rule, x.Route), "a month has passed")
		return true
	})
	t.st.Bait = slices.DeleteFunc(t.st.Bait, func(path string) bool {
		if !old(baited(path)) || w.Bait[strings.ToLower(path)] > 0 {
			return false
		}
		t.note("", "no longer bait: "+path, "nobody has asked for it in a month")
		return true
	})
	t.st.NoBait = slices.DeleteFunc(t.st.NoBait, func(path string) bool {
		if !old(unbaited(path)) || w.Astray(path) >= w.Need {
			return false
		}
		t.note("", "bait again: "+path, "regular visitors no longer ask for it")
		return true
	})
	t.st.NoTraps = slices.DeleteFunc(t.st.NoTraps, func(name string) bool {
		if t.separate(name) && (!old(unbaited(name)) || t.leadsAstray(w, name)) {
			return false
		}
		t.note("", "bait again: "+name, "a month has passed")
		return true
	})
	for id, h := range t.st.Held {
		if h.Next != nil && now.Sub(h.Since) > lasts {
			delete(t.st.Held, id)
			t.settle(h.Proposal, "refused", "you haven't decided in a month")
		}
	}
	keep := map[string]bool{}
	for _, x := range t.st.Exclusions {
		keep[excluded(x)] = true
	}
	for _, p := range t.st.Bait {
		keep[baited(p)] = true
	}
	for _, p := range slices.Concat(t.st.NoBait, t.st.NoTraps) {
		keep[unbaited(p)] = true
	}
	maps.DeleteFunc(t.st.Added, func(k string, _ time.Time) bool { return !keep[k] })
	for i := range t.st.Proposals {
		if f := &t.st.Proposals[i]; f.Status == "in force" && (f.Kind == "exclude" || f.Kind == "add_bait" || (f.Kind == "retire_bait" && (slices.Contains(t.base.Decoys, f.Path) || t.separate(f.Path)))) && !t.inForce(*f) {
			t.settle(f.ID, "ended", "")
		}
	}
}

// misjudges says why an attack rule should stay in use on a page, or returns ""
// if it only gets in the way there.
func (t *Tuner) misjudges(w *learn.Window, at alarm, who *tripped) string {
	x := policy.Exclusion{Rule: at.rule, Route: t.page(at.page)}
	here := 0
	for _, e := range t.st.Exclusions {
		if e.Route == x.Route {
			here++
		}
	}
	switch {
	case x.Route == "":
		return "the page is gone"
	case slices.Contains(t.base.Exclusions, x) || slices.Contains(t.st.Exclusions, x):
		return "it is switched off there already"
	case here >= maxExcludedPerPage || len(t.st.Exclusions) >= maxExcluded:
		return fmt.Sprintf("%d attack rules are off there already; the operator can switch off more in the policy file", here)
	case who != nil && who.real.Clients() < hitMargin*len(who.attackers):
		return fmt.Sprintf("%d attackers set it off too, against %d real visitors", len(who.attackers), who.real.Clients())
	case who == nil || !who.regulars(w, at.page):
		return "too few regular visitors set it off there"
	}
	return ""
}

// tightQuestion sets questions about stricter rules apart from those about
// visitors who are refused, so that neither hides the other.
const tightQuestion = "#tighten"

// tryNext follows the stricter rules on trial and returns those nobody stood
// against, for a last look at last week's traffic.
func (t *Tuner) tryNext(w *learn.Window, now time.Time) map[string]policy.Rule {
	out := map[string]policy.Rule{}
	for _, key := range sortedKeys(t.st.Rules) {
		l := t.st.Rules[key]
		n := l.Next
		if n == nil || n.Born == 0 {
			continue
		}
		if t.handsOff(l, now) {
			t.settle(n.Proposal, "refused", "the operator has decided about this rule")
			l.Next = nil
			continue
		}
		if now.Sub(n.Since) < day {
			continue
		}
		res := w.Result(key, n.Rule.Rev, n.Born)
		against := &dissent{}
		for _, m := range res.Misses {
			if v := n.Rule.Check(m.F); !m.Soft && m.OK && v.Kind != "" {
				against.add(w, m.Person, m.F, m.T)
			}
		}
		switch {
		case against.all() > 0 || against.newcomers(n.Rule):
			t.dropNext(w, key, l, against)
		case res.N >= enoughHits:
			out[key] = n.Rule
		case now.Sub(n.Since) >= ban:
			t.settle(n.Proposal, "refused", fmt.Sprintf("only %d requests in 14 days, too few to tell", res.N))
			l.Next = nil
		}
	}
	return out
}

// likeCode reports whether a value has signs that attacks are made of. In a
// field for numbers any few words are suspect, but "all of them" is not code.
func likeCode(f features.Features) bool {
	return f.Classes&(policy.Code|features.Paren) != 0
}

// dissent is the visitors a stricter rule would refuse: for something that
// could be an attack, or for something harmless.
type dissent struct {
	harsh, mild map[uint64]bool // real visitors
	nets        map[uint64]bool // theirs
	fresh       learn.Support   // newcomers, who only count for harmless things
}

// add notes who sent something that the rule doesn't accept.
func (d *dissent) add(w *learn.Window, p *learn.Person, f features.Features, at time.Time) {
	if d.harsh == nil {
		d.harsh, d.mild, d.nets = map[uint64]bool{}, map[uint64]bool{}, map[uint64]bool{}
	}
	switch code := likeCode(f); {
	case p.Bad || p.Hostile():
	case !w.Real(p):
		if !code {
			d.fresh.Add(p, at)
		}
	case code:
		d.harsh[p.ID], d.nets[p.Net] = true, true
	default:
		d.mild[p.ID], d.nets[p.Net] = true, true
	}
}

// newcomers reports whether enough of them are against a rule. Where words go,
// two words are the first thing someone new might send. Among numbers it takes
// more, since scanners try anything there.
func (d *dissent) newcomers(r policy.Rule) bool {
	if slices.Contains(r.Types, features.Word) {
		return d.fresh.Couple()
	}
	return d.fresh.Some()
}

func (d *dissent) all() int {
	n := len(d.harsh)
	for id := range d.mild {
		if !d.harsh[id] {
			n++
		}
	}
	return n
}

// few reports whether those who send something else may well be attackers who
// taught a field badly. Harmless things speak for real people, so of those it
// takes less to settle that a field is meant for more.
func few(harsh, mild, all int) bool { return harsh*fewHarsh <= all && mild*fewDoubt <= all }

// dropNext ends a trial that real visitors stood against. A rule that was
// learned passes if only a few people in one place are against it. For an idea
// that isn't good enough: a single one counts. When they are few, they may also
// be attackers who taught the field badly, so the operator decides.
func (t *Tuner) dropNext(w *learn.Window, key string, l *Life, d *dissent) {
	n := l.Next
	l.Next = nil
	all := 0
	route, field := split(key)
	if re := w.Routes[route]; re != nil && re.Fields[field] != nil {
		all = re.Fields[field].All.Clients()
	}
	against := d.all()
	why := fmt.Sprintf("%d real visitors send what it would refuse", against)
	if d.newcomers(n.Rule) {
		why = "newcomers send what it would refuse"
	}
	if d.newcomers(n.Rule) || !few(len(d.harsh), len(d.mild), all) {
		t.settle(n.Proposal, "refused", why)
		t.note(key, "kept the rule as it is", why)
		return
	}
	r := n.Rule
	id := heldID(key + tightQuestion)
	t.st.Held[id] = &Held{ID: id, Rule: key, Clients: against, Next: &r, Proposal: n.Proposal, Since: t.now(), Last: t.now(), Harmless: len(d.mild), Nets: len(d.nets),
		Why: fmt.Sprintf("the analyst proposes a stricter rule (%s), but %d of %d visitors send something else; accept only if you think they are attackers", r, against, all)}
	t.settle(n.Proposal, "waiting for you", why)
	t.note(key, "waiting for you", why)
}

// refusals finds the visitors that rules would have refused last week.
func (t *Tuner) refusals(w *learn.Window, rules map[string]policy.Rule) (map[string]*dissent, error) {
	who := map[string]*dissent{}
	err := t.each(rules, func(key string, r *policy.Rule, e *events.Event, f *events.Field) {
		p := w.Person(e.Client)
		if e.Action != "pass" || e.Status >= 400 || p == nil {
			return
		}
		if v := r.Check(f.Features); v.Kind != "" && !v.Soft {
			if who[key] == nil {
				who[key] = &dissent{}
			}
			who[key].add(w, p, f.Features, e.T)
		}
	})
	return who, err
}

func (t *Tuner) finishTrials(w *learn.Window, tried map[string]policy.Rule, against map[string]*dissent, now time.Time) {
	for _, key := range sortedKeys(tried) {
		l := t.st.Rules[key]
		if l == nil || l.Next == nil || l.Next.Rule.Rev != tried[key].Rev || t.handsOff(l, now) {
			continue
		}
		if d := against[key]; d != nil && (d.all() > 0 || d.newcomers(l.Next.Rule)) {
			t.dropNext(w, key, l, d)
			continue
		}
		was := l.Rule
		was.Next = nil
		id := l.Next.Proposal
		t.settle(id, "in force", "")
		t.replace(key, l, l.Next.Rule, "it suited everyone while on trial")
		l.Was = &Undoable{Rule: was, Proposal: id}
	}
}

// takeBack returns to the rule before the analyst had it made stricter.
func (t *Tuner) takeBack(key string, l *Life, why string) {
	t.settle(l.Was.Proposal, "refused", why)
	r := l.Was.Rule
	r.Mode, r.Rev, r.Lenient = l.Rule.Mode, l.Rule.Rev+1, false
	l.Rule, l.Born, l.Was, l.Tight, l.Trial = r, 0, nil, false, time.Time{}
	t.note(key, "back to the rule before", why)
}

// Undo ends a change the analyst brought about. It can't propose the same again for
// two weeks.
func (t *Tuner) Undo(id string) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	at := slices.IndexFunc(t.st.Proposals, func(f Filed) bool { return f.ID == id })
	if at < 0 {
		return fmt.Errorf("there is no proposal %q", Clean(id, 20))
	}
	f := t.st.Proposals[at]
	if f.Status != "in force" && f.Status != "testing" {
		return fmt.Errorf("%s is not in force", id)
	}
	const why = "undone by the operator"
	switch f.Kind {
	case "tighten":
		l := t.st.Rules[f.Rule]
		switch {
		case l != nil && l.Next != nil && l.Next.Proposal == id:
			l.Next = nil
		case l != nil && l.Was != nil && l.Was.Proposal == id:
			t.takeBack(f.Rule, l, why)
		default:
			return fmt.Errorf("the rule has changed since; use openwaf policy rollback")
		}
	case "exclude":
		_, path, _ := strings.Cut(f.Page, " ")
		t.st.Exclusions = slices.DeleteFunc(t.st.Exclusions, func(e policy.Exclusion) bool { return e.Rule == f.AttackRule && e.Route == path })
	case "add_bait":
		t.st.Bait = slices.DeleteFunc(t.st.Bait, func(d string) bool { return d == f.Path })
	case "retire_bait":
		t.st.NoBait = slices.DeleteFunc(t.st.NoBait, func(d string) bool { return d == f.Path })
		t.st.NoTraps = slices.DeleteFunc(t.st.NoTraps, func(d string) bool { return d == f.Path })
		if !t.separate(f.Path) && !t.isBait(f.Path) { // the analyst had added it itself
			t.st.Bait = append(t.st.Bait, f.Path)
			t.st.Added[baited(f.Path)] = t.now()
		}
	case "temporary":
		t.st.Temporary = slices.DeleteFunc(t.st.Temporary, func(x Temporary) bool { return x.Proposal == id })
	default:
		return fmt.Errorf("a %s can't be undone on its own; use openwaf policy rollback", f.Kind)
	}
	t.settle(id, "refused", why)
	t.note("", "undid "+id+", "+f.Kind+" "+f.Rule+f.Page+f.Path, "by the operator")
	return t.publish()
}

// replace puts a stricter rule in the place of the present one.
func (t *Tuner) replace(key string, l *Life, r policy.Rule, why string) {
	r.Mode, r.Rev, r.Lenient, r.Next = l.Rule.Mode, l.Rule.Rev+1, false, nil
	l.Rule, l.Born, l.Next, l.Was, l.Tight = r, 0, nil, nil, true
	if r.Mode == policy.Block {
		l.BlockAt = t.now()
	}
	t.note(key, "stricter now: "+r.String(), why)
}

// sighting is who has sent something that fits a pattern.
type sighting struct {
	honest   int             // visitors nothing speaks against
	suspects map[uint64]bool // networks of known attackers
}

// sightings looks for patterns in last week's traffic.
func (t *Tuner) sightings(w *learn.Window, patterns map[string]policy.Pattern) (map[string]*sighting, error) {
	out := map[string]*sighting{}
	if len(patterns) == 0 {
		return out, nil
	}
	for id := range patterns {
		out[id] = &sighting{suspects: map[uint64]bool{}}
	}
	err := t.week(func(page string, e *events.Event) {
		p := w.Person(e.Client)
		if p == nil {
			return
		}
		for id, pat := range patterns {
			fits := slices.ContainsFunc(e.Fields, func(f events.Field) bool { return pat.Fits(page, f.Loc+":"+f.Name, f.Features) })
			switch {
			case !fits:
			case p.Bad || p.Hostile():
				out[id].suspects[p.Net] = true
			case w.Real(p) || (e.Action == "pass" && len(e.Rules) == 0):
				out[id].honest++
			}
		}
	})
	return out, err
}

func (t *Tuner) startPatterns(patterns map[string]policy.Pattern, seen map[string]*sighting, now time.Time) {
	for _, id := range sortedKeys(patterns) {
		p, s := patterns[id], seen[id]
		switch {
		case s.honest > 0:
			t.settle(id, "refused", "honest visitors sent something like it last week")
		case len(s.suspects) < suspects:
			t.settle(id, "refused", fmt.Sprintf("attackers in only %d networks sent something like it last week", len(s.suspects)))
		case len(t.st.Temporary) >= maxTemporary:
			t.settle(id, "refused", "there are too many temporary rules")
		default:
			why := ""
			for _, f := range t.st.Proposals {
				if f.ID == id {
					why = f.Why
				}
			}
			t.st.Temporary = append(t.st.Temporary, Temporary{Pattern: p, Since: now, Proposal: id, Why: why})
			t.settle(id, "in force", fmt.Sprintf("seen with attackers in %d networks and nobody else", len(s.suspects)))
			t.note("pattern|"+p.ID, "temporary rule until "+p.Expires.Format("2 Jan"), "the analyst: "+why)
		}
	}
}

// watchPatterns ends temporary rules that are over or that hit real visitors,
// and has the others block after a day.
func (t *Tuner) watchPatterns(w *learn.Window, now time.Time) {
	for i := range t.st.Temporary {
		x := &t.st.Temporary[i]
		still := map[uint64]bool{}
		for _, m := range w.Result("pattern|"+x.ID, 0, 0).Misses {
			if (m.Bad || m.Hostile()) && now.Sub(m.T) <= attackDays {
				still[m.Net] = true
			}
		}
		// Only those that keep to one page. The rest was meant to end.
		if x.Page != "" && x.Expires.Sub(now) < day && len(still) >= suspects {
			x.Expires = now.Add(attackFor * day)
			t.note("pattern|"+x.ID, "temporary rule until "+x.Expires.Format("2 Jan"), fmt.Sprintf("the attack goes on, from %d networks in three days", len(still)))
		}
	}
	t.st.Temporary = slices.DeleteFunc(t.st.Temporary, func(x Temporary) bool {
		var real learn.Support
		for _, m := range w.Result("pattern|"+x.ID, 0, 0).Misses {
			// Of newcomers, only those in whom the attack rules see nothing count.
			if !m.Bad && !m.Hostile() && (w.Real(m.Person) || m.Clear) {
				real.Add(m.Person, m.T)
			}
		}
		switch {
		case !now.Before(x.Expires):
			t.settle(x.Proposal, "ended", "its time was over")
			t.note("pattern|"+x.ID, "temporary rule over", "")
			return true
		case real.Couple():
			t.settle(x.Proposal, "refused", "real visitors sent something like it")
			t.note("pattern|"+x.ID, "temporary rule dropped", "real visitors sent something like it")
			return true
		}
		return false
	})
	for i := range t.st.Temporary {
		if x := &t.st.Temporary[i]; x.Mode == policy.Score && now.Sub(x.Since) >= day {
			x.Mode = policy.Block
			t.note("pattern|"+x.ID, "to block", "no real visitor has sent anything like it")
		}
	}
}
