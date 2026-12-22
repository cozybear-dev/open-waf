package tuner

import (
	"fmt"
	"math"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"

	"openwaf/internal/events"
	"openwaf/internal/features"
	"openwaf/internal/learn"
	"openwaf/internal/names"
	"openwaf/internal/policy"
)

// The analyst does what an engineer would do who looks after the firewall: once
// a day it goes over the evidence and has ideas. It is plain code, and a small
// model that knows from a field's name what the field is for. Its ideas are
// proposals like any other, so each has to pass the tests in proposal.go.

const (
	studyEvery = day
	maxDoubts  = 200 // fields studied in one go
	maxSpots   = 20  // attacks studied in one go
	maxSent    = 200 // kinds of value looked at for each
	perSpot    = 100 // combinations of signs considered for each
	perAttack  = 3   // rules for each in one go
	perKind    = 5   // proposals of one kind in one go

	minRegulars = 10

	attackDays = 3 * day // how recent an attack has to be
	attackFor  = 7       // days that a rule against it lasts
	manyValues = 5000    // more different ones than any fixed set has
)

// bar is how sure the model has to be that a field is meant for the kind of
// value that nearly all visitors send. Hardly any other field gets nothing but
// dates or addresses, so there it takes less.
var bar = map[features.Type]float64{
	features.Int: 0.6, features.Decimal: 0.6, features.Bool: 0.6,
	features.Date: 0.3, features.UUID: 0.3, features.Email: 0.3,
}

// openBelow is how sure the model can be that a field isn't for numbers, or whatever
// visitors sent so far, before the field gets more room than they have used.
const openBelow = 0.2

// certain reports whether a strict rule may be taken at its word. All visitors
// may have typed digits as their phone number until the first one adds a plus.
func certain(field string, r policy.Rule) bool {
	_, name, _ := strings.Cut(field, ":")
	if len(r.Types) == 0 || !slices.ContainsFunc(r.Types, func(k features.Type) bool { return k != features.Word }) {
		return true
	}
	odds, most := names.Guess(name), 0.0
	if len(odds) == 0 {
		return true // no opinion, so what visitors do decides
	}
	for _, k := range r.Types {
		switch k {
		case features.Int, features.Decimal, features.Bool, features.Email:
			most = max(most, odds.Holds(modelNames[k]))
		case features.Word:
		default: // nobody types an ID or a date by accident
			return true
		}
	}
	return most >= openBelow
}

// amounts are names of fields in which a negative number means trouble, such as
// ordering minus five. Elsewhere it is just a number: a server ID, a time zone, or
// -1 for "none".
var amounts = regexp.MustCompile(`(?i)(qty|quant|count|amount|amt|price|total|cost|sum|num|items?$|pieces|persons|people|guests|adults|children|nights|days|limit|size|page|offset|age$|stock|points|credit|balance|discount|tip$|fee|weight|units?$|aantal|menge|anzahl|cantidad|prijs|preis|precio|prix)`)

// roomy accepts any short text without the signs that attacks are made of. An
// apostrophe, & or = only raises an eyebrow: "c/o O'Brien", "Smith & Sons",
// "id=7". Attacks that get by with those are left to the second opinion.
func roomy(r policy.Rule) policy.Rule {
	return policy.Rule{Allow: learn.Harmless &^ policy.Groups(features.Equals), Soft: policy.Groups(features.Apostrophe | features.Pipe | features.Equals), MaxLen: max(64, r.MaxLen), Seen: r.Seen}
}

// limits are the longest values worth accepting.
var limits = map[features.Type]int{
	features.Bool: 5, features.Int: 20, features.Decimal: 30, features.UUID: 36, features.Date: 40, features.Email: 254, features.Word: 64,
}

var modelNames = map[features.Type]string{
	features.Bool: names.Bool, features.Int: names.Int, features.Decimal: names.Decimal,
	features.Date: names.Date, features.UUID: names.UUID, features.Email: names.Email, features.Word: names.Choice,
}

var kindNames = map[string]string{
	names.Bool: "yes or no", names.Int: "a whole number", names.Decimal: "a number", names.Date: "a date", names.UUID: "an ID",
	names.Email: "an email address", names.URL: "a web address", names.Choice: "one of a few words", names.Any: "any text",
}

// doubt is a field whose rule accepts more than the field seems to be for.
type doubt struct {
	key   string
	kind  features.Type // what nearly all visitors send
	rule  policy.Rule   // that would do
	sure  float64
	users int // in the last month
	real  map[uint64]bool
	dissent
	own map[string]uint64 // for words: who sent each, or 0 for several people
}

// spot is a field that attackers send things to and that lets them through.
type spot struct {
	page, field string
	nets        map[uint64]bool                   // of attackers
	sent        map[policy.Groups]map[uint64]bool // networks by all the signs in a value
	try         []policy.Groups                   // combinations of a few signs
	real        map[policy.Groups]bool            // a real visitor has sent it as well
}

// reach counts the networks and the kinds of value that a combination catches.
func (s *spot) reach(c policy.Groups) (nets, values int) {
	all := map[uint64]bool{}
	for signs, who := range s.sent {
		if signs&c == c {
			values++
			for n := range who {
				all[n] = true
			}
		}
	}
	return len(all), values
}

// best picks the combination that most attackers used, in most of what they
// sent, and of those the most particular.
func (s *spot) best() (c policy.Groups, nets int) {
	values := 0
	for _, x := range s.try {
		if s.real[x] {
			continue
		}
		n, v := s.reach(x)
		if n >= suspects && (n > nets || (n == nets && (v > values || (v == values && count(x) > count(c))))) {
			c, nets, values = x, n, v
		}
	}
	return
}

// look has the analyst go over the evidence, if it hasn't today.
func (t *Tuner) look(w *learn.Window, now time.Time) error {
	t.mu.Lock()
	if !t.cfg.Analyst || t.st.Frozen || now.Sub(t.st.Looked) < studyEvery {
		t.mu.Unlock()
		return nil
	}
	doubts, spots := t.doubts(w, now), t.spots(w, now)
	urgent, rest := slices.Concat(t.misleading(w), t.falseAlarms(w)), slices.Concat(t.newBait(w), t.sameKind(w, now))
	t.mu.Unlock()

	// One pass through last week's requests answers all questions.
	if err := t.study(w, doubts, spots); err != nil {
		return err
	}
	// What lets real visitors through goes first, then what keeps attacks out.
	ideas := slices.Concat(urgent, patterns(spots), stricter(doubts, w.Need), rest)
	t.Propose(ideas[:min(len(ideas), perRun)])

	t.mu.Lock()
	defer t.mu.Unlock()
	t.advise()
	t.st.Looked = now
	return t.save()
}

// doubts lists the fields to look at closely.
func (t *Tuner) doubts(w *learn.Window, now time.Time) (out []*doubt) {
	for _, key := range sortedKeys(t.st.Rules) {
		l := t.st.Rules[key]
		route, field := split(key)
		loc, name, _ := strings.Cut(field, ":")
		re := w.Routes[route]
		if len(l.Rule.Types) > 0 || (loc != "query" && loc != "form" && loc != "json") || re == nil {
			continue
		}
		e := re.Fields[field]
		if e == nil || e.Secret || !e.All.Enough(w.Need) {
			continue
		}
		d := &doubt{key: key, users: e.All.Clients(), real: map[uint64]bool{}, own: map[string]uint64{}}
		most := 0
		for _, k := range features.Types {
			if s := e.Kinds[k]; k != features.Empty && s != nil && s.Clients() > most {
				d.kind, most = k, s.Clients()
			}
		}
		common := func(k features.Type) bool { return e.Kinds[k] != nil && e.Kinds[k].Couple() }
		odds := names.Guess(name)
		if modelNames[d.kind] == "" {
			continue
		}
		d.sure = odds.Holds(modelNames[d.kind])
		types := []features.Type{d.kind}
		switch d.kind {
		case features.Int, features.Decimal:
			if common(features.Decimal) || odds[names.Decimal] > odds[names.Int] {
				types = []features.Type{features.Int, features.Decimal}
			}
		case features.Bool: // 1 and 0 will do as well
			types = append(types, features.Int)
		}
		need := bar[d.kind]
		if d.kind == features.Word {
			need = maybeWords
		}
		if d.sure < need {
			continue
		}
		longest := 0
		for _, k := range types {
			longest = max(longest, limits[k])
		}
		if l.Rule.MaxLen > 0 {
			longest = min(longest, l.Rule.MaxLen)
		}
		p := d.proposal(types, longest)
		if !t.possible(p, now) {
			continue // it failed lately, or the operator has decided
		}
		var err error
		if d.rule, err = tighter(l.Rule, p); err == nil {
			out = append(out, d)
		}
	}
	slices.SortStableFunc(out, func(a, b *doubt) int { return b.users - a.users })
	return out[:min(len(out), maxDoubts)]
}

// possible reports whether a proposal would be taken.
func (t *Tuner) possible(p Proposal, now time.Time) bool {
	q := p.tidy() // names that are too long get cut, and then mean something else
	return q.same(p) && t.check(q, now) == nil
}

func (d *doubt) proposal(types []features.Type, longest int) Proposal {
	p := Proposal{Kind: "tighten", Rule: d.key, MaxLen: longest}
	for _, k := range types {
		p.Types = append(p.Types, string(k))
	}
	return p
}

// spots lists the fields that known attackers got something through to lately,
// with the combinations of signs that several of them used.
func (t *Tuner) spots(w *learn.Window, now time.Time) (out []*spot) {
	const signs = policy.Groups(features.Risky | features.Equals | features.Paren | features.Colon | features.Slash | features.Bracket)
	at := map[string]*spot{}
	for _, h := range w.Hits {
		key := h.Page + "|" + h.Field
		if !(h.Bad || h.Hostile()) || now.Sub(h.T) > attackDays || t.page(h.Page) == "" || !reTimedFor.MatchString(h.Field) ||
			!slices.Contains(t.st.Known[h.Page], h.Field) || // one that attackers made up
			slices.ContainsFunc(t.st.Temporary, func(x Temporary) bool { return x.Fits(h.Page, h.Field, h.F) }) {
			continue
		}
		if l := t.st.Rules[key]; l != nil {
			if v := l.Rule.Check(h.F); v.Kind != "" && !v.Soft {
				continue // refused, or soon to be
			}
		}
		if at[key] == nil {
			at[key] = &spot{page: h.Page, field: h.Field, nets: map[uint64]bool{}, sent: map[policy.Groups]map[uint64]bool{}, real: map[policy.Groups]bool{}}
		}
		s, c := at[key], policy.Groups(h.F.Classes)&signs
		if s.sent[c] == nil {
			if len(s.sent) >= maxSent {
				continue
			}
			s.sent[c] = map[uint64]bool{}
		}
		s.sent[c][h.Net], s.nets[h.Net] = true, true
	}
	for _, key := range sortedKeys(at) {
		if s := at[key]; len(s.nets) >= suspects {
			out = append(out, s)
		}
	}
	slices.SortStableFunc(out, func(a, b *spot) int { return len(b.nets) - len(a.nets) })
	out = out[:min(len(out), maxSpots)]

	failed := map[string]bool{}
	for _, f := range t.st.Proposals {
		if f.Kind == "temporary" && (f.Done.IsZero() || (f.Status == "refused" && now.Sub(f.Done) < ban)) {
			failed[f.Page+"|"+f.Field+"|"+strings.Join(f.Signs, " ")] = true
		}
	}
	for _, s := range out {
		nets := map[policy.Groups]int{}
		for sent := range s.sent {
			for _, c := range combinations(sent) {
				if _, done := nets[c]; !done {
					nets[c], _ = s.reach(c)
				}
			}
		}
		for c, n := range nets {
			if p := s.proposal(c); n >= suspects && !failed[p.Page+"|"+p.Field+"|"+strings.Join(p.Signs, " ")] {
				s.try = append(s.try, c)
			}
		}
		slices.SortFunc(s.try, func(a, b policy.Groups) int {
			if d := nets[b] - nets[a]; d != 0 {
				return d
			}
			return int(int64(a) - int64(b))
		})
		s.try = s.try[:min(len(s.try), perSpot)]
	}
	return slices.DeleteFunc(out, func(s *spot) bool { return len(s.try) == 0 })
}

func (s *spot) proposal(c policy.Groups) Proposal {
	return Proposal{Kind: "temporary", Page: s.page, Field: s.field, Signs: signs(features.Classes(c)), Days: attackFor}
}

func count(g policy.Groups) (n int) {
	for ; g != 0; g &= g - 1 {
		n++
	}
	return
}

func signs(c features.Classes) (out []string) {
	for i, n := range features.Names {
		if c&(1<<i) != 0 {
			out = append(out, n)
		}
	}
	return out
}

// combinations returns every two or three signs of a set in which two at least
// are what attacks are made of, and one that isn't found in honest text.
func combinations(of policy.Groups) (out []policy.Groups) {
	var one []policy.Groups
	for g := of; g != 0; g &= g - 1 {
		one = append(one, g&-g)
	}
	add := func(c policy.Groups) {
		if count(c&policy.Groups(features.Risky)) >= 2 && c&policy.Groups(unusual) != 0 {
			out = append(out, c)
		}
	}
	for i, a := range one {
		for j, b := range one[i+1:] {
			add(a | b)
			for _, c := range one[i+j+2:] {
				add(a | b | c)
			}
		}
	}
	return out
}

// study goes through last week's requests, to see who stands against an idea.
func (t *Tuner) study(w *learn.Window, doubts []*doubt, spots []*spot) error {
	if len(doubts)+len(spots) == 0 {
		return nil
	}
	fields, attacked := map[string]*doubt{}, map[string]*spot{}
	for _, d := range doubts {
		fields[d.key] = d
	}
	for _, s := range spots {
		attacked[s.page+"|"+s.field] = s
	}
	return t.week(func(page string, e *events.Event) {
		p := w.Person(e.Client)
		if p == nil || p.Bad || p.Hostile() {
			return
		}
		real := w.Real(p)
		for i := range e.Fields {
			f := &e.Fields[i]
			key := page + "|" + f.Loc + ":" + f.Name
			if s := attacked[key]; s != nil && (real || (e.Action == "pass" && len(e.Rules) == 0)) {
				for _, c := range s.try {
					if policy.Groups(f.Classes)&c == c {
						s.real[c] = true
					}
				}
			}
			d := fields[key]
			if d == nil || e.Action != "pass" || e.Status >= 400 || f.Type == features.Empty {
				continue
			}
			if d.rule.Check(f.Features).Kind != "" {
				d.add(w, p, f.Features, e.T)
			}
			if !real {
				continue
			}
			d.real[p.ID] = true
			if d.kind == features.Word && len(d.own) < manyValues {
				if who, known := d.own[f.Hash]; !known {
					d.own[f.Hash] = p.ID
				} else if who != p.ID {
					d.own[f.Hash] = 0
				}
			}
		}
	})
}

const (
	maybeWords  = 0.15 // below this, the name speaks against a fixed set
	surelyWords = 0.5
)

// stricter turns the doubts that hold up into proposals.
func stricter(doubts []*doubt, need int) (out []Proposal) {
	for _, d := range doubts {
		n := len(d.real)
		if n < need || !few(len(d.harsh), len(d.mild), n) || d.newcomers(d.rule) {
			continue
		}
		p := d.proposal(d.rule.Types, d.rule.MaxLen)
		if d.kind == features.Word {
			// Do visitors keep coming up with new words? Then more are to come.
			single := 0
			for _, who := range d.own {
				if who != 0 {
					single++
				}
			}
			fixed := (d.sure >= surelyWords && single*10 <= n) || (n >= 100 && single*100 <= n)
			if !fixed || len(d.own) >= manyValues || len(d.mild) > 0 {
				continue
			}
			p.Why = fmt.Sprintf("%d visitors sent %d different words between them, and hardly ever a new one", n, len(d.own))
		} else {
			p.Why = fmt.Sprintf("a field of this name usually holds %s (%s), and that is what %d of %d visitors send", kindNames[modelNames[d.kind]], percent(d.sure), n-d.all(), n)
		}
		if out = append(out, p); len(out) >= perKind {
			break
		}
	}
	return out
}

func percent(p float64) string { return fmt.Sprintf("%.0f%%", math.Floor(100*p)) }

// patterns proposes temporary rules for the fields under attack, as few as it
// takes.
func patterns(spots []*spot) (out []Proposal) {
	for _, s := range spots {
		for range perAttack {
			c, nets := s.best()
			if c == 0 {
				break
			}
			p := s.proposal(c)
			p.Why = fmt.Sprintf("attackers in %d networks sent this lately, and nobody else did last week", nets)
			out = append(out, p)
			for signs := range s.sent { // what is left to deal with
				if signs&c == c {
					delete(s.sent, signs)
				}
			}
		}
	}
	return out[:min(len(out), perKind)]
}

// tripped is who set off an attack rule on a page.
type tripped struct {
	real      learn.Support
	attackers map[uint64]bool
}

// regulars reports whether those who set off a rule are regular visitors, over
// several days, and more than a handful of those who use the page.
func (x *tripped) regulars(w *learn.Window, page string) bool {
	all := 0
	if re := w.Routes[page]; re != nil {
		all = re.All.Established()
	}
	return x.real.EstablishedNets() >= suspects && x.real.Established() >= max(minRegulars, all/10) && x.real.Span() >= attackDays
}

type alarm struct {
	page string
	rule int
}

func alarms(w *learn.Window, now time.Time) map[alarm]*tripped {
	out := map[alarm]*tripped{}
	for _, h := range w.Hits {
		for _, rule := range h.Rules {
			at := alarm{h.Page, rule}
			if out[at] == nil {
				out[at] = &tripped{attackers: map[uint64]bool{}}
			}
			if h.Bad || h.Hostile() {
				out[at].attackers[h.ID] = true
			} else if h.Clean() {
				seen := h.T
				if seen.IsZero() {
					seen = now
				}
				out[at].real.Add(h.Person, seen)
			}
		}
	}
	return out
}

// falseAlarms finds attack rules that misjudge what real visitors do on a page.
func (t *Tuner) falseAlarms(w *learn.Window) (out []Proposal) {
	all := alarms(w, t.now())
	keys := make([]alarm, 0, len(all))
	for k := range all {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, func(a, b alarm) int {
		if d := all[b].real.Clients() - all[a].real.Clients(); d != 0 {
			return d
		}
		if d := strings.Compare(a.page, b.page); d != 0 {
			return d
		}
		return a.rule - b.rule
	})
	for _, k := range keys {
		p := Proposal{Kind: "exclude", Page: k.page, AttackRule: k.rule}
		if len(out) >= perKind || !t.possible(p, t.now()) || t.misjudges(w, k, all[k]) != "" {
			continue
		}
		p.Why = fmt.Sprintf("%d regular visitors set it off there, and %d attackers", all[k].real.Established(), len(all[k].attackers))
		out = append(out, p)
	}
	return out
}

// sameKind finds paths whose names are data, before there are enough of them
// for that to be plain.
func (t *Tuner) sameKind(w *learn.Window, now time.Time) (out []Proposal) {
	apart := t.apart(now)
	for _, at := range sortedKeys(w.Names) {
		n := w.Names[at]
		p := Proposal{Kind: "merge", Path: at}
		if len(out) >= perKind || n.Names < minNames || n.Visitors < w.Need || slices.Contains(w.Collapse, at+"/*") || apart[at+"/*"] ||
			!t.possible(p, now) || !alike(w, at) || t.mergeHurts(w, at+"/*", true) != "" {
			continue
		}
		p.Why = fmt.Sprintf("%d visitors used %d names there, and all those pages take the same fields", n.Visitors, n.Names)
		out = append(out, p)
	}
	return out
}

// alike reports whether the pages under a path take the same fields, as far as
// enough of them are known.
func alike(w *learn.Window, at string) bool {
	canon := policy.NewCollapser([]string{at + "/*"})
	pages, using := map[string]int{}, map[string]int{}
	for _, route := range sortedKeys(w.Routes) {
		re := w.Routes[route]
		method, path, _ := strings.Cut(route, " ")
		to := canon.Apply(path)
		if to == path || !re.All.Couple() {
			continue
		}
		pages[method+" "+to]++
		for field, e := range re.Fields {
			if e.Real.Couple() {
				using[method+" "+to+"|"+field]++
			}
		}
	}
	for key, n := range using {
		route, _ := split(key)
		if n*2 <= pages[route] {
			return false
		}
	}
	for _, n := range pages {
		if n >= minNames {
			return true
		}
	}
	return false
}

// loot matches what attackers look for and no page links to: hidden files,
// backups, dumps, settings, keys and logs. Someone else may ask for any other
// address one day, through an old link or because the app gets a new page.
var loot = regexp.MustCompile(`(^|/)\.[^/]+|\.(bak|backup|old|orig|save|swp|sql|sqlite3?|db|dump|zip|tar|gz|tgz|bz2|7z|rar|log|ini|conf|cfg|config|env|pem|key|p12|pfx|ya?ml)$`)

// newBait takes over addresses that only attackers ask for, so that the next
// one to ask is known for what they are.
func (t *Tuner) newBait(w *learn.Window) (out []Proposal) {
	kinds := map[string]bool{} // of file that the app does have
	for route := range w.Routes {
		kinds[strings.ToLower(path.Ext(route))] = true
	}
	found, now := w.OnlyAttackers(), t.now()
	paths := sortedKeys(found)
	slices.SortStableFunc(paths, func(a, b string) int { return found[b] - found[a] })
	for _, at := range paths {
		p := Proposal{Kind: "add_bait", Path: at}
		if len(out) >= min(perKind, maxExtraBait-len(t.st.Bait)) {
			break
		}
		if !loot.MatchString(at) || strings.HasPrefix(at, "/.well-known") || (!hiddenPath(at) && kinds[path.Ext(at)]) || t.isBait(at) || !t.possible(p, now) {
			continue
		}
		p.Why = fmt.Sprintf("attackers in %d networks asked for it, nobody else did, and the app has no such page", found[at])
		out = append(out, p)
	}
	return out
}

// misleading finds bait that regular visitors keep walking into.
func (t *Tuner) misleading(w *learn.Window) (out []Proposal) {
	off := slices.Concat(t.base.NoTraps, t.st.NoTraps)
	for _, at := range slices.Concat(t.bait(), t.cfg.Honeytokens.Paths, policy.Traps) {
		p := Proposal{Kind: "retire_bait", Path: at}
		if !slices.Contains(off, at) && t.leadsAstray(w, at) && t.possible(p, t.now()) && len(out) < perKind {
			p.Why = "visitors who do nothing else wrong keep asking for it, so a link or a program leads them there"
			out = append(out, p)
		}
	}
	return out
}

// leadsAstray reports whether bait catches visitors who mean no harm.
func (t *Tuner) leadsAstray(w *learn.Window, at string) bool {
	// What was taken over from attackers was a guess, so that goes sooner. So do
	// traps in pages: regulars don't get those, so only newcomers can tell.
	guess := slices.Contains(policy.Traps, at) || (slices.Contains(t.st.Bait, at) && !hiddenPath(at))
	return w.Astray(at) >= w.Need || (guess && w.Fooled(at))
}

func (t *Tuner) isBait(path string) bool {
	return slices.ContainsFunc(slices.Concat(t.bait(), t.cfg.Honeytokens.Paths), func(d string) bool { return strings.EqualFold(d, path) })
}

// separate reports whether bait isn't in the policy's list, but in pages or in
// the settings. It can only be switched off by name.
func (t *Tuner) separate(bait string) bool {
	return slices.Contains(policy.Traps, bait) || slices.ContainsFunc(t.cfg.Honeytokens.Paths, func(at string) bool { return strings.EqualFold(at, bait) })
}

// advise says what it thinks of the changes that are waiting for the operator.
func (t *Tuner) advise() {
	for _, id := range sortedKeys(t.st.Held) {
		h := t.st.Held[id]
		if h.Opinion {
			continue // the attack rules have given theirs
		}
		_, field := split(h.Rule)
		if _, name, ok := strings.Cut(field, ":"); ok {
			h.Advice, h.AdviceWhy = opinion(names.Guess(name), h)
		}
	}
}

// prose holds the signs people use in ordinary sentences.
const prose = features.Apostrophe | features.Everyday | features.Quote | features.Pipe | features.Percent | features.Dollar | features.Semicolon

func opinion(odds names.Odds, h *Held) (verdict, why string) {
	if len(odds) == 0 && (h.Next != nil || len(h.Values) > 0) {
		return "unsure", "the name of the field says nothing to go by"
	}
	kind, p := odds.Best()
	if h.Next != nil {
		if h.Nets == 0 {
			return "unsure", "it was asked before openwaf kept track of who sends what" // by an earlier version
		}
		if len(h.Next.Types) == 0 {
			return "unsure", "it is only about the length"
		}
		for k, name := range modelNames {
			if h.Next.Types[0] == k {
				kind, p = name, odds.Holds(name)
			}
		}
		switch {
		case h.Harmless > 0:
			return "unsure", fmt.Sprintf("%d of those who send something else send nothing that looks like an attack, so they may be real people", h.Harmless)
		case p < 0.8:
			return "unsure", fmt.Sprintf("a field of this name often holds %s, but not always", kindNames[kind])
		}
		return "accept", fmt.Sprintf("a field of this name usually holds %s (%s), and what the others send looks like an attack", kindNames[kind], percent(p))
	}
	if len(h.Values) == 0 {
		return "", ""
	}
	var used features.Classes
	one := true // each uses a single sign
	for _, v := range h.Values {
		risky := v.Classes & features.Risky
		used |= risky
		one = one && count(policy.Groups(risky)) <= 1
	}
	with := "what they send"
	if used != 0 {
		with = "text with " + strings.Join(signs(used), ", ")
	}
	switch {
	case kind != names.Any && p >= 0.6:
		return "dismiss", fmt.Sprintf("a field of this name usually holds %s (%s), not %s", kindNames[kind], percent(p), with)
	case kind == names.Any && p >= 0.6 && one && used&^prose == 0:
		return "accept", fmt.Sprintf("a field of this name usually holds any text, and %s is ordinary there", with)
	}
	return "unsure", fmt.Sprintf("the name doesn't settle whether %s belongs there; do you know visitors who would send that?", with)
}
