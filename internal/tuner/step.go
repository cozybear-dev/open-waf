package tuner

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"openwaf/internal/breaker"
	"openwaf/internal/events"
	"openwaf/internal/features"
	"openwaf/internal/learn"
	"openwaf/internal/mapper"
	"openwaf/internal/policy"
	"openwaf/internal/proxy"
)

const (
	day          = 24 * time.Hour
	enoughHits   = 1000    // requests a rule must have seen before it moves on
	thinAfter    = 7 * day // or this long, but then no further than score
	ban          = 14 * day
	oneIn        = 10_000 // requests of real users a rule may refuse
	manyNetworks = 100    // for a risky change to a rule in force
	replayDays   = 7 * day
	trialAgrees  = 0.9    // share of trial requests the app must accept
	maxLearned   = 15_000 // rules in all; a policy can hold 20,000
	maxPerRoute  = 200
	insistFor    = 12 * time.Hour
)

func split(key string) (route, field string) {
	route, field, _ = strings.Cut(key, "|")
	return
}

func (t *Tuner) handsOff(l *Life, now time.Time) bool { return l.Pinned || now.Before(l.Hold) }

func (t *Tuner) note(rule, what, why string) {
	t.changes = append(t.changes, Change{At: t.now(), Rule: rule, What: what, Why: why})
}

// move puts a rule in another mode. A new revision starts counting afresh.
func (t *Tuner) move(key string, l *Life, mode policy.Mode, fresh bool, why string) {
	l.Rule.Mode, l.Since, l.Note = mode, t.now(), ""
	if fresh {
		l.Rule.Rev++
		l.Born = 0
	}
	t.note(key, "to "+string(mode), why)
}

// Step takes in new events and moves every rule that is ready. It can be
// called at any time and as often as wanted. Reading takes long on a busy site,
// so the lock is held only while deciding.
func (t *Tuner) Step() error {
	t.stepping.Lock()
	defer t.stepping.Unlock()
	now := t.now()
	m, err := mapper.Load(t.cfg.DataDir)
	if err != nil {
		t.warn("the map of the app is unreadable", err)
	}
	t.mu.Lock()
	t.store.Collapse(union(union(t.st.Collapse, m.Collapse), t.st.Merged), t.apart(now))
	t.mu.Unlock()
	if _, err := t.store.Ingest(t.eventsDir()); err != nil {
		return fmt.Errorf("reading events: %w", err)
	}
	t.store.Purge(now)
	w, err := t.store.Window(now)
	if err != nil {
		return err
	}
	brk, err := breaker.Read(proxy.BreakerPath(t.cfg))
	if err != nil {
		return fmt.Errorf("paused rules: %w", err)
	}

	todo, err := t.decide(w, m, brk, now)
	if err != nil {
		return err
	}
	if !todo.empty() {
		if err := t.act(w, todo, now); err != nil {
			return err
		}
	}
	return t.look(w, now)
}

// act does the work that takes reading last week's events.
func (t *Tuner) act(w *learn.Window, todo work, now time.Time) error {
	objections, err := t.replay(w, todo.ready)
	if err != nil {
		return err
	}
	against, err := t.refusals(w, todo.next)
	if err != nil {
		return err
	}
	seen, err := t.sightings(w, todo.patterns)
	if err != nil {
		return err
	}
	veto := map[string]bool{}
	for key, c := range todo.big {
		veto[key] = t.letsAttackersIn(w, key, c.old, c.next)
	}

	t.mu.Lock()
	defer t.mu.Unlock()
	if t.st.Frozen {
		return nil // meanwhile
	}
	ready, big := todo.ready, todo.big
	unchanged := func(key string, rev int) *Life {
		if l := t.st.Rules[key]; l != nil && l.Rule.Rev == rev && !t.handsOff(l, now) {
			return l
		}
		return nil
	}
	for _, key := range sortedKeys(ready) {
		l := unchanged(key, ready[key].Rev)
		if l == nil {
			continue
		}
		if l.Note = objections[key]; l.Note != "" {
			l.Checked = now // reading a week again takes long; tomorrow will do
			continue
		}
		l.BlockAt = now
		t.move(key, l, policy.Block, false, "fits the last week's traffic")
	}
	for _, key := range sortedKeys(big) {
		c := big[key]
		l := unchanged(key, c.old.Rev)
		if l == nil {
			continue
		}
		if veto[key] {
			t.hold(key, "many regular visitors send this, but so do known attackers", c.who)
			continue
		}
		t.accept(key, l, c.who.values, fmt.Sprintf("regular visitors in %d networks send it", c.who.Nets()))
	}
	t.finishTrials(w, todo.next, against, now)
	t.startPatterns(todo.patterns, seen, now)
	return t.publish()
}

// work is what a step still has to read a week of events for.
type work struct {
	ready    map[string]policy.Rule    // to block from now on
	big      map[string]bigChange      // to accept more
	next     map[string]policy.Rule    // stricter ones to replace the rule in force
	patterns map[string]policy.Pattern // temporary ones, by proposal
}

func (w work) empty() bool { return len(w.ready)+len(w.big)+len(w.next)+len(w.patterns) == 0 }

// bigChange is a risky change that many regulars ask for. It still has to be
// checked against known attackers.
type bigChange struct {
	old, next policy.Rule
	who       *crowd
}

// decide does everything that needs no further reading, and returns the rules
// ready to block and the big changes, for which it does.
func (t *Tuner) decide(w *learn.Window, m *mapper.Result, brk breaker.File, now time.Time) (work, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.st.Step, t.st.Visitors, t.st.Need, t.st.Refused, t.st.Caught = now, w.Weekly, w.Need, w.Refused, w.Caught
	if t.st.Frozen {
		return work{}, t.save()
	}
	t.trips(brk, now)
	t.collapse(t.harmlessMerges(w, now))
	t.learn(w, now)
	t.declared(m, now)
	t.prune()
	t.limitItems(w, now)
	todo := work{big: t.mend(w, now), patterns: t.consider(w, now)}
	todo.next = t.tryNext(w, now)
	todo.ready = t.promote(w, now, now.Before(brk.Release))
	return todo, t.publish()
}

// apart lists the paths whose names must not be taken as data, because the
// operator went back to before that or decided about a rule below them.
func (t *Tuner) apart(now time.Time) map[string]bool {
	out := map[string]bool{}
	for at, until := range t.st.Apart {
		if now.Before(until) {
			out[at] = true
		} else {
			delete(t.st.Apart, at)
		}
	}
	for key, l := range t.st.Rules {
		if !t.handsOff(l, now) {
			continue
		}
		route, _ := split(key)
		_, path, _ := strings.Cut(route, " ")
		for i := 1; i < len(path); i++ {
			if path[i] == '/' {
				out[path[:i]+"/*"] = true
			}
		}
	}
	return out
}

// trips deals with rules the proxy has paused.
func (t *Tuner) trips(f breaker.File, now time.Time) {
	last := t.st.Trips
	for _, trip := range f.Trips {
		if !trip.At.After(t.st.Trips) {
			continue
		}
		if trip.At.After(last) {
			last = trip.At
		}
		if page, ok := strings.CutPrefix(trip.Rule, breaker.Items); ok {
			t.relearn(page, trip.Rev, now)
			continue
		}
		l := t.st.Rules[trip.Rule]
		if l == nil || l.Rule.Rev != trip.Rev || l.Rule.Mode != policy.Block {
			continue
		}
		if trip.Held {
			t.hold(trip.Rule, "refuses regular visitors again, less than a week after it was paused for that", nil)
			continue
		}
		l.Tripped = trip.At
	}
	t.st.Trips = last
	for _, key := range sortedKeys(t.st.Rules) {
		l := t.st.Rules[key]
		if l.Tripped.IsZero() || t.handsOff(l, now) {
			continue // a pinned rule stays paused in the proxy until we may act
		}
		if l.Tripped.Sub(l.BlockAt) < day {
			t.goEasy(key, l, now, ban, "it refused regular visitors as soon as it was in force")
		} else {
			t.goEasy(key, l, now, day, "it refused several regular visitors at once, so the app has probably changed")
		}
	}
}

// goEasy lets harmless mismatches pass for a while, to see what the app makes
// of them. What could be an attack is still refused.
func (t *Tuner) goEasy(key string, l *Life, now time.Time, d time.Duration, why string) {
	l.Rule.Lenient = true
	l.Rule.Rev++
	l.Born = 0
	l.Trial, l.NoTrial, l.Tripped, l.Note = now.Add(d), now.Add(max(d, 7*day)), time.Time{}, ""
	t.note(key, fmt.Sprintf("going easy on harmless things for %d days", d/day), why)
}

// harmlessMerges leaves out those that would loosen a rule in use. What was
// learned as if the pages were one is then ignored this once.
func (t *Tuner) harmlessMerges(w *learn.Window, now time.Time) (out []string) {
	for _, at := range w.Collapse {
		if !slices.Contains(t.st.Collapse, at) {
			if why := t.mergeHurts(w, at, false); why != "" {
				t.st.Apart[at] = now.Add(ban)
				t.note("", "keeping the pages under "+strings.TrimSuffix(at, "/*")+" apart", why)
				continue
			}
		}
		out = append(out, at)
	}
	return out
}

// collapse moves the rules of pages that turn out to be one and the same kind.
func (t *Tuner) collapse(paths []string) {
	if slices.Equal(t.st.Collapse, paths) {
		return
	}
	t.st.Collapse = slices.Clone(paths)
	canon := policy.NewCollapser(paths)
	moved := 0
	for _, key := range sortedKeys(t.st.Rules) {
		route, field := split(key)
		method, path, _ := strings.Cut(route, " ")
		to := canon.Apply(path)
		if to == path {
			continue
		}
		moved++
		l := t.st.Rules[key]
		delete(t.st.Rules, key)
		into := method + " " + to + "|" + field
		for _, h := range t.st.Held {
			if h.Rule == key {
				h.Rule = into // so that an answer finds it
			}
		}
		if other := t.st.Rules[into]; other != nil {
			// The more careful of the two, accepting what either did.
			mode, rev := other.Rule.Mode, max(other.Rule.Rev, l.Rule.Rev)
			if policy.Stronger(mode, l.Rule.Mode) {
				mode = l.Rule.Mode
			}
			other.Rule, _ = merge(other.Rule, l.Rule)
			other.Rule.Mode, other.Rule.Rev, other.Born = mode, rev+1, 0
			if l.Since.After(other.Since) {
				other.Since = l.Since
			}
			if l.Alone.After(other.Alone) {
				other.Alone = l.Alone
			}
			continue
		}
		l.Rule.Rev++
		l.Born = 0
		t.st.Rules[into] = l
	}
	if len(paths) > 0 {
		t.note("", "treating the names under "+strings.Join(paths, ", ")+" as one page each", fmt.Sprintf("many visitors use many different ones; %d rules moved along", moved))
	}
}

// learn makes rules from evidence, and loosens those not yet in force.
func (t *Tuner) learn(w *learn.Window, now time.Time) {
	seen := map[string]*open{} // fields that still have no rule
	defer func() { t.st.Open = seen }()
	routes := sortedKeys(w.Routes)
	slices.SortStableFunc(routes, func(a, b string) int { return w.Routes[b].All.Clients() - w.Routes[a].All.Clients() })
	for _, route := range routes {
		re := w.Routes[route]
		if strings.HasPrefix(route, "OTHER ") || !re.All.Enough(w.Need) {
			continue
		}
		t.start(route+"|params", policy.Rule{}, now, "the page is in regular use")
		if strings.Contains(route, "/{") {
			t.start(route+"|path", policy.Rule{}, now, "the page is in regular use")
		}
		var flags []string
		for fl, s := range re.Flags {
			if s.Some() {
				flags = append(flags, fl)
			}
		}
		slices.Sort(flags)
		t.st.Flags[route] = union(t.st.Flags[route], flags)

		fields := sortedKeys(re.Fields)
		slices.SortStableFunc(fields, func(a, b string) int { return re.Fields[b].All.Clients() - re.Fields[a].All.Clients() })
		for _, field := range fields[:min(len(fields), maxPerRoute)] {
			e := re.Fields[field]
			key := route + "|" + field
			if e.All.Some() {
				t.st.Known[route] = union(t.st.Known[route], []string{field})
			}
			l := t.st.Rules[key]
			if l != nil {
				l.Support = e.All.Clients()
				if l.Rule.Mode == policy.Learn && !t.handsOff(l, now) {
					delete(t.st.Rules, key) // the operator's wait is over; start again
					l = nil
				}
			}
			r := learn.Derive(e, w.Need)
			if r == nil {
				if l == nil && e.All.Some() && len(seen) < maxLearned {
					o := &open{Seen: e.Seen()}
					if was := t.st.Open[key]; was != nil {
						o.Alone, o.Quiet = was.Alone, was.Quiet
					}
					seen[key] = o
				}
				continue
			}
			if len(r.Types) > 0 && t.cfg.Analyst && !amounts.MatchString(field) {
				r.Neg = true
			}
			if l == nil {
				why := fmt.Sprintf("learned from %d visitors", e.All.Clients())
				if t.cfg.Analyst && !certain(field, *r) {
					*r, why = roomy(*r), why+", and the name says that it can hold more than they sent so far"
				}
				t.start(key, *r, now, why)
				t.st.Rules[key].Support = e.All.Clients()
				if was := t.st.Open[key]; was != nil {
					t.st.Rules[key].Alone = was.Alone
				}
				continue
			}
			l.Rule.Seen = r.Seen // no part of what the rule accepts, so nothing to announce or to try out
			if t.handsOff(l, now) {
				continue
			}
			next, risky := merge(l.Rule, *r)
			switch {
			case same(next, l.Rule), l.Tight: // made stricter on purpose
			case !risky:
				l.Rule = next // harmless, so the count goes on
				t.note(key, "accepts a little more", "real visitors send it")
			case l.Rule.Mode != policy.Block:
				l.Rule = next
				t.move(key, l, policy.Shadow, true, "real visitors send more than it allowed")
			}
		}
	}
}

// prune drops the rules with the least behind them when there are too many.
func (t *Tuner) prune() {
	if len(t.st.Rules) <= maxLearned {
		return
	}
	keys := slices.DeleteFunc(sortedKeys(t.st.Rules), func(k string) bool { return t.handsOff(t.st.Rules[k], t.now()) })
	slices.SortStableFunc(keys, func(a, b string) int {
		x, y := t.st.Rules[a], t.st.Rules[b]
		if (x.Rule.Mode == policy.Block) != (y.Rule.Mode == policy.Block) {
			if x.Rule.Mode == policy.Block {
				return 1
			}
			return -1
		}
		return x.Support - y.Support
	})
	n := min(len(keys), len(t.st.Rules)-maxLearned)
	for _, k := range keys[:n] {
		delete(t.st.Rules, k)
	}
	t.note("", fmt.Sprintf("dropped %d rules", n), "there were too many; the ones with the most visitors behind them stay")
}

func (t *Tuner) start(key string, r policy.Rule, now time.Time, why string) {
	if t.st.Rules[key] != nil {
		return
	}
	l := &Life{Rule: r}
	t.st.Rules[key] = l
	t.move(key, l, policy.Shadow, true, why)
}

// merge loosens a rule by what another one accepts. risky tells whether that
// lets in anything attacks are made of.
func merge(old, add policy.Rule) (policy.Rule, bool) {
	next := old
	if len(old.Types) > 0 && len(add.Types) == 0 {
		add.Mode, add.Rev, add.Lenient = old.Mode, old.Rev, old.Lenient
		return add, true // turned out to be text
	}
	if len(add.Types) > 0 {
		if len(old.Types) == 0 {
			return old, false // the looser one stays; tightening is a new decision
		}
		next.Types = slices.Clone(old.Types)
		for _, ty := range add.Types {
			// Naming a kind that is accepted anyway would make a difference: among
			// numbers a few words are suspect, among words they are not.
			if !next.Accepts(ty) {
				next.Types = append(next.Types, ty)
			}
		}
	}
	next.Seen = old.Seen | add.Seen
	next.Neg = old.Neg || add.Neg
	next.MaxLen = max(old.MaxLen, add.MaxLen)
	next.Free = old.Free || add.Free
	next.Allow = old.Allow | add.Allow
	next.Soft = (old.Soft | add.Soft) &^ next.Allow
	if next.Free {
		next.Allow, next.Soft = 0, 0
	}
	gain := (next.Allow | next.Soft) &^ (old.Allow | old.Soft | policy.Groups(features.Everyday)) // which is tolerated anyway
	return next, (next.Free && !old.Free) || gain&policy.Groups(policy.Code) != 0
}

// same reports whether two rules accept the same. What they have seen is no
// part of that.
func same(a, b policy.Rule) bool {
	return a.Lenient == b.Lenient && slices.Equal(a.Types, b.Types) && a.Allow == b.Allow && a.Soft == b.Soft && a.Free == b.Free && a.MaxLen == b.MaxLen && a.Neg == b.Neg
}

// declared adds what the app itself says about its inputs.
func (t *Tuner) declared(m *mapper.Result, now time.Time) {
	canon := policy.NewCollapser(t.st.Collapse)
	for _, f := range m.Fields {
		method, path, _ := strings.Cut(f.Route, " ")
		route := method + " " + canon.Apply(path)
		t.st.Known[route] = union(t.st.Known[route], []string{f.Name})
		if len(f.Types) > 0 {
			n := f.MaxLen
			t.start(route+"|"+f.Name, policy.Rule{Types: f.Types, MaxLen: n, Neg: true}, now, "declared in "+f.Source)
		}
	}
}

type crowd struct {
	learn.Support
	values []features.Features
}

func (c *crowd) add(m learn.Miss) {
	c.Add(m.Person, m.T)
	for _, v := range c.values {
		if v.Type == m.F.Type && v.Classes == m.F.Classes && v.Len >= m.F.Len && v.Neg == m.F.Neg {
			return
		}
	}
	if len(c.values) < 50 {
		c.values = append(c.values, m.F)
	}
}

// mend repairs rules in force that refuse real visitors, whoever they are. It
// returns the big changes, which need another check.
func (t *Tuner) mend(w *learn.Window, now time.Time) map[string]bigChange {
	big := map[string]bigChange{}
	for _, key := range sortedKeys(t.st.Open) {
		o := t.st.Open[key]
		l := &Life{Alone: o.Alone, Quiet: o.Quiet}
		t.opinions(key, l, w, w.Result(key, 0, 0).Misses, now)
		o.Alone = l.Alone
	}
	for _, key := range sortedKeys(t.st.Rules) {
		l := t.st.Rules[key]
		route, field := split(key)
		if l.Born == 0 || field == "params" {
			continue
		}
		res := w.Result(key, l.Rule.Rev, l.Born)
		res.Misses = t.opinions(key, l, w, res.Misses, now)
		if t.handsOff(l, now) || field == "path" {
			continue
		}
		if !l.Trial.IsZero() && !now.Before(l.Trial) {
			t.endTrial(w, key, l, res, now)
			continue
		}
		if l.Was != nil {
			// The analyst had this rule made stricter. Two real visitors who were fine
			// with the old one are enough to go back, or a few newcomers.
			hurt := map[uint64]bool{}
			d := &dissent{}
			for _, m := range res.Misses {
				if v := l.Was.Rule.Check(m.F); !m.T.After(l.Quiet) || l.Rule.Check(m.F).Kind == "" || (v.Kind != "" && !v.Soft) {
					continue
				}
				if w.Real(m.Person) {
					hurt[m.ID] = true
				}
				d.add(w, m.Person, m.F, m.T)
			}
			if !l.Was.Accepted && (len(hurt) >= 2 || d.newcomers(l.Rule)) {
				t.takeBack(key, l, "visitors sent what the stricter rule refuses")
				continue
			}
		}
		if t.insisted(key, l, w, res) {
			continue
		}
		var harmless, risky, shown crowd
		for _, m := range res.Misses {
			if m.Soft || !m.T.After(l.Quiet) || l.Rule.Check(m.F).Kind == "" {
				continue
			}
			switch {
			case m.Trusted && m.OK:
				shown.add(m)
			case !m.Blocked || !w.Real(m.Person):
			case m.Risky:
				risky.add(m)
			default:
				harmless.add(m)
			}
		}
		users, regulars := 0, 0
		if re := w.Routes[route]; re != nil && re.Fields[field] != nil {
			users, regulars = re.Fields[field].All.Clients(), re.Fields[field].All.Established()
		}
		if shown.Clients() > 0 {
			t.accept(key, l, shown.values, "a trusted source sends it")
			continue
		}
		if risky.Some() {
			if risky.EstablishedNets() >= manyNetworks && risky.Established()*10 >= regulars {
				next := l.Rule
				for _, v := range risky.values {
					next = widen(next, v)
				}
				big[key] = bigChange{l.Rule, next, &risky}
			} else {
				t.hold(key, "visitors who otherwise use the app normally send this, but too few to be sure it isn't an attack", &risky)
			}
		}
		if l.Trial.IsZero() && l.Rule.Mode == policy.Block && now.After(l.NoTrial) && harmless.Nets() >= 3 && harmless.Clients() >= max(5, users/50) {
			t.goEasy(key, l, now, day, fmt.Sprintf("it refused %d visitors for something harmless", harmless.Clients()))
		}
	}
	return big
}

// opinions deals with requests refused on a second opinion, and returns the
// other mismatches. If regulars in several networks are refused, or a crowd of
// newcomers, openwaf does without it for a while: whatever the rule itself
// refuses stays refused. If it is only one or two regulars, the operator is
// asked, since they could also be attackers who have waited for this.
//
// This goes for pinned rules too, as it doesn't change what they accept.
func (t *Tuner) opinions(key string, l *Life, w *learn.Window, misses []learn.Miss, now time.Time) (rest []learn.Miss) {
	var c, sent crowd // sent: maybe by another website, as payments and logins return
	times := 0
	for _, m := range misses {
		switch {
		case m.Kind != "attack":
			rest = append(rest, m)
		case !m.Blocked || !w.Real(m.Person) || !m.T.After(l.Alone) || !m.T.After(l.Quiet):
		case m.Foreign:
			sent.add(m)
		default:
			c.add(m)
			if m.Est {
				times++
			}
		}
	}
	id := heldID(key + opinionQuestion)
	switch {
	case now.Before(l.Alone):
	case sent.EstablishedNets() >= 10:
		c = sent
		fallthrough
	case c.EstablishedNets() >= 3 || (c.Clients() >= 10 && c.Nets() >= 8):
		l.Alone = now.Add(lasts)
		delete(t.st.Held, id)
		t.note(key, "no longer asking the attack rules for a month", fmt.Sprintf("they misjudged %d visitors in %d networks", c.Clients(), c.Nets()))
	case times >= 2:
		h := t.st.Held[id]
		if h == nil {
			h = &Held{ID: id, Rule: key, Opinion: true, Since: now}
			t.st.Held[id] = h
			t.note(key, "waiting for you", "the attack rules object to what a regular visitor sends")
		}
		h.Why = "a regular visitor was refused because the attack rules recognise an attack in what they send; accept if that is normal here"
		h.Clients, h.Nets, h.Last = c.Clients(), c.Nets(), now
	}
	return rest
}

// opinionQuestion sets these questions apart from others about the same rule.
const opinionQuestion = "#opinion"

// insisted accepts what a regular visitor keeps sending although it is refused,
// if it can do no harm at all: a single word or another kind of number, say
// "12a" for a house number. Anything more takes several people.
func (t *Tuner) insisted(key string, l *Life, w *learn.Window, res learn.Result) bool {
	first, next, who := map[uint64]time.Time{}, l.Rule, 0
	for _, m := range res.Misses {
		if m.Kind != "type" || !m.Blocked || m.Risky || !m.Est || !w.Real(m.Person) || !m.T.After(l.Quiet) || l.Rule.Accepts(m.F.Type) || m.F.Type == features.Text || m.F.Type == features.URL {
			continue
		}
		if at, known := first[m.ID]; !known {
			first[m.ID] = m.T
		} else if m.T.Sub(at) >= insistFor {
			next = widen(next, features.Features{Type: m.F.Type, Len: 1, Classes: m.F.Classes})
			who++
		}
	}
	if who == 0 || same(next, l.Rule) {
		return false
	}
	l.Rule = next
	l.Rule.Rev++
	l.Born = 0
	t.note(key, "accepts a little more", "a regular visitor keeps sending it, and it can do no harm")
	return true
}

func (t *Tuner) accept(key string, l *Life, values []features.Features, why string) {
	next := l.Rule
	for _, v := range values {
		next = widen(next, v)
	}
	delete(t.st.Held, heldID(key))
	if same(next, l.Rule) {
		return
	}
	l.Rule = next
	l.Rule.Rev++
	l.Born = 0
	t.note(key, "accepts more", why)
}

func heldID(key string) string {
	h := sha256.Sum256([]byte(key))
	return hex.EncodeToString(h[:4])
}

func (t *Tuner) hold(key, why string, c *crowd) {
	id := heldID(key)
	h := t.st.Held[id]
	if h == nil {
		h = &Held{ID: id, Rule: key, Since: t.now()}
		t.st.Held[id] = h
		t.note(key, "waiting for you", why)
	}
	h.Why, h.Last = why, t.now()
	if c != nil {
		h.Clients, h.Nets, h.Values = c.Clients(), c.Nets(), c.values
	}
}

// endTrial looks at what the app made of the requests the rule would have
// refused.
func (t *Tuner) endTrial(w *learn.Window, key string, l *Life, res learn.Result, now time.Time) {
	l.Trial = time.Time{}
	var ok, all int
	var c crowd
	for _, m := range res.Misses {
		if m.Risky || !w.Real(m.Person) {
			continue
		}
		all++
		if m.OK {
			ok++
			c.add(m)
		}
	}
	why := "nothing unusual came in meanwhile"
	if all > 0 {
		why = "the app doesn't accept those requests either"
		l.NoTrial = now.Add(ban)
		if float64(ok) >= trialAgrees*float64(all) {
			for _, v := range c.values {
				l.Rule = widen(l.Rule, v)
			}
			why = "the app accepts those requests, so the rule does too now"
			l.NoTrial = now
		}
	}
	l.Rule.Lenient = false
	l.Rule.Rev++
	l.Born = 0
	t.note(key, "fully in force again", why)
}

// objection says why a rule shouldn't move on, going by how it has done. It
// also returns who sent what the rule calls risky.
func objection(r policy.Rule, res learn.Result) (string, *learn.Support) {
	n := 0
	var likely, others learn.Support
	content := len(r.Types) > 0 || r.Allow != 0 || r.Free
	for _, m := range res.Misses {
		if m.Soft || !m.OK || !m.Clean() || (content && r.Check(m.F).Kind == "") {
			continue
		}
		if m.Risky {
			likely.Add(m.Person, m.T)
			continue
		}
		n++
		others.Add(m.Person, m.T)
	}
	switch {
	case others.Couple() && n*oneIn > res.N, others.EstablishedNets() >= 3:
		return "it would refuse harmless requests", nil
	case likely.Some():
		return "real visitors send what it would refuse", &likely
	}
	return "", &likely
}

// promote moves rules that have proven themselves one step further, and returns
// those ready to block.
func (t *Tuner) promote(w *learn.Window, now time.Time, releasing bool) map[string]policy.Rule {
	ready := map[string]policy.Rule{}
	for _, key := range sortedKeys(t.st.Rules) {
		l := t.st.Rules[key]
		_, field := split(key)
		if l.Born == 0 || t.handsOff(l, now) || !l.Trial.IsZero() || now.Sub(l.Since) < day {
			continue
		}
		res := w.Result(key, l.Rule.Rev, l.Born)
		switch l.Rule.Mode {
		case policy.Shadow:
			if field != "params" { // links with new parameters are normal
				if l.Note, _ = objection(l.Rule, res); l.Note != "" {
					continue
				}
			}
			switch {
			case res.N >= enoughHits:
				t.move(key, l, policy.Score, false, fmt.Sprintf("fits %d requests", res.N))
			case now.Sub(l.Since) >= thinAfter:
				l.Thin = true
				t.move(key, l, policy.Score, false, fmt.Sprintf("fits, but only %d requests to go by, so no further for now", res.N))
			default:
				l.Note = fmt.Sprintf("%d of %d requests seen", res.N, enoughHits)
			}
		case policy.Score:
			if field == "params" {
				continue
			}
			if l.Thin = res.N < enoughHits; l.Thin {
				l.Note = fmt.Sprintf("%d of %d requests seen", res.N, enoughHits)
				continue
			}
			if releasing {
				l.Note = "waiting for the new version of the app to settle"
				continue
			}
			if now.Sub(l.Checked) < day {
				continue // the note says why
			}
			if l.Note, _ = objection(l.Rule, res); l.Note == "" {
				ready[key] = l.Rule
			}
		}
	}
	return ready
}

// week runs through the last week's events, with the page each belongs to.
func (t *Tuner) week(fn func(page string, e *events.Event)) error {
	t.mu.Lock()
	canon := policy.NewCollapser(t.st.Collapse)
	t.mu.Unlock()
	segs, err := events.Finished(t.eventsDir())
	if err != nil {
		return err
	}
	for _, seg := range segs {
		if t.now().Sub(events.SegmentStart(seg)) > replayDays {
			continue
		}
		events.Read(filepath.Join(t.eventsDir(), seg), func(e *events.Event) bool {
			fn(e.Method+" "+canon.Apply(e.Route), e)
			return true
		})
	}
	return nil
}

// each runs through the last week's values of the given rules' fields.
func (t *Tuner) each(rules map[string]policy.Rule, fn func(key string, r *policy.Rule, e *events.Event, f *events.Field)) error {
	if len(rules) == 0 {
		return nil
	}
	byRoute := map[string][]string{}
	for key := range rules {
		route, _ := split(key)
		byRoute[route] = append(byRoute[route], key)
	}
	return t.week(func(page string, e *events.Event) {
		for _, key := range byRoute[page] {
			_, field := split(key)
			r := rules[key]
			for i := range e.Fields {
				if f := &e.Fields[i]; f.Loc+":"+f.Name == field {
					fn(key, &r, e, f)
				}
			}
		}
	})
}

// replay checks rules against last week's traffic, request by request. It
// returns an objection for each rule that would have refused real users.
func (t *Tuner) replay(w *learn.Window, rules map[string]policy.Rule) (map[string]string, error) {
	type tally struct {
		n, refused     int
		others, likely learn.Support
	}
	all := map[string]*tally{}
	err := t.each(rules, func(key string, r *policy.Rule, e *events.Event, f *events.Field) {
		p := w.Person(e.Client)
		if e.Action != "pass" || e.Status >= 400 || p == nil || !p.Clean() {
			return
		}
		c := all[key]
		if c == nil {
			c = &tally{}
			all[key] = c
		}
		c.n++
		switch v := r.Check(f.Features); {
		case v.Kind == "" || v.Soft:
		case v.Risky:
			c.likely.Add(p, e.T)
		default:
			c.refused++
			c.others.Add(p, e.T)
		}
	})
	out := map[string]string{}
	for key, c := range all {
		switch {
		case c.likely.Some():
			out[key] = "it would have refused what real visitors sent last week"
		case c.others.Couple() && c.refused*oneIn > c.n, c.others.EstablishedNets() >= 3:
			out[key] = fmt.Sprintf("it would have refused %d of %d harmless requests last week", c.refused, c.n)
		}
	}
	return out, err
}

// letsAttackersIn reports whether a looser rule would have let through what the
// current one kept from a known attacker.
func (t *Tuner) letsAttackersIn(w *learn.Window, key string, old, next policy.Rule) (yes bool) {
	t.each(map[string]policy.Rule{key: old}, func(_ string, r *policy.Rule, e *events.Event, f *events.Field) {
		if p := w.Person(e.Client); p == nil || !(p.Attacker() || p.Hostile()) || !f.Risky {
			return
		}
		was, is := r.Check(f.Features), next.Check(f.Features)
		yes = yes || (was.Risky && !was.Soft && is.Kind == "")
	})
	return yes
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func union(a, b []string) []string {
	out := slices.Clone(a)
	for _, s := range b {
		if !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	slices.Sort(out)
	return out
}
