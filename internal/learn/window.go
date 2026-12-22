package learn

import (
	"maps"
	"math/bits"
	"slices"
	"strconv"
	"strings"
	"time"

	"openwaf/internal/features"
	"openwaf/internal/policy"
)

const (
	settle      = 24 * time.Hour // how old an event must be to teach
	perNetwork  = 3              // clients one network counts for
	minNetworks = 3
	minSpan     = 12 * time.Hour
	fewPeople   = 5  // enough to be real, not enough to be common
	fewRegulars = 3  // the same for established clients
	busyClient  = 5  // good requests that make a browser look real
	manyNames   = 40 // names under one path that make them data
	maxNetworks = 5000
	ownNames    = 5       // names under one path that one client can add
	triedMany   = 3       // kinds of risky value that make a refused client an attacker
	maxPeople   = 400_000 // beyond this, a shorter time has to do
	maxLost     = 100_000
	maxPeers    = 20 // networks noted for an address
)

var maxHits = 50_000 // the newest are kept

// Support is the evidence that something is normal: who did it, and when.
type Support struct {
	nets        map[uint64][]uint64
	est         map[uint64]uint64 // established clients and their networks
	n           int
	first, last time.Time
	Trusted     bool // a trusted source did it
}

func (s *Support) add(c *Person, first, last time.Time) {
	if s.nets == nil {
		s.nets, s.est = map[uint64][]uint64{}, map[uint64]uint64{}
	}
	if s.first.IsZero() || first.Before(s.first) {
		s.first = first
	}
	if last.After(s.last) {
		s.last = last
	}
	s.Trusted = s.Trusted || c.Trusted
	if c.Est && len(s.est) < maxNetworks {
		s.est[c.ID] = c.Net
	}
	l, known := s.nets[c.Net]
	if len(l) >= perNetwork || slices.Contains(l, c.ID) || (!known && len(s.nets) >= maxNetworks) {
		return
	}
	s.nets[c.Net] = append(l, c.ID)
	s.n++
}

// Add counts one person at one moment.
func (s *Support) Add(p *Person, at time.Time) { s.add(p, at, at) }

// Established counts established clients.
func (s *Support) Established() int { return len(s.est) }

// Clients counts people, at most three from any one network.
func (s *Support) Clients() int { return s.n }

// Enough is the bar for calling something normal.
func (s *Support) Enough(need int) bool {
	return s.Trusted || (s.n >= need && len(s.nets) >= minNetworks && s.last.Sub(s.first) >= minSpan)
}

// Some is the bar for not treating it as an attack. It always takes several
// networks, since cookies cost an attacker nothing.
func (s *Support) Some() bool {
	return s.Trusted || (s.n >= fewPeople && len(s.nets) >= minNetworks) || s.EstablishedNets() >= fewRegulars
}

// Couple is the bar for harmless things: more than one person's quirk.
func (s *Support) Couple() bool { return s.Trusted || (s.n >= 2 && len(s.nets) >= 2) }

// Nets counts networks.
func (s *Support) Nets() int { return len(s.nets) }

// EstablishedNets counts the networks of established clients.
func (s *Support) EstablishedNets() int {
	nets := map[uint64]bool{}
	for _, n := range s.est {
		nets[n] = true
	}
	return len(nets)
}

// Evidence is what is known about one field.
type Evidence struct {
	All    Support // everyone nothing speaks against
	Real   Support // those who have used the app in earnest
	Clean  Support // those who behave like real users
	Kinds  map[features.Type]*Support
	Texts  Support                       // clean ones who sent more than a single word
	Groups map[features.Classes]*Support // and the signs they used

	// The same for the rest. One-off visitors are often scanners, so they carry
	// less weight, but many of them are first-time customers.
	OtherTexts  Support
	OtherGroups map[features.Classes]*Support

	Negative Support
	Secret   bool

	longest map[uint64]int // by network
	shown   int            // by a trusted source
}

// Longest is the greatest length that isn't just one network's.
func (e *Evidence) Longest() int {
	first, second := 0, 0
	for _, n := range e.longest {
		if n > first {
			first, second = n, first
		} else if n > second {
			second = n
		}
	}
	if len(e.longest) == 1 {
		second = first
	}
	return max(second, e.shown)
}

type RouteEvidence struct {
	N      int
	All    Support
	Real   Support // those who have used the app in earnest
	Fields map[string]*Evidence
	Flags  map[string]*Support
}

// Person is a client over the whole window.
type Person struct {
	ID, Net uint64
	Addr    uint64
	Browser bool // keeps cookies
	OK      int
	Est     bool
	Trusted bool
	Bad     bool
	Alarm   bool // set off an attack rule
	Decoys  []string
	Tried   []features.Classes
}

// Hostile reports whether a client has gone through several kinds of attack.
func (c *Person) Hostile() bool { return len(c.Tried) >= triedMany }

// Clean reports whether a client behaves like a real user.
func (c *Person) Clean() bool {
	return !c.Bad && !c.Hostile() && (c.Trusted || c.Est || (c.Browser && c.OK >= busyClient))
}

// Attacker reports whether there is no doubt left.
func (c *Person) Attacker() bool {
	return slices.Contains(c.Decoys, "decoy-cookie") || slices.Contains(c.Decoys, "decoy-secret") || len(c.Decoys) >= 2
}

// Miss is a mismatch with a rule, and who caused it.
type Miss struct {
	*Person
	Kind    string
	Risky   bool
	Soft    bool
	Mode    policy.Mode
	OK      bool
	Blocked bool
	T       time.Time
	F       features.Features
	Clear   bool // the attack rules found nothing in the request
	Foreign bool // may have been sent by another website
}

// Hit is a request that tripped attack rules.
type Hit struct {
	Page string
	*Person
	Rules []int
	Field string
	F     features.Features
	T     time.Time
}

// asked is who wanted an address the app doesn't have.
type asked struct {
	attackers []uint64 // networks, a few of them
	others    bool     // someone nothing is known against
	real      bool     // a real visitor
}

// Names is how many different names real visitors use under a path.
type Names struct{ Names, Visitors int }

// Result is how a rule has done since it was made.
type Result struct {
	N      int
	Misses []Miss
}

// Refusals is how many requests were turned away, and whose.
type Refusals struct {
	Requests int `json:"requests"`
	Visitors int `json:"visitors"`
	Regulars int `json:"regulars"` // those of them who are established and did nothing worse
}

// Caught is who fell for bait in the last 30 days.
type Caught struct {
	Visitors int            `json:"visitors"`
	By       map[string]int `json:"by,omitempty"` // path, trap, "cookie" or "secret"
}

// Window is the evidence of the last 30 days.
type Window struct {
	Refused  Refusals // in the last 7 days
	Weekly   int      // active clients in the last 7 days
	Need     int      // clients that make something normal
	Collapse []string
	Routes   map[string]*RouteEvidence
	Hits     []Hit
	Names    map[string]Names // by path
	Items    map[string]*Use  // by address in lower case, and policy.Missing
	Bait     map[string]int   // visitors caught, by path
	Caught   Caught

	loose      policy.Collapser
	visited    map[string]bool // addresses, in lower case, that real visitors asked for
	lost       map[string]*asked
	fooled     map[string]*Support // those who used the app in earnest, opened this bait and did nothing else wrong
	people     map[uint64]*Person
	addrOK     map[uint64]int // good requests by address
	regularsAt map[uint64]int
	counts     map[string]map[int]int
	misses     map[string][]Miss
}

func id(key string) uint64 {
	if len(key) < 3 {
		return 0
	}
	n, _ := strconv.ParseUint(key[2:], 16, 64)
	return n ^ uint64(key[0])*0x9E3779B97F4A7C15
}

// Real reports whether a client has used the app in earnest. It takes less than
// Clean, so that newcomers and programs without cookies are heard when a rule
// refuses them.
func (w *Window) Real(c *Person) bool {
	return !c.Bad && !c.Hostile() && (c.Trusted || c.Est || c.OK >= busyClient || w.addrOK[c.Addr] >= 4*busyClient)
}

// Person returns what is known about a client, or nil.
func (w *Window) Person(key string) *Person { return w.people[id(key)] }

// Window reads the evidence as of now.
func (s *Store) Window(now time.Time) (*Window, error) {
	w := &Window{Items: map[string]*Use{}, regularsAt: map[uint64]int{}, Routes: map[string]*RouteEvidence{}, Names: map[string]Names{}, Bait: map[string]int{}, visited: map[string]bool{}, lost: map[string]*asked{}, fooled: map[string]*Support{}, people: map[uint64]*Person{}, addrOK: map[uint64]int{}, counts: map[string]map[int]int{}, misses: map[string][]Miss{}}
	all := slices.SortedFunc(slices.Values(s.periods()), time.Time.Compare)
	all = slices.DeleteFunc(all, func(at time.Time) bool { return now.Sub(at) > keep || at.After(now) })

	badAddr, active, refused := map[uint64]bool{}, map[uint64]bool{}, map[uint64]bool{}
	for i := len(all) - 1; i >= 0; i-- { // newest first
		at := all[i]
		if len(w.people) > maxPeople && now.Sub(at) > 7*24*time.Hour {
			all = all[i+1:]
			break
		}
		var head digestHead
		var cs []client
		if s.read(at, 2, &head, &cs) != nil {
			continue
		}
		for _, c := range cs {
			k := id(c.Key)
			p := w.people[k]
			if p == nil {
				p = &Person{ID: k, Net: id(c.Net), Addr: id(c.Addr), Browser: strings.HasPrefix(c.Key, "c_")}
				w.people[k] = p
			}
			p.OK += c.OK
			w.addrOK[p.Addr] += c.OK
			p.Est, p.Trusted, p.Bad, p.Alarm = p.Est || c.Est, p.Trusted || c.Trusted, p.Bad || c.Bad, p.Alarm || c.Alarm
			for _, d := range c.Decoys {
				if !slices.Contains(p.Decoys, d) {
					p.Decoys = append(p.Decoys, d)
				}
			}
			for _, g := range c.Tried {
				if !slices.Contains(p.Tried, g) {
					p.Tried = append(p.Tried, g)
				}
			}
			if c.Bad {
				badAddr[id(c.Addr)] = true
			}
			if c.Refused > 0 && now.Sub(at) <= 7*24*time.Hour {
				w.Refused.Requests += c.Refused
				refused[k] = true
			}
			if c.OK > 0 && now.Sub(at) <= 7*24*time.Hour {
				active[k] = true
			}
		}
	}
	w.Caught.By = map[string]int{}
	for _, p := range w.people {
		if len(p.Decoys) > 0 {
			w.Caught.Visitors++
		}
		for _, d := range p.Decoys {
			w.Caught.By[strings.TrimLeft(strings.TrimPrefix(d, "decoy"), ":-")]++
			if at, ok := strings.CutPrefix(d, "decoy:"); ok {
				w.Bait[at]++
				if len(p.Decoys) == 1 && !p.Hostile() && (p.Est || (p.OK >= busyClient && !p.Alarm)) {
					support(w.fooled, at).add(p, now, now)
				}
			}
		}
	}
	// Regulars of several networks in the same trap were led there. That is no
	// reason not to listen to them.
	for _, p := range w.people {
		if len(p.Decoys) == 1 && p.Est && !p.Hostile() {
			if at, ok := strings.CutPrefix(p.Decoys[0], "decoy:"); ok && w.Astray(at) > 0 {
				p.Bad = false
			}
		}
	}
	perNet := map[uint64]int{}
	for k, p := range w.people {
		// Someone new at an address that opened bait may well be the same person.
		if badAddr[p.Addr] && !p.Est && !p.Trusted {
			p.Bad = true
		}
		if p.Est && p.Clean() {
			w.regularsAt[p.Addr]++
		}
		// Counted as evidence is, so invented visitors can't raise the bar.
		if active[k] && !p.Bad && perNet[p.Net] < perNetwork {
			perNet[p.Net]++
			w.Weekly++
		}
	}
	w.Need = min(50, max(5, (w.Weekly+49)/50))
	w.Refused.Visitors = len(refused)
	for k := range refused {
		if p := w.people[k]; p.Est && !p.Bad && !p.Hostile() {
			w.Refused.Regulars++
		}
	}

	// Names under a path are data when many real users see many different ones.
	// This has to be known before anything can be added up.
	type names struct {
		all map[string]bool
		own map[uint64]int
		who Support
	}
	under := map[string]*names{}
	data := func(at string) bool {
		n := under[at]
		return n != nil && len(n.all) > manyNames && n.who.Enough(w.Need)
	}
	w.Collapse = slices.Clone(s.collapse)
	err := s.each(all, func(d *digest) {
		for name, r := range d.Routes {
			if !r.Page {
				continue
			}
			_, shape, _ := strings.Cut(name, " ")
			at := ""
			for i, seg := range strings.Split(strings.TrimPrefix(shape, "/"), "/") {
				if i > 0 && seg != "" && seg[0] != '{' && !s.never[at+"/*"] {
					n := under[at]
					if n == nil {
						n = &names{all: map[string]bool{}, own: map[uint64]int{}}
						under[at] = n
					}
					for ci, h := range r.Clients {
						p := w.people[id(d.Clients[ci].Key)]
						if p == nil || !p.Clean() || (!n.all[seg] && n.own[p.ID] >= ownNames) {
							continue
						}
						if !n.all[seg] && len(n.all) <= 2*manyNames {
							n.all[seg] = true
							n.own[p.ID]++
						}
						from, to := span(d.Start, h)
						n.who.add(p, from, to)
					}
				}
				if data(at) {
					seg = "{any}"
				}
				at += "/" + seg
			}
		}
	})
	if err != nil {
		return nil, err
	}
	for at := range under {
		if data(at) && !slices.Contains(w.Collapse, at+"/*") {
			w.Collapse = append(w.Collapse, at+"/*")
		}
	}
	for at, n := range under {
		if len(n.all) >= 5 {
			w.Names[at] = Names{len(n.all), n.who.Clients()}
		}
	}
	slices.Sort(w.Collapse)
	s.collapse = w.Collapse

	canon := policy.NewCollapser(w.Collapse)
	var lower []string
	for _, at := range w.Collapse {
		lower = append(lower, strings.ToLower(at))
	}
	w.loose = policy.NewCollapser(lower)
	err = s.each(all, func(d *digest) {
		w.count(d, canon, now)
		if n := len(w.Hits); n > 2*maxHits { // the oldest matter least
			w.Hits = slices.Clone(w.Hits[n-maxHits:])
		}
	})
	w.Hits = w.Hits[max(0, len(w.Hits)-maxHits):]
	return w, err
}

// span turns the hours a client was seen in into the first and the last.
func span(start time.Time, h uint8) (time.Time, time.Time) {
	if h == 0 {
		return start, start
	}
	return start.Add(time.Duration(bits.TrailingZeros8(h)) * time.Hour), start.Add(time.Duration(7-bits.LeadingZeros8(h)) * time.Hour)
}

func (s *Store) each(all []time.Time, fn func(*digest)) error {
	for _, at := range all {
		d := newDigest(at)
		d.Askers, d.Signs = 0, 0 // unless the file says so
		if s.read(at, 5, &d.digestHead, &d.Clients, &d.Routes, &d.Lost, &d.Items) == nil {
			fn(d)
		}
	}
	return nil
}

func (w *Window) count(d *digest, canon policy.Collapser, now time.Time) {
	people := make([]*Person, len(d.Clients))
	for i, c := range d.Clients {
		people[i] = w.people[id(c.Key)]
	}
	for at, who := range d.Lost {
		at = strings.ToLower(canon.Apply(at))
		a := w.lost[at]
		if a == nil {
			if len(w.lost) >= maxLost {
				continue
			}
			a = &asked{}
			w.lost[at] = a
		}
		if d.Askers == 0 && len(who) >= 5 {
			a.others = true
		}
		for _, ci := range who {
			if ci == others {
				a.others = true
				continue
			}
			switch p := people[ci]; {
			case p == nil:
			case p.Bad || p.Hostile():
				if len(a.attackers) < maxPeers && !slices.Contains(a.attackers, p.Net) {
					a.attackers = append(a.attackers, p.Net)
				}
			case w.Real(p):
				w.visited[at] = true
				a.real = true
			default:
				a.others = true
			}
		}
	}
	teaches := !d.Start.Add(Period).After(now.Add(-settle))
	w.use(d, people, w.loose, teaches)
	for _, name := range slices.Sorted(maps.Keys(d.Routes)) {
		r := d.Routes[name]
		method, shape, _ := strings.Cut(name, " ")
		name = method + " " + canon.Apply(shape)
		for _, h := range r.Hits {
			if p := people[h.C]; p != nil {
				w.Hits = append(w.Hits, Hit{name, p, h.Rules, h.Field, h.F, h.T})
			}
		}
		if at := strings.ToLower(strings.TrimPrefix(name, method+" ")); !w.visited[at] {
			for ci := range r.Clients {
				if p := people[ci]; p != nil && w.Real(p) {
					w.visited[at] = true
					break
				}
			}
		}
		for field, versions := range r.Count {
			key := name + "|" + field
			if w.counts[key] == nil {
				w.counts[key] = map[int]int{}
			}
			for v, n := range versions {
				w.counts[key][v] += n
			}
		}
		for key, list := range r.Misses {
			for _, m := range list {
				if p := people[m.C]; p != nil {
					w.misses[key] = append(w.misses[key], Miss{p, m.Kind, m.Risky, m.Soft, m.Mode, m.OK, m.Blocked, m.T, m.F, m.Clear, m.Foreign})
				}
			}
		}
		if !teaches || r.N == 0 {
			continue
		}
		re := w.Routes[name]
		if re == nil {
			re = &RouteEvidence{Fields: map[string]*Evidence{}, Flags: map[string]*Support{}}
			w.Routes[name] = re
		}
		re.N += r.N
		for ci, h := range r.Clients {
			if p := people[ci]; p != nil && !p.Bad && !p.Hostile() {
				from, to := span(d.Start, h)
				re.All.add(p, from, to)
				if w.Real(p) {
					re.Real.add(p, from, to)
				}
			}
		}
		for fl, list := range r.Flags {
			for _, ci := range list {
				if p := people[ci]; p != nil && p.Clean() {
					support(re.Flags, fl).add(p, d.Start, d.Start)
				}
			}
		}
		for field, who := range r.Fields {
			e := re.Fields[field]
			if e == nil {
				e = &Evidence{Kinds: map[features.Type]*Support{}, Groups: map[features.Classes]*Support{}, OtherGroups: map[features.Classes]*Support{}, longest: map[uint64]int{}}
				re.Fields[field] = e
			}
			for ci, s := range who {
				if p := people[ci]; p != nil && !p.Bad && !p.Hostile() {
					from, to := span(d.Start, s.Hours)
					if d.Signs == 0 { // some of these will have been a tag or a call
						if s.Groups&features.Angle != 0 {
							s.Groups |= features.Markup
						}
						if s.Groups&features.Paren != 0 {
							s.Groups |= features.Call
						}
					}
					e.add(p, s, from, to)
					if w.Real(p) {
						e.Real.add(p, from, to)
					}
				}
			}
		}
	}
}

func support[K comparable](m map[K]*Support, k K) *Support {
	s := m[k]
	if s == nil {
		s = &Support{}
		m[k] = s
	}
	return s
}

func (e *Evidence) add(p *Person, s *seen, from, to time.Time) {
	e.All.add(p, from, to)
	if s.Types&typeBit(features.Secret) != 0 {
		e.Secret = true
		return
	}
	for i, t := range features.Types {
		if s.Types&(1<<i) != 0 {
			support(e.Kinds, t).add(p, from, to)
		}
	}
	if s.Neg {
		e.Negative.add(p, from, to)
	}
	if p.Trusted {
		e.shown = max(e.shown, s.Max)
	}
	if _, known := e.longest[p.Net]; known || len(e.longest) < maxNetworks {
		e.longest[p.Net] = max(e.longest[p.Net], s.Max)
	}
	texts, groups := &e.OtherTexts, e.OtherGroups
	if p.Clean() {
		e.Clean.add(p, from, to)
		texts, groups = &e.Texts, e.Groups
	}
	if s.Types&(typeBit(features.Text)|typeBit(features.URL)) != 0 {
		texts.add(p, from, to)
	}
	for g := s.Groups &^ features.Classes(policy.Plain&^policy.Groups(features.Sentence)); g != 0; g &= g - 1 {
		who := support(groups, g&-g)
		// Of the harmless ones it only matters whether they are usual, and this many
		// always are.
		if g&-g&(features.Risky|features.Sentence) == 0 && who.n >= maxNetworks*perNetwork/usual {
			continue
		}
		who.add(p, from, to)
	}
}

// Visited reports whether real visitors have asked for an address, whether or
// not there was a page.
func (w *Window) Visited(shape string) bool {
	return w.visited[strings.ToLower(policy.NewCollapser(w.Collapse).Apply(shape))]
}

// OnlyAttackers lists the addresses the app doesn't have and that nobody asked
// for but attackers, with the number of networks they came from.
func (w *Window) OnlyAttackers() map[string]int {
	out := map[string]int{}
	for at, a := range w.lost {
		if len(a.attackers) >= minNetworks && !a.others && !a.real && !w.visited[at] && w.fooled[at] == nil {
			out[at] = len(a.attackers)
		}
	}
	return out
}

// Astray counts the regular visitors of several networks that bait catches,
// because a link is broken or a program of theirs asks for it. Requests that weren't taken for a
// visitor's own doing don't count, since those cost nobody anything.
func (w *Window) Astray(path string) int {
	s := w.fooled[strings.ToLower(path)]
	if s == nil || s.EstablishedNets() < fewRegulars || strings.Contains(path, "/.") {
		return 0 // no link leads to a hidden file, so whoever opens one means it
	}
	return s.Established()
}

// Fooled reports whether bait catches people who have done nothing else wrong,
// newcomers included.
func (w *Window) Fooled(path string) bool {
	s := w.fooled[strings.ToLower(path)]
	return s != nil && s.Nets() >= minNetworks
}

// Span is the time between the first and the last sign of something.
func (s *Support) Span() time.Duration { return s.last.Sub(s.first) }

// Result returns how a revision of a rule has done, counting requests from the
// policy version it first appeared in.
func (w *Window) Result(rule string, rev, since int) Result {
	res := Result{Misses: w.misses[rule+"#"+strconv.Itoa(rev)]}
	route, field, _ := strings.Cut(rule, "|")
	if field == "params" || field == "path" {
		field = ""
	}
	for v, n := range w.counts[route+"|"+field] {
		if v >= since {
			res.N += n
		}
	}
	return res
}
