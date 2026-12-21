package tuner

import (
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"openwaf/internal/config"
	"openwaf/internal/features"
	"openwaf/internal/learn"
)

const (
	maxPages  = 400
	maxShapes = 5
)

// Report is everything the AI can get to see. It holds no values and no
// clients, only shapes and numbers.
type Report struct {
	At        time.Time    `json:"at"`
	Version   int          `json:"version"`
	Frozen    bool         `json:"frozen,omitempty"`
	Visitors  int          `json:"visitors"`
	Need      int          `json:"need"`
	Pages     []PageReport `json:"pages"`
	LeftOut   int          `json:"left_out,omitempty"` // pages there was no room for
	Trouble   []Trouble    `json:"trouble,omitempty"`
	Hits      []HitReport  `json:"hits,omitempty"`
	Names     []NameReport `json:"names,omitempty"`
	Bait      []BaitReport `json:"bait,omitempty"`
	Held      []HeldReport `json:"held,omitempty"`
	Temporary []TempReport `json:"temporary,omitempty"`
	Proposals []Filed      `json:"proposals,omitempty"`
	Log       []Change     `json:"log,omitempty"`
}

type PageReport struct {
	Name     string        `json:"name"`
	Requests int           `json:"requests"`
	Visitors int           `json:"visitors"`
	Fields   []FieldReport `json:"fields,omitempty"`
}

type FieldReport struct {
	Name     string         `json:"name"`
	Mode     string         `json:"mode"`
	Accepts  string         `json:"accepts,omitempty"`
	Visitors int            `json:"visitors"`
	Kinds    map[string]int `json:"kinds,omitempty"` // visitors by kind of value
	Signs    map[string]int `json:"signs,omitempty"` // real visitors by risky sign used
	Longest  int            `json:"longest,omitempty"`
	Note     string         `json:"note,omitempty"`
}

// Trouble is what a rule has objected to.
type Trouble struct {
	Rule      string   `json:"rule"`
	Kind      string   `json:"kind"`
	Risky     bool     `json:"risky,omitempty"`
	Refused   bool     `json:"refused,omitempty"`
	Real      int      `json:"real"`
	Strangers int      `json:"strangers"`
	Attackers int      `json:"attackers"`
	Shapes    []string `json:"shapes,omitempty"`
}

type HitReport struct {
	Page      string   `json:"page"`
	Rule      int      `json:"attack_rule"`
	Real      int      `json:"real"`
	Strangers int      `json:"strangers"`
	Attackers int      `json:"attackers"`
	Shapes    []string `json:"shapes,omitempty"` // with who sent them
}

type NameReport struct {
	Path     string `json:"path"`
	Names    int    `json:"names"`
	Visitors int    `json:"visitors"`
}

type BaitReport struct {
	Path   string `json:"path"`
	Caught int    `json:"caught"`
	Active bool   `json:"active"`
}

type HeldReport struct {
	ID      string   `json:"id"`
	Rule    string   `json:"rule"`
	Why     string   `json:"why"`
	Clients int      `json:"clients"`
	Nets    int      `json:"networks"`
	Shapes  []string `json:"shapes,omitempty"`
	Advice  string   `json:"advice,omitempty"`
}

type TempReport struct {
	ID      string    `json:"id"`
	Mode    string    `json:"mode"`
	Page    string    `json:"page,omitempty"`
	Field   string    `json:"field,omitempty"`
	Signs   []string  `json:"signs"`
	Expires time.Time `json:"expires"`
}

// ReportPath is where the report is kept.
func ReportPath(cfg *config.Config) string { return filepath.Join(cfg.DataDir, "tuner", "report.json") }

func signs(c features.Classes, only features.Classes) (out []string) {
	for i, n := range features.Names {
		if c&only&(1<<i) != 0 {
			out = append(out, n)
		}
	}
	return out
}

// shape describes a value without giving it away.
func shape(f features.Features) string {
	s := fmt.Sprintf("%s, about %d long", f.Type, roughly(f.Len))
	if l := signs(f.Classes, features.Risky|features.Equals|features.Paren|features.Slash|features.Colon); len(l) > 0 {
		s += ", with " + strings.Join(l, " ")
	}
	return s
}

func roughly(n int) int {
	switch {
	case n > 100:
		return (n + 50) / 100 * 100
	case n > 10:
		return (n + 5) / 10 * 10
	}
	return n
}

type counter struct {
	real, strangers, attackers map[uint64]bool
	shapes                     map[string]map[uint64]bool
}

func (c *counter) add(w *learn.Window, p *learn.Person, f features.Features) {
	if c.real == nil {
		c.real, c.strangers, c.attackers, c.shapes = map[uint64]bool{}, map[uint64]bool{}, map[uint64]bool{}, map[string]map[uint64]bool{}
	}
	who := "strangers"
	switch {
	case p.Bad || p.Hostile():
		c.attackers[p.ID], who = true, "attackers"
	case w.Real(p):
		c.real[p.ID], who = true, "real visitors"
	default:
		c.strangers[p.ID] = true
	}
	if f.Type == "" {
		return
	}
	s := who + ": " + shape(f)
	if c.shapes[s] == nil {
		c.shapes[s] = map[uint64]bool{}
	}
	c.shapes[s][p.ID] = true
}

func (c *counter) list() []string {
	keys := sortedKeys(c.shapes)
	slices.SortStableFunc(keys, func(a, b string) int { return len(c.shapes[b]) - len(c.shapes[a]) })
	out := []string{}
	for _, k := range keys[:min(len(keys), maxShapes)] {
		out = append(out, fmt.Sprintf("%d %s", len(c.shapes[k]), k))
	}
	return out
}

// report writes down what the AI may know.
func (t *Tuner) report(w *learn.Window, now time.Time) {
	t.mu.Lock()
	r := t.summarize(w, now)
	t.mu.Unlock()
	if err := writeJSON(ReportPath(t.cfg), r); err != nil {
		t.warn("could not write the report", err)
	}
}

func (t *Tuner) summarize(w *learn.Window, now time.Time) *Report {
	r := &Report{At: now, Version: t.policy.Version, Frozen: t.st.Frozen, Visitors: w.Weekly, Need: w.Need}
	pages := sortedKeys(w.Routes)
	slices.SortStableFunc(pages, func(a, b string) int { return w.Routes[b].All.Clients() - w.Routes[a].All.Clients() })
	shown := map[string]bool{"": true}
	for _, name := range pages {
		re := w.Routes[name]
		if !re.Real.Some() {
			continue // names only strangers have used could be anything
		}
		shown[name], shown[name+"|params"], shown[name+"|path"] = true, true, true
		if len(r.Pages) >= maxPages {
			r.LeftOut++
			continue
		}
		p := PageReport{Name: name, Requests: re.N, Visitors: re.All.Clients()}
		for _, field := range sortedKeys(re.Fields) {
			e := re.Fields[field]
			if !e.Real.Some() {
				continue
			}
			shown[name+"|"+field] = true
			f := FieldReport{Name: field, Mode: "learn", Visitors: e.All.Clients(), Longest: roughly(e.Longest()), Kinds: map[string]int{}, Signs: map[string]int{}}
			for k, s := range e.Kinds {
				if s.Couple() {
					f.Kinds[string(k)] = s.Clients()
				}
			}
			for i, n := range features.Names {
				if g := features.Classes(1) << i; g&features.Risky != 0 && e.Groups[g] != nil {
					f.Signs[n] = e.Groups[g].Clients()
				}
			}
			if e.Secret {
				f.Note = "holds secrets, so nothing is recorded"
			}
			if l := t.st.Rules[name+"|"+field]; l != nil {
				f.Mode, f.Accepts, f.Note = string(l.Rule.Mode), l.Rule.String(), l.Note
				if l.Next != nil {
					f.Note = "on trial: " + l.Next.Rule.String()
				}
			}
			p.Fields = append(p.Fields, f)
		}
		r.Pages = append(r.Pages, p)
	}

	for _, key := range sortedKeys(t.st.Rules) {
		l := t.st.Rules[key]
		if l.Born == 0 || !shown[key] {
			continue
		}
		kinds := map[string]*counter{}
		blocked := map[string]bool{}
		risky := map[string]bool{}
		for _, m := range w.Result(key, l.Rule.Rev, l.Born).Misses {
			c := kinds[m.Kind]
			if c == nil {
				c = &counter{}
				kinds[m.Kind] = c
			}
			c.add(w, m.Person, m.F)
			blocked[m.Kind], risky[m.Kind] = blocked[m.Kind] || m.Blocked, risky[m.Kind] || m.Risky
		}
		for _, kind := range sortedKeys(kinds) {
			c := kinds[kind]
			r.Trouble = append(r.Trouble, Trouble{key, kind, risky[kind], blocked[kind], len(c.real), len(c.strangers), len(c.attackers), c.list()})
		}
	}
	slices.SortStableFunc(r.Trouble, func(a, b Trouble) int {
		return b.Real*10 + b.Strangers + b.Attackers - a.Real*10 - a.Strangers - a.Attackers
	})
	r.Trouble = r.Trouble[:min(len(r.Trouble), 200)]

	hits := map[string]*counter{}
	for _, h := range w.Hits {
		for _, rule := range h.Rules {
			k := fmt.Sprintf("%s|%d", h.Page, rule)
			if hits[k] == nil {
				hits[k] = &counter{}
			}
			hits[k].add(w, h.Person, h.F)
		}
	}
	for _, k := range sortedKeys(hits) {
		page, rule, _ := strings.Cut(k, "|")
		if !shown[page] {
			page = "(another page)"
		}
		n := 0
		fmt.Sscan(rule, &n)
		c := hits[k]
		r.Hits = append(r.Hits, HitReport{page, n, len(c.real), len(c.strangers), len(c.attackers), c.list()})
	}
	slices.SortStableFunc(r.Hits, func(a, b HitReport) int {
		return b.Real*10 + b.Attackers + b.Strangers - a.Real*10 - a.Attackers - a.Strangers
	})
	r.Hits = r.Hits[:min(len(r.Hits), 200)]

	for _, at := range sortedKeys(w.Names) {
		if n := w.Names[at]; n.Visitors >= w.Need && !slices.Contains(t.st.Collapse, at+"/*") {
			r.Names = append(r.Names, NameReport{at, n.Names, n.Visitors})
		}
	}
	active := t.bait()
	for _, d := range active {
		r.Bait = append(r.Bait, BaitReport{d, w.Bait[strings.ToLower(d)], true})
	}
	slices.SortStableFunc(r.Bait, func(a, b BaitReport) int { return b.Caught - a.Caught })
	for _, id := range sortedKeys(t.st.Held) {
		h := t.st.Held[id]
		if !shown[h.Rule] {
			continue
		}
		x := HeldReport{ID: h.ID, Rule: h.Rule, Why: h.Why, Clients: h.Clients, Nets: h.Nets, Advice: h.Advice}
		for _, v := range h.Values[:min(len(h.Values), maxShapes)] {
			x.Shapes = append(x.Shapes, shape(v))
		}
		r.Held = append(r.Held, x)
	}
	for _, x := range t.st.Temporary {
		r.Temporary = append(r.Temporary, TempReport{x.ID, string(x.Mode), x.Page, x.Field, signs(features.Classes(x.Signs), ^features.Classes(0)), x.Expires})
	}
	r.Proposals = slices.Clone(t.st.Proposals[max(0, len(t.st.Proposals)-40):])
	for _, c := range t.st.Log[max(0, len(t.st.Log)-60):] {
		if shown[c.Rule] || strings.HasPrefix(c.Rule, "pattern|") {
			r.Log = append(r.Log, c)
		}
	}
	return r
}
