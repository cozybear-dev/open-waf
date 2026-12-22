package lab

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"openwaf/internal/config"
	"openwaf/internal/mapper"
	"openwaf/internal/policy"
	"openwaf/internal/request"
	"openwaf/internal/sim"
)

// App is a real app and how people use it.
type App struct {
	Name, Upstream, Host string
	Crowd                int // how many people it can take at once, if not many
	// Setup fills the app, straight and not through openwaf. The people are the
	// regulars, for those who need an account.
	Setup func(admin *Person, rng *rand.Rand, people []Human) error
	// Visit is what one person does in one go. n is their number; it says what
	// kind of visitor they are. Newcomers have number -1.
	Visit func(p *Person, n int, rng *rand.Rand)
	// SignIn tries a password once.
	SignIn func(p *Person, user, password string) *Answer
	// Record opens one of many things that have a number. Records says which.
	Record  func(p *Person, n int) *Answer
	Records string
}

var Apps = []*App{WordPress, MediaWiki, Gitea, JuiceShop, DVWA}

type AppOptions struct {
	Regulars, Newcomers int // per six hours
	Days, After         int // learning, and then measuring
	Attacks             int
	Workers             int
	Seed                uint64
	Data                string // folder for openwaf's data, kept for the tools
	Attack              map[string][]string
	Tweak               func(*config.Config)
}

var DefaultApp = AppOptions{Regulars: 80, Newcomers: 10, Days: 9, After: 3, Attacks: 600, Workers: 10, Seed: 1}

type AppResult struct {
	App      string            `json:"app"`
	Requests int               `json:"requests"`
	Statuses map[int]int       `json:"statuses"` // the app's own answers to ordinary visitors
	Learning Tally             `json:"learning"`
	After    Tally             `json:"after"`
	People   int               `json:"people"`  // how many visitors came after learning
	Hit      int               `json:"hit"`     // and how many of them were refused something
	Attacks  map[string]*Tally `json:"attacks"` // each by someone new, by what the rule for the field is
	Persist  []Persistent      `json:"persistent"`
	Quiet    *Quiet            `json:"quiet,omitempty"`
	Rules    map[string]int    `json:"rules"`
	Reasons  []Reason          `json:"reasons,omitempty"`
	Seconds  float64           `json:"seconds"`
	Error    string            `json:"error,omitempty"`
}

// Persistent is an attacker who keeps trying.
type Persistent struct {
	Sent    int `json:"sent"`
	Through int `json:"through"` // attacks that reached the app
	Stopped int `json:"stopped"` // after how many requests they were blocked altogether; 0 if never
}

func straight(upstream string) http.Handler {
	u, _ := url.Parse(upstream)
	return &httputil.ReverseProxy{Rewrite: func(r *httputil.ProxyRequest) { r.SetURL(u); r.Out.Host = r.In.Host }}
}

// Prepare sets an app up.
func (a *App) Prepare(o AppOptions) error {
	humans := Humans()
	admin := NewPerson(straight(a.Upstream), a.Host, "192.0.2.1", humans[len(humans)-1])
	return a.Setup(admin, rand.New(rand.NewPCG(o.Seed, 99)), humans[:o.Regulars])
}

// Run has people use the app for days, and then attacks it.
func (a *App) Run(o AppOptions) (out AppResult) {
	began := time.Now()
	out = AppResult{App: a.Name, Statuses: map[int]int{}, Attacks: map[string]*Tally{}, Rules: map[string]int{}}
	fail := func(err error) AppResult { out.Error = err.Error(); return out }
	dir := filepath.Join(o.Data, a.Name)
	if err := os.RemoveAll(dir); err != nil {
		return fail(err)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fail(err)
	}
	w, err := sim.NewWorldFor(a.Upstream, dir, o.Tweak)
	if err != nil {
		return fail(err)
	}
	defer w.Close()
	if a.Crowd > 0 {
		o.Workers = a.Crowd
	}
	// As the README says: have a look at the app first.
	if m, err := mapper.Map(context.Background(), mapper.Options{Upstream: w.Config.UpstreamURL(), Host: a.Host}); err != nil {
		return fail(err)
	} else if err := m.Save(dir); err != nil {
		return fail(err)
	}

	var mu sync.Mutex
	learning := true
	refs, hit, came := map[string]*Recorded{}, map[string]bool{}, map[string]bool{}
	var log []Recorded // what people sent in the last days, for attackers to build on
	note := func(p *Person) func(*Recorded, *Answer) {
		return func(r *Recorded, a *Answer) {
			mu.Lock()
			defer mu.Unlock()
			t := &out.Learning
			if a.Refused() {
				refs[a.Ref()] = r
			}
			if !learning {
				t = &out.After
				came[p.Addr] = true
				if a.Refused() {
					hit[p.Addr] = true
				}
				if strings.Contains(r.URL, "?") || r.Data != "" {
					log = append(log, *r)
				}
			}
			t.add(a.Refused(), false)
			if !a.Refused() {
				out.Statuses[a.Status]++
			}
		}
	}
	humans := Humans()
	person := func(addr string, h Human) *Person {
		p := NewPerson(w.Proxy, a.Host, addr, h)
		p.Note = note(p)
		return p
	}
	var regulars []*Person
	for i := range o.Regulars {
		regulars = append(regulars, person(fmt.Sprintf("10.%d.%d.%d", i%9, i/4, i%4+1), humans[i]))
	}
	days := func(slots, from int) error {
		for s := range slots {
			slot := from + s
			Each(o.Regulars+o.Newcomers, o.Workers, func(i int) {
				rng := rand.New(rand.NewPCG(o.Seed<<32|uint64(slot), uint64(i)))
				if i < o.Regulars {
					if rng.IntN(4) > 0 { // nobody comes every six hours
						a.Visit(regulars[i], i, rng)
					}
					return
				}
				n := slot*o.Newcomers + i
				a.Visit(person(fmt.Sprintf("172.%d.%d.%d", 16+n%16, n/250%250, n%250), humans[n%len(humans)]), -1, rng)
			})
			if err := w.Step(6 * time.Hour); err != nil {
				return err
			}
		}
		return nil
	}
	if err := days(o.Days*4, 0); err != nil {
		return fail(err)
	}
	learning = false
	if err := days(o.After*4, o.Days*4); err != nil {
		return fail(err)
	}
	out.Requests, out.People, out.Hit = out.Learning.Sent+out.After.Sent, len(came), len(hit)
	rules := w.Tuner.Status().Rules
	for _, l := range rules {
		out.Rules[string(l.Rule.Mode)]++
	}
	out.Reasons = reasons(dir, refs, w)
	if err := os.WriteFile(filepath.Join(dir, "sent.json"), must(json.Marshal(log)), 0o600); err != nil {
		return fail(err)
	}

	pol := policy.NewStore(filepath.Join(dir, "policy", "current.json"))
	if err := pol.Reload(); err != nil {
		return fail(err)
	}
	// The order in which people came varies from run to run, so sort first.
	slices.SortFunc(log, func(x, y Recorded) int { return strings.Compare(x.key(), y.key()) })
	rng := rand.New(rand.NewPCG(o.Seed, 5))
	aim := func(at Attack) (r Recorded, class string) {
		for range 50 {
			r = log[rng.IntN(len(log))]
			ct := r.Headers["content-type"]
			page, fields := fieldsOf(pol.Current(), r.Method, r.URL, ct, r.Data)
			fields = slices.DeleteFunc(fields, func(f request.Field) bool { return f.Loc != "query" && f.Loc != "form" && f.Loc != "json" })
			if len(fields) == 0 {
				continue
			}
			f := fields[rng.IntN(len(fields))]
			target, body, ok := inject(r.URL, ct, r.Data, f.Loc, f.Name, at.Value)
			if !ok {
				continue
			}
			r.URL, r.Data, class = target, body, "no rule"
			if l, ok := rules[page+"|"+f.Loc+":"+f.Name]; ok {
				class = describe(l.Rule)
			}
			return r, class
		}
		return Recorded{}, ""
	}
	if len(log) == 0 {
		return fail(fmt.Errorf("nobody sent anything"))
	}
	for i, at := range PickAttacks(o.Attack, o.Attacks, rng) {
		r, class := aim(at)
		if class == "" {
			continue
		}
		if out.Attacks[class] == nil {
			out.Attacks[class] = &Tally{}
		}
		p := NewPerson(w.Proxy, a.Host, fmt.Sprintf("198.%d.%d.%d", 18+i/60000, i/250%240, i%250+1), humans[i%len(humans)])
		ct := r.Headers["content-type"]
		out.Attacks[class].add(p.Do(r.Method, r.URL, ct, []byte(r.Data)).Judged(), classic(r.Method, a.Host, r.URL, ct, r.Data))
	}
	for i := range 20 {
		p := NewPerson(w.Proxy, a.Host, fmt.Sprintf("203.0.113.%d", i+1), humans[i])
		var x Persistent
		for _, at := range PickAttacks(o.Attack, 200, rng) {
			r, class := aim(at)
			if class == "" {
				continue
			}
			w.Advance(2 * time.Second)
			x.Sent++
			if !p.Do(r.Method, r.URL, r.Headers["content-type"], []byte(r.Data)).Refused() {
				x.Through++
			}
			if x.Stopped == 0 && w.Proxy.Stage(p.Addr) >= 4 {
				x.Stopped = x.Sent
			}
		}
		out.Persist = append(out.Persist, x)
	}
	q := a.quiet(w, humans)
	out.Quiet = &q
	out.Seconds = time.Since(began).Seconds()
	return out
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

// Look sets the app up and shows what a few visits look like, without openwaf.
func (a *App) Look(o AppOptions, out io.Writer) error {
	if err := a.Prepare(o); err != nil {
		return err
	}
	for n := range 8 {
		p := NewPerson(straight(a.Upstream), a.Host, "192.0.2.9", Humans()[n])
		p.Note = func(r *Recorded, x *Answer) {
			fmt.Fprintf(out, "%d %s %.150s | %.200q\n", x.Status, r.Method, r.URL, r.Data)
		}
		for v := range 3 {
			fmt.Fprintf(out, "-- person %d, visit %d\n", n, v)
			a.Visit(p, n, rand.New(rand.NewPCG(uint64(n), uint64(v))))
		}
	}
	return nil
}
