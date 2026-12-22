package lab

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"hash/fnv"
	"io"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"openwaf/internal/backstop"
	"openwaf/internal/config"
	"openwaf/internal/events"
	"openwaf/internal/policy"
	"openwaf/internal/proxy"
	"openwaf/internal/request"
	"openwaf/internal/sim"
)

// Recorded is a request that a real browser sent to a real website.
type Recorded struct {
	Method  string            `json:"method"`
	URL     string            `json:"url"`
	Headers map[string]string `json:"headers"`
	Data    string            `json:"data"`
}

func (r *Recorded) header(name string) string {
	for k, v := range r.Headers {
		if strings.EqualFold(k, name) {
			return v
		}
	}
	return ""
}

func (r *Recorded) key() string { return r.Method + " " + r.URL + "\n" + r.Data }

// Site is what was recorded of one host.
type Site struct {
	Name     string     `json:"name"`
	Host     string     `json:"host"`
	Requests []Recorded `json:"requests"`
}

func readJSON(f *zip.File, v any) error {
	r, err := f.Open()
	if err != nil {
		return err
	}
	defer r.Close()
	return json.NewDecoder(r).Decode(v)
}

// Headers that say something about the request itself. Cookies and the like
// belong to the person who made the recording.
var kept = []string{"content-type", "accept", "accept-language", "referer", "origin", "x-requested-with", "sec-fetch-site", "sec-fetch-mode", "sec-fetch-dest"}

// Prepare sorts the recording by host and writes every host that got at least
// so many different requests to a file of its own.
func Prepare(archive, dir string, least, workers int) (int, error) {
	z, err := zip.OpenReader(archive)
	if err != nil {
		return 0, err
	}
	defer z.Close()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return 0, err
	}
	var files []*zip.File
	for _, f := range z.File {
		if strings.HasSuffix(f.Name, ".json") {
			files = append(files, f)
		}
	}
	var mu sync.Mutex
	var failed error
	n := 0
	Each(len(files), workers, func(i int) {
		var in []Recorded
		err := readJSON(files[i], &in)
		sites, seen := map[string]*Site{}, map[string]map[string]bool{}
		for _, r := range in {
			host := r.header("host")
			if host == "" || !strings.HasPrefix(r.URL, "/") {
				continue
			}
			clean := Recorded{Method: r.Method, URL: r.URL, Data: r.Data, Headers: map[string]string{}}
			for _, k := range kept {
				if v := r.header(k); v != "" {
					clean.Headers[k] = v
				}
			}
			if sites[host] == nil {
				sites[host], seen[host] = &Site{Name: strings.TrimSuffix(filepath.Base(files[i].Name), ".json"), Host: host}, map[string]bool{}
			}
			sites[host].Requests = append(sites[host].Requests, clean)
			seen[host][clean.key()] = true
		}
		for host, s := range sites {
			if len(seen[host]) < least || err != nil {
				continue
			}
			var b bytes.Buffer
			g := gzip.NewWriter(&b)
			if err = json.NewEncoder(g).Encode(s); err == nil {
				g.Close()
				err = os.WriteFile(filepath.Join(dir, s.Name+"@"+strings.Map(safe, host)+".json.gz"), b.Bytes(), 0o644)
			}
			mu.Lock()
			n++
			mu.Unlock()
		}
		if err != nil {
			mu.Lock()
			failed = fmt.Errorf("%s: %w", files[i].Name, err)
			mu.Unlock()
		}
	})
	return n, failed
}

func safe(r rune) rune {
	if r == '.' || r == '-' || (r >= '0' && r <= '9') || (r >= 'a' && r <= 'z') {
		return r
	}
	return '_'
}

// Each runs fn for 0 to n, several at a time.
func Each(n, workers int, fn func(i int)) {
	next := make(chan int)
	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			for i := range next {
				fn(i)
			}
		})
	}
	for i := range n {
		next <- i
	}
	close(next)
	wg.Wait()
}

func loadSite(file string) (*Site, error) {
	f, err := os.Open(file)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	g, err := gzip.NewReader(f)
	if err != nil {
		return nil, err
	}
	s := &Site{}
	return s, json.NewDecoder(g).Decode(s)
}

// split keeps back a share of the different requests. None of those is among
// the ones to learn from.
func (s *Site) split(share float64, rng *rand.Rand) (learn, back []Recorded) {
	held, seen := map[string]bool{}, map[string]bool{}
	for i := range s.Requests {
		k := s.Requests[i].key()
		if !seen[k] {
			seen[k] = true
			held[k] = rng.Float64() < share
		}
	}
	for _, r := range s.Requests {
		switch k := r.key(); {
		case !held[k]:
			learn = append(learn, r)
		case seen[k]:
			seen[k] = false // each of these once
			back = append(back, r)
		}
	}
	return learn, back
}

// Tally counts what happened to one kind of request.
type Tally struct {
	Sent    int `json:"sent"`
	Refused int `json:"refused"`
	Classic int `json:"classic"` // how many the OWASP rules would refuse
}

func (t *Tally) add(refused, classic bool) {
	t.Sent++
	if refused {
		t.Refused++
	}
	if classic {
		t.Classic++
	}
}

// Reason is why ordinary requests were refused.
type Reason struct {
	Rule string `json:"rule"`
	Kind string `json:"kind"`
	Is   string `json:"is"`  // the rule
	Got  string `json:"got"` // the shape of what came
	N    int    `json:"n"`
	Eg   string `json:"eg"` // one such request
}

type SiteResult struct {
	Site     string            `json:"site"`
	Host     string            `json:"host"`
	Requests int               `json:"requests"`
	Learning Tally             `json:"learning"` // ordinary requests while it learned
	Known    Tally             `json:"known"`    // afterwards, requests like those
	New      Tally             `json:"new"`      // and ones it had never seen
	Attacks  map[string]*Tally `json:"attacks"`  // by what the rule for the field is
	Rules    map[string]int    `json:"rules"`
	Reasons  []Reason          `json:"reasons,omitempty"`
	Seconds  float64           `json:"seconds"`
	Error    string            `json:"error,omitempty"`
}

// TrafficOptions says how long and how busy.
type TrafficOptions struct {
	Regulars, Newcomers int // per six hours
	Each                int // requests by each of them
	Days                int
	Share               float64 // kept back
	Attacks             int     // per site
	Seed                uint64
	Dir                 string // for openwaf's data
	Tweak               func(*config.Config)
}

var DefaultTraffic = TrafficOptions{Regulars: 100, Newcomers: 10, Each: 8, Days: 9, Share: 0.3, Attacks: 300, Seed: 1}

func (r *Recorded) args() (string, string, string, []byte, []string) {
	var hdr []string
	for _, k := range kept {
		if v := r.Headers[k]; v != "" && k != "content-type" {
			hdr = append(hdr, k, v)
		}
	}
	return r.Method, r.URL, r.Headers["content-type"], []byte(r.Data), hdr
}

// Replay learns from part of a site's requests and tries it on the rest.
func Replay(file string, attacks map[string][]string, o TrafficOptions) (out SiteResult) {
	began := time.Now()
	out = SiteResult{Site: strings.TrimSuffix(filepath.Base(file), ".json.gz"), Attacks: map[string]*Tally{}, Rules: map[string]int{}}
	fail := func(err error) SiteResult { out.Error = err.Error(); return out }
	site, err := loadSite(file)
	if err != nil {
		return fail(err)
	}
	h := fnv.New64a()
	io.WriteString(h, out.Site)
	rng := rand.New(rand.NewPCG(o.Seed, h.Sum64()))
	out.Host, out.Requests = site.Host, len(site.Requests)
	learn, back := site.split(o.Share, rng)
	if len(learn) == 0 {
		return fail(fmt.Errorf("nothing to learn from"))
	}

	// The site itself wasn't recorded, only what it was asked. It knows its own
	// addresses and accepts whatever is sent there.
	known := map[string]bool{}
	for _, r := range site.Requests {
		at, _, _ := strings.Cut(r.URL, "?")
		known[at] = true
	}
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		at, _, _ := strings.Cut(r.RequestURI, "?")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if !known[at] {
			w.WriteHeader(http.StatusNotFound)
			io.WriteString(w, "<h1>Not here</h1>")
			return
		}
		io.WriteString(w, "<h1>Fine</h1>")
	}))
	defer app.Close()
	dir, err := os.MkdirTemp(o.Dir, "site-")
	if err != nil {
		return fail(err)
	}
	defer os.RemoveAll(dir)
	w, err := sim.NewWorldFor(app.URL, dir, o.Tweak)
	if err != nil {
		return fail(err)
	}
	defer w.Close()
	w.Proxy.WrapRules(func(c proxy.Checker) proxy.Checker {
		return &remembering{Checker: c, seen: map[string]backstop.Result{}}
	})

	humans := Humans()
	var regulars []*Person
	for i := range o.Regulars {
		regulars = append(regulars, NewPerson(w.Proxy, site.Host, fmt.Sprintf("10.%d.%d.%d", i%9, i/4, i%4+1), humans[i%len(humans)]))
	}
	refs := map[string]*Recorded{} // what was refused, by reference
	slot := 0
	someone := func(i int) *Person {
		if i < len(regulars) {
			return regulars[i]
		}
		return NewPerson(w.Proxy, site.Host, fmt.Sprintf("172.%d.%d.%d", 16+i%16, slot%250, i%250), humans[(slot*31+i)%len(humans)])
	}
	for range o.Days * 4 {
		slot++
		for i := range o.Regulars + o.Newcomers {
			p := someone(i)
			for range o.Each {
				r := &learn[rng.IntN(len(learn))]
				a := p.Do2(r.args())
				out.Learning.add(a.Refused(), false)
				if a.Refused() {
					refs[a.Ref()] = r
				}
			}
		}
		if err := w.Step(6 * time.Hour); err != nil {
			return fail(err)
		}
	}

	// Two more days. Half of what people send now has never been sent before.
	rng.Shuffle(len(back), func(i, j int) { back[i], back[j] = back[j], back[i] })
	next := 0
	for s := range 8 {
		slot++
		upto := len(back) * (s + 1) / 8
		for i := 0; next < upto; i++ {
			p := someone(i % (o.Regulars + o.Newcomers))
			for range o.Each / 2 {
				old := &learn[rng.IntN(len(learn))]
				a := p.Do2(old.args())
				out.Known.add(a.Refused(), false)
				if a.Refused() {
					refs[a.Ref()] = old
				}
				if next < upto {
					r := &back[next]
					next++
					a := p.Do2(r.args())
					out.New.add(a.Refused(), classic(r.Method, site.Host, r.URL, r.Headers["content-type"], r.Data))
					if a.Refused() {
						refs[a.Ref()] = r
					}
				}
			}
		}
		if err := w.Step(6 * time.Hour); err != nil {
			return fail(err)
		}
	}
	rules := w.Tuner.Status().Rules
	for _, l := range rules {
		out.Rules[string(l.Rule.Mode)]++
	}
	out.Reasons = reasons(dir, refs, w)

	// Attacks, each by someone new, so that only the rules can stop them.
	pol := policy.NewStore(filepath.Join(dir, "policy", "current.json"))
	if err := pol.Reload(); err != nil {
		return fail(err)
	}
	for i, a := range PickAttacks(attacks, o.Attacks, rng) {
		for range 20 { // requests without a field to use don't count
			r := &learn[rng.IntN(len(learn))]
			ct := r.Headers["content-type"]
			page, fields := fieldsOf(pol.Current(), r.Method, r.URL, ct, r.Data)
			fields = slices.DeleteFunc(fields, func(f request.Field) bool { return f.Loc != "query" && f.Loc != "form" && f.Loc != "json" })
			if len(fields) == 0 {
				continue
			}
			f := fields[rng.IntN(len(fields))]
			target, body, ok := inject(r.URL, ct, r.Data, f.Loc, f.Name, a.Value)
			if !ok {
				continue
			}
			class := "no rule"
			if l, ok := rules[page+"|"+f.Loc+":"+f.Name]; ok {
				class = describe(l.Rule)
			}
			t := out.Attacks[class]
			if t == nil {
				t = &Tally{}
				out.Attacks[class] = t
			}
			p := NewPerson(w.Proxy, site.Host, fmt.Sprintf("198.%d.%d.%d", 18+i/60000, i/250%240, i%250+1), humans[i%len(humans)])
			t.add(p.Do(r.Method, target, ct, []byte(body)).Refused(), classic(r.Method, site.Host, target, ct, body))
			break
		}
	}
	out.Seconds = time.Since(began).Seconds()
	return out
}

// Do2 sends a recorded request, with the headers that were recorded.
func (p *Person) Do2(method, target, contentType string, body []byte, hdr []string) *Answer {
	return p.Do(method, target, contentType, body, hdr...)
}

// describe says how strict a rule is.
func describe(r policy.Rule) string {
	if r.Mode != policy.Block {
		return "not blocking yet"
	}
	switch {
	case r.Free:
		return "free text"
	case len(r.Types) > 0:
		return "numbers, IDs, single words"
	}
	return "short text"
}

// reasons finds out why requests were refused.
func reasons(dir string, refs map[string]*Recorded, w *sim.World) (out []Reason) {
	if len(refs) == 0 {
		return nil
	}
	if err := w.Proxy.Sync(); err != nil {
		slog.Error("sync", "error", err)
	}
	rules := w.Tuner.Status().Rules
	count, eg := map[Reason]int{}, map[Reason]string{}
	files, _ := filepath.Glob(filepath.Join(dir, "events", "*"))
	for _, f := range files {
		events.Read(f, func(e *events.Event) bool {
			sent := refs[e.Ref]
			if sent == nil {
				return true
			}
			add := func(r Reason) {
				count[r]++
				if eg[r] == "" {
					eg[r] = fmt.Sprintf("%s %.600s %.600s", sent.Method, sent.URL, sent.Data)
				}
			}
			hit := false
			for _, m := range e.Mis {
				if m.Mode != policy.Block {
					continue
				}
				hit = true
				_, field, _ := strings.Cut(m.Rule, "|")
				got := ""
				for _, f := range e.Fields {
					if f.Loc+":"+f.Name == field {
						got = fmt.Sprintf("%s of %d", f.Type, f.Len)
						if names := policy.Groups(f.Classes); names != 0 && f.Risky {
							b, _ := json.Marshal(names)
							got += " " + string(b)
						}
					}
				}
				add(Reason{Rule: m.Rule, Kind: m.Kind, Is: rules[m.Rule].Rule.String(), Got: got})
			}
			if !hit {
				add(Reason{Rule: e.Method + " " + e.Route, Kind: e.Action + " " + strings.Join(e.Reasons, ",")})
			}
			return true
		})
	}
	for r, n := range count {
		r.N, r.Eg = n, eg[r]
		out = append(out, r)
	}
	slices.SortFunc(out, func(a, b Reason) int {
		if a.N != b.N {
			return b.N - a.N
		}
		return strings.Compare(a.Rule+a.Kind+a.Got, b.Rule+b.Kind+b.Got)
	})
	return out[:min(len(out), 25)]
}
