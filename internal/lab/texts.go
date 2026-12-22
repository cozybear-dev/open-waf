package lab

import (
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"openwaf/internal/features"
	"openwaf/internal/learn"
	"openwaf/internal/policy"
	"openwaf/internal/sim"
)

// TextsResult is how openwaf judges single values in the hardest case: a field
// where nobody has used any special sign yet.
type TextsResult struct {
	Honest  map[string]map[string]*Tally `json:"honest"`  // by kind of field, by kind of text
	Attacks map[string]map[string]*Tally `json:"attacks"` // the same
	Rules   []RuleCount                  `json:"rules"`   // attack rules that misjudge honest text
}

// RuleCount is how often an attack rule matched.
type RuleCount struct {
	Rule    int `json:"rule"`
	Honest  int `json:"honest"`
	Attacks int `json:"attacks"`
	Alone   int `json:"alone"` // attacks that no other rule matched
}

// texts are what honest people write, each once.
func texts() map[string][]string {
	rng := rand.New(rand.NewPCG(7, 7))
	out := map[string][]string{}
	for _, p := range paragraphs() {
		out["passages from books"] = append(out["passages from books"], p, typed.Replace(p))
	}
	for range 4000 {
		out["titles and searches"] = append(out["titles and searches"], Phrase(rng, 8))
		out["comments"] = append(out["comments"], Remark(rng, false))
	}
	// Smith & Sons, but also Scan & Print and links with &print=1.
	word := func() string {
		for {
			if w := strings.Trim(Phrase(rng, 1), `.,;:!?"'()-“”‘’`); len(w) > 2 && len([]rune(w)) <= 20 && !strings.ContainsAny(w, `"' `) {
				return w
			}
		}
	}
	for range 5000 {
		a, b := word(), word()
		out["names with &, and links"] = append(out["names with &, and links"], strings.ToUpper(string([]rune(a)[:1]))+string([]rune(a)[1:])+" & "+strings.ToUpper(string([]rune(b)[:1]))+string([]rune(b)[1:]),
			"https://news.example/"+url.PathEscape(a)+"?id=5123&"+url.QueryEscape(b)+"=1")
	}
	for _, h := range Humans() {
		out["names, addresses, phone numbers"] = append(out["names, addresses, phone numbers"], h.Name(), h.Phone, h.Street, h.Company, h.Job, h.Site, h.City)
	}
	return out
}

// Texts sends honest texts and attacks to a free text and a short text field.
func Texts(all map[string][]string, dir string) (*TextsResult, error) {
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "fine") }))
	defer app.Close()
	w, err := sim.NewWorldFor(app.URL, dir, nil)
	if err != nil {
		return nil, err
	}
	defer w.Close()
	pol := policy.Default()
	pol.Version = 1
	pol.Routes = map[string]*policy.Route{"POST /send": {Fields: map[string]*policy.Rule{
		"form:free":  {Mode: policy.Block, Rev: 1, Free: true, Seen: policy.Plain, MaxLen: 50_000},
		"form:short": {Mode: policy.Block, Rev: 1, Allow: learn.Harmless, Soft: policy.Groups(features.Apostrophe), Seen: policy.Plain, MaxLen: 1000},
	}}}
	if err := os.WriteFile(filepath.Join(dir, "policy", "current.json"), must(json.Marshal(pol)), 0o600); err != nil {
		return nil, err
	}
	if err := w.Proxy.Reload(); err != nil {
		return nil, err
	}
	n := 0
	send := func(field, v string) bool {
		n++
		p := NewPerson(w.Proxy, "site.example", fmt.Sprintf("100.%d.%d.%d", 64+n/62500, n/250%250, n%250+1), Humans()[0])
		p.Cookies = false
		return p.Do("POST", "/send", "application/x-www-form-urlencoded", []byte(url.Values{field: {v}}.Encode())).Refused()
	}
	out := &TextsResult{Honest: map[string]map[string]*Tally{}, Attacks: map[string]map[string]*Tally{}}
	hits := map[int]*RuleCount{}
	judge := func(v string, honest bool) bool {
		res := attackRules().Judge([]string{v[:min(len(v), 4000)]}, nil)[0]
		for _, id := range res.Rules {
			if hits[id] == nil {
				hits[id] = &RuleCount{Rule: id}
			}
			switch {
			case honest:
				hits[id].Honest++
			case len(res.Rules) == 1:
				hits[id].Alone++
				fallthrough
			default:
				hits[id].Attacks++
			}
		}
		return res.Points >= 5
	}
	run := func(into map[string]map[string]*Tally, kind string, values []string, honest bool) {
		for _, v := range values {
			owasp := judge(v, honest)
			for _, field := range []string{"free", "short"} {
				if field == "short" && len([]rune(v)) > 200 {
					continue // nobody writes that much there
				}
				if into[field] == nil {
					into[field] = map[string]*Tally{}
				}
				if into[field][kind] == nil {
					into[field][kind] = &Tally{}
				}
				into[field][kind].add(send(field, v), owasp)
			}
		}
	}
	for kind, values := range texts() {
		run(out.Honest, kind, values, true)
	}
	rng := rand.New(rand.NewPCG(7, 8))
	for _, kind := range slices.Sorted(maps.Keys(all)) {
		values := slices.Clone(all[kind])
		rng.Shuffle(len(values), func(i, j int) { values[i], values[j] = values[j], values[i] })
		run(out.Attacks, kind, values[:min(len(values), 1000)], false)
	}
	for _, h := range hits {
		if h.Honest > 0 {
			out.Rules = append(out.Rules, *h)
		}
	}
	slices.SortFunc(out.Rules, func(a, b RuleCount) int {
		if a.Honest != b.Honest {
			return b.Honest - a.Honest
		}
		return a.Rule - b.Rule
	})
	return out, nil
}
