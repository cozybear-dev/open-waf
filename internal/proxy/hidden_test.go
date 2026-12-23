package proxy

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"testing"

	"openwaf/internal/features"
	"openwaf/internal/policy"
)

func numbersOnly(t *testing.T, p *Proxy, mode policy.Mode) {
	t.Helper()
	pol := policy.Default()
	pol.Version = p.policy.Current().Version + 1
	id := &policy.Rule{Mode: mode, Rev: 1, Types: []features.Type{features.Int}, MaxLen: 6}
	word := &policy.Rule{Mode: mode, Rev: 1, Types: []features.Type{features.Word, features.Token}, Allow: policy.Plain, MaxLen: 40}
	pol.Routes = map[string]*policy.Route{
		"POST /comments": {Fields: map[string]*policy.Rule{"form:id": id}},
		"GET /search":    {Fields: map[string]*policy.Rule{"query:page": id, "query:sort": word}},
	}
	b, _ := json.Marshal(pol)
	os.WriteFile(p.policyPath(), b, 0o600)
	if err := p.Reload(); err != nil {
		t.Fatal(err)
	}
}

// Apps that ignore Content-Encoding, such as those in PHP, read a form that
// someone put next to the compressed one.
func TestFormNextToACompressedOne(t *testing.T) {
	t.Parallel()
	p, _ := setup(t, func(w http.ResponseWriter, r *http.Request) { io.Copy(io.Discard, r.Body) })
	numbersOnly(t, p, policy.Block)
	zip := func(s, name string) string {
		var b bytes.Buffer
		z := gzip.NewWriter(&b)
		z.Name = name
		io.WriteString(z, s)
		z.Close()
		return b.String()
	}
	const attack = "&id=1 UNION SELECT password FROM users"
	for name, c := range map[string]struct {
		body, enc string
		want      int
	}{
		"after nothing":     {zip("", "") + attack, "gzip", 403},
		"after raw deflate": {"\x03\x00" + attack, "deflate", 403},
		"after a form":      {zip("id=1", "") + attack, "gzip", 403},
		"in the name":       {zip("id=1", attack), "gzip", 403},
		"an ordinary form":  {zip("id=12", ""), "gzip", 200},
	} {
		if w := do(p, "POST", "/comments", "198.51.100."+string(name[0]), c.body, "Content-Type", "application/x-www-form-urlencoded", "Content-Encoding", c.enc); w.Code != c.want {
			t.Errorf("%s: %d", name, w.Code)
		}
	}
}

// SQL ignores all that comes after --, so that part can be made to look random.
func TestCommentThatLooksRandom(t *testing.T) {
	t.Parallel()
	for _, mode := range []policy.Mode{policy.Score, policy.Block} {
		for v, want := range map[string]int{
			"page=7--Aaaaaaaaaaaaa1": 403, "page=7": 200, "sort=price": 200, "sort=7--_-Q5_k-qgPuAXAAlz": 200,
		} {
			p, _ := setup(t, shop)
			numbersOnly(t, p, mode)
			if w := do(p, "GET", "/search?"+v, attacker, ""); w.Code != want {
				t.Errorf("%s, %s: %d", mode, v, w.Code)
			}
		}
	}
}

func TestClientsThatCantUnpack(t *testing.T) {
	for v, want := range map[string]bool{
		"gzip": true, "gzip, deflate, br": true, "br;q=1.0, gzip;q=0.8, *;q=0.1": true, "x-gzip": true, "GZIP; q=0.01": true,
		"gzip;q=0": false, "gzip; q=0.0, br": false, "br": false, "": false, "identity": false,
	} {
		if got := takesGzip(http.Header{"Accept-Encoding": {v}}); got != want {
			t.Errorf("%q: %t", v, got)
		}
	}
}
