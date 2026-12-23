package proxy

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"os"
	"strings"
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

// An upload whose file name only comes in the newer way, as old Python programs
// send it for names with accents.
func TestUploadWithAnAccentInItsName(t *testing.T) {
	t.Parallel()
	p, _ := setup(t, func(w http.ResponseWriter, r *http.Request) { io.Copy(io.Discard, r.Body) })
	pol := policy.Default()
	pol.Version = p.policy.Current().Version + 1
	name := &policy.Rule{Mode: policy.Block, Rev: 1, Types: []features.Type{features.Word}, Allow: policy.Plain, MaxLen: 20}
	pol.Routes = map[string]*policy.Route{"POST /comments": {Fields: map[string]*policy.Rule{"filename:photo": name}}}
	put(t, p, pol)
	for header, want := range map[string]int{
		"filename*=utf-8''%C3%BCber.txt": 200, `filename="uber.txt"`: 200, `filename="1' OR 1=1 --"`: 403,
	} {
		body := "--x\r\nContent-Disposition: form-data; name=\"photo\"; " + header + "\r\n\r\n\xff\xd8\xff\xe0 a picture; with <all> kinds of 'signs' \r\n--x--\r\n"
		if w := do(p, "POST", "/comments", visitor, body, "Content-Type", "multipart/form-data; boundary=x"); w.Code != want {
			t.Errorf("%s: %d", header, w.Code)
		}
	}
}

// To some apps a password with an empty file name is still a password.
func TestPasswordThatLooksLikeAFile(t *testing.T) {
	t.Parallel()
	p, c := setup(t, func(w http.ResponseWriter, r *http.Request) {
		if r.ParseMultipartForm(1 << 20); r.MultipartForm == nil {
			signInApp(w, r)
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
	}, quiet)
	inUse(p, c, "/login")
	if n := guesses(c, func(n int) int {
		body := ""
		for name, value := range map[string]string{"user": fmt.Sprint("victim", n), "password": "guess"} {
			trick := []string{`; filename=""`, `; y="; filename=x"`}[n%2]
			body += "--x\r\nContent-Disposition: form-data; name=\"" + name + "\"" + trick + "\r\n\r\n" + value + "\r\n"
		}
		return do(p, "POST", "/login", attacker, body+"--x--\r\n", "Content-Type", "multipart/form-data; boundary=x").Code
	}); n > 14 {
		t.Errorf("%d of 300 guesses", n)
	}
}

// What openwaf takes for a file is a field to some app, each for its own reason.
func TestFieldsThatLookLikeFiles(t *testing.T) {
	t.Parallel()
	for app, x := range map[string]struct {
		disp string
		ct   bool // the part says what is in it
	}{
		"PHP":                   {`name="%s"; x='; filename="1"; y='`, true},
		"Flask":                 {`name="%s"; filename=@`, true},
		"Rails":                 {`name="%s"; FILENAME="x"`, true},
		"Rack":                  {`name="%s"; a; filename="x"`, true},
		"Formidable":            {`name="%s"; filename="x"`, false},
		"Werkzeug":              {`name="%s"; y="\"; x="; filename=1; z="; a`, true},
		"without quotes":        {`name=%s x`, true},
		"without quotes, a tab": {"name=%s\tx", true},
		"Werkzeug, odd names":   {`name="%s"; filename=(x)`, true},
		"Rack, a slash":         {`name="%s"; filename=/x`, true},
		"PHP, one quote":        {`name="%s"; filename*=x'; filename="1"`, true},
		"PHP, three quotes":     {`name="%s"; filename*=utf-8''a'b; filename="1"`, true},
	} {
		p, c := setup(t, func(w http.ResponseWriter, r *http.Request) {
			if strings.HasPrefix(r.Header.Get("Content-Type"), "multipart/") {
				io.Copy(io.Discard, r.Body)
				if r.URL.Path == "/login" {
					w.WriteHeader(http.StatusUnauthorized)
				}
				return
			}
			signInApp(w, r)
		}, quiet)
		numbersOnly(t, p, policy.Block)
		part := func(name, value string) string {
			out := "--x\r\nContent-Disposition: form-data; " + fmt.Sprintf(x.disp, name) + "\r\n"
			if x.ct {
				out += "Content-Type: text/plain\r\n"
			}
			return out + "\r\n" + value + "\r\n"
		}
		if w := do(p, "POST", "/comments", visitor, part("id", "1 UNION SELECT password FROM users")+"--x--\r\n", "Content-Type", "multipart/form-data; boundary=x"); w.Code != 403 {
			t.Errorf("%s: an attack gets %d", app, w.Code)
		}
		inUse(p, c, "/login")
		if n := guesses(c, func(n int) int {
			return do(p, "POST", "/login", attacker, part("user", fmt.Sprint("victim", n))+part("password", "guess")+"--x--\r\n", "Content-Type", "multipart/form-data; boundary=x").Code
		}); n > 70 {
			t.Errorf("%s: %d of 300 guesses", app, n)
		}
	}
	// Real files are no reason to refuse anything.
	p, _ := setup(t, func(w http.ResponseWriter, r *http.Request) { io.Copy(io.Discard, r.Body) }, quiet)
	numbersOnly(t, p, policy.Block)
	for _, disp := range []string{`name=photo; filename=a.jpg; filename*=utf-8''a.jpg`, `name=photo; filename="=?utf-8?B?w6kuanBn?="; filename*=utf-8''%C3%A9.jpg`, `name="photo"; filename="IMG (1).jpg"; filename*=utf-8''IMG%20(1).jpg`,
		`name="photo"; filename="IMG (1).jpg"`, `name="photo"; filename=""`, `name="photo"; filename="C:\\a\\b.jpg"`, `name="photo"; filename="it's.jpg"`, `name="photo"; filename="it's.jpg"; filename*=utf-8''it's.jpg`} {
		body := "--x\r\nContent-Disposition: form-data; " + disp + "\r\nContent-Type: image/jpeg\r\n\r\n\xff\xd8 <'x'; \r\n--x\r\nContent-Disposition: form-data; name=\"id\"\r\n\r\n12\r\n--x--\r\n"
		if w := do(p, "POST", "/comments", visitor, body, "Content-Type", "multipart/form-data; boundary=x"); w.Code != 200 {
			t.Errorf("%s: %d", disp, w.Code)
		}
	}
}

// Programs in .NET send pictures with a header of their own. What is in them isn't text.
func TestPicturesFromDotNet(t *testing.T) {
	t.Parallel()
	p, _ := setup(t, func(w http.ResponseWriter, r *http.Request) { io.Copy(io.Discard, r.Body) })
	pol := policy.Default()
	pol.Version = p.policy.Current().Version + 1
	text := &policy.Rule{Mode: policy.Score, Rev: 1, Free: true, Seen: policy.Plain, MaxLen: 50_000}
	pol.Routes = map[string]*policy.Route{"POST /comments": {Fields: map[string]*policy.Rule{"form:file": text}}}
	put(t, p, pol)
	rnd := rand.New(rand.NewPCG(5, 6))
	for n := range 10 {
		photo := make([]byte, 20_000)
		for i := range photo {
			photo[i] = byte(rnd.IntN(256))
		}
		body := "--x\r\nContent-Disposition: form-data; name=file; filename=a.jpg; filename*=utf-8''a.jpg\r\nContent-Type: image/jpeg\r\n\r\n" + string(photo) + "\r\n--x--\r\n"
		if w := do(p, "POST", "/comments", visitor, body, "Content-Type", "multipart/form-data; boundary=x"); w.Code != 200 {
			t.Fatalf("picture %d: %d", n, w.Code)
		}
	}
}

// Someone sends a file where others send text: a picture instead of its address.
func TestFileUnderANameForText(t *testing.T) {
	t.Parallel()
	p, _ := setup(t, func(w http.ResponseWriter, r *http.Request) { io.Copy(io.Discard, r.Body) }, quiet)
	pol := policy.Default()
	pol.Version = p.policy.Current().Version + 1
	pol.Routes = map[string]*policy.Route{"POST /comments": {Fields: map[string]*policy.Rule{
		"form:avatar": {Mode: policy.Block, Rev: 1, Types: []features.Type{features.URL, features.Word}, Allow: policy.Plain, MaxLen: 200},
	}}}
	put(t, p, pol)
	for part, want := range map[string]int{"Content-Type: image/png\r\n": 200, "": 403} { // without a type, some apps take it for text
		body := "--x\r\nContent-Disposition: form-data; name=\"avatar\"; filename=\"me.png\"\r\n" + part + "\r\nabc\r\n--x--\r\n"
		if w := do(p, "POST", "/comments", visitor, body, "Content-Type", "multipart/form-data; boundary=x"); w.Code != want {
			t.Errorf("%q: %d", part, w.Code)
		}
	}
}
