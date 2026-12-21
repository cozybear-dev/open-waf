package mapper

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"openwaf/internal/features"
)

type visits struct {
	mu  sync.Mutex
	all []string
}

func (v *visits) add(r *http.Request) {
	v.mu.Lock()
	v.all = append(v.all, r.Method+" "+r.URL.RequestURI())
	v.mu.Unlock()
}

func run(t *testing.T, app http.HandlerFunc, o Options) (*Result, *visits) {
	t.Helper()
	v := &visits{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { v.add(r); app(w, r) }))
	t.Cleanup(srv.Close)
	o.Upstream, _ = url.Parse(srv.URL)
	o.NoWait = true
	res, err := Map(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	return res, v
}

func (r *Result) field(route, name string) *Field {
	for i, f := range r.Fields {
		if f.Route == route && f.Name == name {
			return &r.Fields[i]
		}
	}
	return nil
}

func TestCrawl(t *testing.T) {
	pages := map[string]string{
		"/": `<a href="/about">About</a> <a href="/logout">Bye</a> <a href="/items/3/delete">x</a> <a href="/list?sort=price&page=2">l</a>
			<a href="https://elsewhere.example/x">out</a> <a href="mailto:a@b.co">m</a> <a href="/account?action=remove">r</a>
			<form action="/search"><input name="q"><input type="submit" value="go"></form><script src="/app.js"></script>`,
		"/about": `<form method="POST" action="/contact"><input name="email" type="email" maxlength="80"><textarea name="message"></textarea>
			<select name="topic"><option>a</select><input name="address[city]"></form><form method="post" action="https://pay.example/x"><input name="card"></form>`,
		"/hidden": `<a href="/deep">d</a>`, "/deep": "deep", "/list": "list", "/contact": "c",
		"/robots.txt": "User-agent: *\nDisallow: /secret\nSitemap: /map.xml\n",
		"/map.xml":    `<urlset><url><loc>http://shop.example/hidden</loc></url></urlset>`,
		"/app.js":     "fetch('/api/orders'); get(`/api/users/${id}/posts`); let x='/img/a.png'",
	}
	host := ""
	res, v := run(t, func(w http.ResponseWriter, r *http.Request) {
		host = r.Host
		body, ok := pages[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		switch filepath.Ext(r.URL.Path) {
		case "":
			w.Header().Set("Content-Type", "text/html")
		case ".js":
			w.Header().Set("Content-Type", "text/javascript")
		}
		fmt.Fprint(w, body)
	}, Options{Host: "shop.example", Header: http.Header{"Cookie": {"sid=1"}}})

	if host != "shop.example" {
		t.Errorf("host sent: %q", host)
	}
	for _, seen := range v.all {
		if !strings.HasPrefix(seen, "GET ") {
			t.Errorf("sent %s", seen)
		}
		for _, bad := range []string{"logout", "delete", "remove", "contact", "secret"} {
			if strings.Contains(seen, bad) {
				t.Errorf("visited %s", seen)
			}
		}
	}
	if !slices.Contains(v.all, "GET /deep") {
		t.Errorf("didn't follow the site map: %v", v.all)
	}
	for _, want := range [][2]string{{"GET /search", "query:q"}, {"GET /list", "query:sort"}, {"GET /list", "query:page"},
		{"POST /contact", "form:email"}, {"POST /contact", "form:message"}, {"POST /contact", "form:topic"}, {"POST /contact", "form:address[city]"}} {
		if f := res.field(want[0], want[1]); f == nil || f.Source != "form" && f.Source != "link" {
			t.Errorf("missing %v", want)
		}
	}
	if len(res.Fields) != 7 {
		t.Errorf("fields: %+v", res.Fields)
	}
	if !slices.Contains(res.Routes, "/api/orders") || !slices.Contains(res.Routes, "/api/users/{any}/posts") || slices.Contains(res.Routes, "/img/a.png") {
		t.Errorf("routes: %v", res.Routes)
	}
}

func TestCrawlStops(t *testing.T) {
	res, v := run(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		n := len(r.URL.Path)
		fmt.Fprintf(w, `<a href="%sx/">deeper</a><a href="/p/%s">p</a>`, r.URL.Path, strings.Repeat("y", n))
	}, Options{MaxPages: 30})
	if len(v.all) > 35 || res.Pages > 30 || len(v.all) < 20 {
		t.Errorf("%d requests, %d pages", len(v.all), res.Pages)
	}
	var many strings.Builder
	for i := range 500 {
		fmt.Fprintf(&many, `<a href="/product/%d">p</a>`, i)
	}
	_, v = run(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, many.String())
	}, Options{})
	if len(v.all) > 10 {
		t.Errorf("%d requests for pages that are all alike", len(v.all))
	}
	n := 0
	_, v = run(t, func(w http.ResponseWriter, r *http.Request) { // nothing here is a page
		n++
		http.Redirect(w, r, "/r/"+strings.Repeat("z/", n), http.StatusFound)
	}, Options{MaxPages: 30})
	if len(v.all) > 40 {
		t.Errorf("%d requests without finding a page", len(v.all))
	}
}

func TestLinksThatDoThings(t *testing.T) {
	var body strings.Builder
	bad := []string{"/admin/restart", "/orders/5/refund", "/users/7/ban", "/account/close", "/post/3/publish", "/cart/checkout", "/jobs/run", "/x?do=approve"}
	good := []string{"/runners", "/closets", "/banner", "/payments-explained"}
	for _, l := range append(append([]string{}, bad...), good...) {
		fmt.Fprintf(&body, `<a href="%s">x</a>`, l)
	}
	_, v := run(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, body.String())
	}, Options{})
	for _, l := range bad {
		if slices.Contains(v.all, "GET "+l) {
			t.Errorf("visited %s", l)
		}
	}
	for _, l := range good {
		if !slices.Contains(v.all, "GET "+l) {
			t.Errorf("skipped %s", l)
		}
	}
}

func TestStaysOnTheApp(t *testing.T) {
	stolen := make(chan string, 10)
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { stolen <- r.Header.Get("Cookie") }))
	defer other.Close()
	t.Setenv("HTTP_PROXY", other.URL)
	run(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/go" {
			http.Redirect(w, r, other.URL+"/x", http.StatusFound)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprintf(w, `<a href="/go">g</a><script src="%s/a.js"></script><iframe src="%s/f">`, other.URL, other.URL)
	}, Options{Header: http.Header{"Cookie": {"sid=secret"}}})
	select {
	case c := <-stolen:
		t.Errorf("another server was asked, with cookie %q", c)
	default:
	}
}

func TestAppBelowAPath(t *testing.T) {
	v := &visits{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		v.add(r)
		w.Header().Set("Content-Type", "text/html")
		if r.URL.Path == "/base/" {
			fmt.Fprint(w, `<a href="/base/a">a</a>`)
		}
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL + "/base")
	if _, err := Map(context.Background(), Options{Upstream: u, NoWait: true}); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(v.all, "GET /base/") || !slices.Contains(v.all, "GET /base/a") {
		t.Errorf("%v", v.all)
	}
}

func TestUnreachableApp(t *testing.T) {
	u, _ := url.Parse("http://127.0.0.1:1")
	if _, err := Map(context.Background(), Options{Upstream: u, NoWait: true}); err == nil {
		t.Error("no error")
	}
}

const spec = `
openapi: 3.0.3
servers: [{url: "https://shop.example/api/v2"}]
paths:
  /orders/{orderId}:
    parameters:
      - {name: orderId, in: path, schema: {type: integer}}
    get:
      parameters:
        - {name: verbose, in: query, schema: {type: boolean}}
        - {$ref: "#/components/parameters/Since"}
  /users/{name}/posts:
    post:
      parameters: [{name: name, in: path, schema: {type: string}}]
      requestBody:
        content:
          application/json:
            schema: {$ref: "#/components/schemas/Post"}
  /upload:
    post:
      requestBody:
        content:
          application/x-www-form-urlencoded:
            schema: {type: object, properties: {id: {type: string, format: uuid}, price: {type: number}}}
components:
  parameters:
    Since: {name: since, in: query, schema: {type: string, format: date}}
  schemas:
    Post:
      allOf:
        - type: object
          properties:
            title: {type: string, maxLength: 80}
            author: {type: object, properties: {email: {type: string, format: email}}}
        - type: object
          properties:
            tags: {type: array, items: {type: object, properties: {id: {type: integer}, self: {$ref: "#/components/schemas/Post"}}}}
`

func TestOpenAPI(t *testing.T) {
	for _, name := range []string{"api.yaml", "api.json"} {
		body := spec
		if name == "api.json" {
			body = `{"openapi":"3.1.0","paths":{"/orders/{id}":{"get":{"parameters":[{"name":"id","in":"path","schema":{"type":"integer"}},{"name":"verbose","in":"query","schema":{"type":["boolean","null"]}}]}}}}`
		}
		path := filepath.Join(t.TempDir(), name)
		os.WriteFile(path, []byte(body), 0o600)
		res := &Result{}
		if err := res.openAPI(path); err != nil {
			t.Fatal(err)
		}
		if name == "api.json" {
			if f := res.field("GET /orders/{int}", "query:verbose"); f == nil || !slices.Equal(f.Types, []features.Type{features.Bool}) {
				t.Errorf("json: %+v", res.Fields)
			}
			continue
		}
		for _, want := range []Field{
			{"GET /api/v2/orders/{int}", "query:verbose", []features.Type{features.Bool}, 0, "openapi"},
			{"GET /api/v2/orders/{int}", "query:since", []features.Type{features.Date}, 0, "openapi"},
			{"POST /api/v2/users/{any}/posts", "json:title", nil, 80, "openapi"},
			{"POST /api/v2/users/{any}/posts", "json:author.email", []features.Type{features.Email}, 0, "openapi"},
			{"POST /api/v2/users/{any}/posts", "json:tags[].id", []features.Type{features.Int}, 0, "openapi"},
			{"POST /api/v2/upload", "form:id", []features.Type{features.UUID}, 0, "openapi"},
			{"POST /api/v2/upload", "form:price", []features.Type{features.Int, features.Decimal}, 0, "openapi"},
		} {
			got := res.field(want.Route, want.Name)
			if got == nil || !slices.Equal(got.Types, want.Types) || got.MaxLen != want.MaxLen {
				t.Errorf("%s %s: %+v", want.Route, want.Name, got)
			}
		}
		if !slices.Equal(res.Collapse, []string{"/api/v2/users/*"}) {
			t.Errorf("collapse: %v", res.Collapse)
		}
	}
	path := filepath.Join(t.TempDir(), "old.json")
	os.WriteFile(path, []byte(`{"swagger":"2.0","paths":{}}`), 0o600)
	if err := (&Result{}).openAPI(path); err == nil || !strings.Contains(err.Error(), "OpenAPI 3") {
		t.Errorf("%v", err)
	}
}
