package request

import (
	"bytes"
	"compress/gzip"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"
)

const limit = 1 << 20

func TestRouteShape(t *testing.T) {
	for in, want := range map[string]string{
		"/":                   "/",
		"/orders/1841/items":  "/orders/{int}/items",
		"/u/jo@x.com":         "/u/{text}",
		"/.well-known/a.json": "/.well-known/a.json",
		"/api/v1/x/3f2504e0-4f89-11d3-9a0c-0305e82c3301": "/api/v1/x/{uuid}",
		"/s/9f86d081884c7d659a2feaa0c55ad015":            "/s/{token}",
		"/a/":                                            "/a/",
		"/reset/MTg0MQ/dkq2t1-0b5b4c9f0a1b2c3d4e5f6071/": "/reset/{token}/{token}/",
		"/join/k7f2q9":                                   "/join/{token}",
		"/i/abcdefghijklmnopqrstuvwxyz":                  "/i/{token}",
		"/assets/main.3f2a9c1b.js":                       "/assets/{token}.js",
		"/terms-and-conditions-of-sale":                  "/terms-and-conditions-of-sale",
	} {
		if got := RouteShape(in); got != want {
			t.Errorf("%s: %s, want %s", in, got, want)
		}
	}
	if got := RouteShape(strings.Repeat("/a", 500)); len(got) > 200 {
		t.Errorf("long path shape is %d bytes", len(got))
	}
}

// An encoded slash belongs to the value, not to the address.
func TestEncodedSlash(t *testing.T) {
	r := httptest.NewRequest("GET", "/files/..%2f..%2fetc%2Fpasswd/x", nil)
	p := Parse(r, limit)
	if p.Route != "/files/{text}/x" || Route(r.URL) != p.Route || strings.Join(find(p, "path", "1"), "") != "../../etc/passwd" {
		t.Errorf("%s %+v", p.Route, p.Fields)
	}
}

func TestKeyShape(t *testing.T) {
	for in, want := range map[string]string{
		"qty": "qty", "user[name]": "user[name]", "rows[12][id]": "rows[][id]", "jo@x.com": "{text}", "1841": "{int}",
	} {
		if got := KeyShape(in); got != want {
			t.Errorf("%s: %s, want %s", in, got, want)
		}
	}
}

// A name can be as long as the request allows, and JSON repeats it per value.
func TestHugeNamesAreCheap(t *testing.T) {
	nested := `{"a` + strings.Repeat("[bcdefgh]", 40_000) + `":[` + strings.Repeat(`"a b",`, 600) + `"x"]}`
	deep := strings.Repeat(`{"abcdefghijklmnopqrst":`, 60) + "[" + strings.Repeat("1,", 600) + "1]" + strings.Repeat("}", 60)
	empty := `{"x":[` + strings.Repeat(`{},`, 300_000) + `{}]}`
	long := httptest.NewRequest("GET", "/", nil)
	long.URL.RawQuery = "a" + strings.Repeat("[b]", 18_000) + "=1"
	for name, r := range map[string]*http.Request{
		"nested": post("application/json", nested), "deep": post("application/json", deep),
		"empty": post("application/json", empty), "query": long,
	} {
		start, total := time.Now(), 0
		p := Parse(r, limit)
		for _, f := range p.Fields {
			total += len(f.Name)
		}
		if d := time.Since(start); d > time.Second || total > 150_000 {
			t.Errorf("%s: %v, %d bytes of names", name, d, total)
		}
	}
}

func TestZeroLimitLeavesTheBodyAlone(t *testing.T) {
	r := post("application/json", `{"a":1}`)
	p := Parse(r, 0)
	b, _ := io.ReadAll(r.Body)
	if string(b) != `{"a":1}` || len(p.Prefix) != 0 || !slices.Contains(p.Ambiguities, "unread_body") {
		t.Fatalf("%q %+v", b, p)
	}
}

func post(ct, body string) *http.Request {
	r := httptest.NewRequest("POST", "/x", strings.NewReader(body))
	r.Header.Set("Content-Type", ct)
	return r
}

func find(p *Parsed, loc, name string) (out []string) {
	for _, f := range p.Fields {
		if f.Loc == loc && f.Name == name {
			out = append(out, f.Value)
		}
	}
	return
}

func TestFields(t *testing.T) {
	r := httptest.NewRequest("POST", "/orders/7?sort=price&q=a+b", strings.NewReader(`{"items":[{"qty":2},{"qty":3}],"note":"hi","ok":true}`))
	r.Header.Set("Content-Type", "application/json; charset=utf-8")
	p := Parse(r, limit)
	if p.Route != "/orders/{int}" || len(p.Ambiguities) != 0 {
		t.Fatalf("%+v", p)
	}
	for _, c := range []struct{ loc, name, want string }{
		{"path", "1", "7"}, {"query", "sort", "price"}, {"query", "q", "a b"},
		{"json", "items[].qty", "2,3"}, {"json", "note", "hi"}, {"json", "ok", "true"},
	} {
		if got := strings.Join(find(p, c.loc, c.name), ","); got != c.want {
			t.Errorf("%s %s = %q, want %q", c.loc, c.name, got, c.want)
		}
	}
	p = Parse(post("application/x-www-form-urlencoded", "name=Jo&city=Rome"), limit)
	if len(p.Ambiguities) != 0 || strings.Join(find(p, "form", "city"), "") != "Rome" {
		t.Fatalf("%+v", p)
	}
}

func TestMultipart(t *testing.T) {
	var b bytes.Buffer
	m := multipart.NewWriter(&b)
	m.WriteField("title", "Holiday")
	w, _ := m.CreateFormFile("photo", "me.png")
	w.Write([]byte("SECRET CONTENT"))
	m.Close()
	p := Parse(post(m.FormDataContentType(), b.String()), limit)
	if len(p.Ambiguities) != 0 || strings.Join(find(p, "form", "title"), "") != "Holiday" {
		t.Fatalf("%+v", p)
	}
	i := slices.IndexFunc(p.Fields, func(f Field) bool { return f.Loc == "file" })
	if i < 0 || p.Fields[i].Name != "photo" || p.Fields[i].Size != 14 || p.Fields[i].Value != "application/octet-stream" {
		t.Fatalf("file field: %+v", p.Fields)
	}
	for _, f := range p.Fields {
		if strings.Contains(f.Value, "SECRET") {
			t.Fatal("file content kept")
		}
	}
}

func TestAmbiguity(t *testing.T) {
	q := func(s string) *http.Request { r := httptest.NewRequest("GET", "/", nil); r.URL.RawQuery = s; return r }
	enc := post("application/json", "xx")
	enc.Header.Set("Content-Encoding", "gzip")
	many := "a=1" + strings.Repeat("&b[]=1", 600)
	for want, r := range map[string]*http.Request{
		"dup_param": q("a=1&a=2"), "bad_utf8": q("a=%ff"), "double_encoded": q("a=%2527"), "bad_query": q("a=%zz"),
		"dup_json_key":    post("application/json", `{"a":1,"a":2}`),
		"bad_json":        post("application/json", `{"a":`),
		"bad_form":        post("application/x-www-form-urlencoded", "a=%zz"),
		"bad_multipart":   post("multipart/form-data; boundary=x", "--x\r\nnope"),
		"bad_multipart ":  post("multipart/form-data; boundary=x", "--x\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nno end"),
		"bad_multipart  ": post("multipart/form-data; boundary=x", "--x\r\nlooks: like a header"),
		"encoded_body":    enc,
		"oversize":        post("application/x-www-form-urlencoded", "a="+strings.Repeat("x", limit+1)),
		"type_mismatch":   post("text/plain", `{"a":1}`),
		"unparsed_body":   post("application/xml", "<a/>"),
		"too_many_fields": q(many),
	} {
		if p := Parse(r, limit); !slices.Contains(p.Ambiguities, strings.TrimSpace(want)) {
			t.Errorf("%s not raised: %v", want, p.Ambiguities)
		}
	}
	if p := Parse(q("ids[]=1&ids[]=2"), limit); len(p.Ambiguities) != 0 {
		t.Errorf("list parameters are normal: %v", p.Ambiguities)
	}
}

func TestBodyUnchanged(t *testing.T) {
	for name, body := range map[string]string{
		"malformed": `{"a":`, "large": strings.Repeat("abc", limit), "empty": "",
	} {
		for _, chunked := range []bool{false, true} {
			r := post("application/json", body)
			if chunked {
				r.ContentLength = -1
			}
			Parse(r, limit)
			got, err := io.ReadAll(r.Body)
			if err != nil || string(got) != body {
				t.Errorf("%s chunked=%v: %d bytes, want %d (%v)", name, chunked, len(got), len(body), err)
			}
		}
	}
}

func TestDeepJSON(t *testing.T) {
	start := time.Now()
	p := Parse(post("application/json", strings.Repeat(`{"a":`, 5000)), limit)
	if !slices.Contains(p.Ambiguities, "bad_json") || time.Since(start) > time.Second {
		t.Fatalf("%v after %v", p.Ambiguities, time.Since(start))
	}
}

// A streamed upload of a type we don't read must not be waited for.
func TestUnknownStreamIsNotBuffered(t *testing.T) {
	pr, pw := io.Pipe()
	defer pw.Close()
	r := httptest.NewRequest("POST", "/x", pr)
	r.ContentLength = -1
	r.Header.Set("Content-Type", "application/grpc")
	done := make(chan struct{})
	go func() { Parse(r, limit); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Parse waited for a streaming body")
	}
}

func TestCompressedBodies(t *testing.T) {
	zip := func(s string) []byte {
		var b bytes.Buffer
		z := gzip.NewWriter(&b)
		io.WriteString(z, s)
		z.Close()
		return b.Bytes()
	}
	const form = "user=ann&comment=' OR 1=1 --"
	for name, c := range map[string]struct {
		body   []byte
		fields int
		flag   string
	}{
		"plain":               {zip(form), 2, ""},
		"something after it":  {append(zip(form), 0), 2, ""},
		"two in a row":        {append(zip("user=ann&"), zip("comment=x")...), 2, ""},
		"cut short":           {zip(form)[:30], 0, "encoded_body"},
		"not compressed":      {[]byte(form), 2, "encoded_body"},
		"grows over the edge": {zip(form + "&x=" + strings.Repeat("a", 5000)), 2, "oversize"},
	} {
		r := httptest.NewRequest("POST", "/", bytes.NewReader(c.body))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Content-Encoding", "gzip")
		p := Parse(r, 4000)
		if len(p.Fields) < c.fields || (c.flag != "") != (len(p.Ambiguities) > 0) || (c.flag != "" && !slices.Contains(p.Ambiguities, c.flag)) {
			t.Errorf("%s: %d fields, %v", name, len(p.Fields), p.Ambiguities)
		}
		if b, _ := io.ReadAll(r.Body); !bytes.Equal(b, c.body) {
			t.Errorf("%s: the app gets something else", name)
		}
	}
}
