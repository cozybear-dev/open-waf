package request

import (
	"bytes"
	"compress/gzip"
	"io"
	"math/rand/v2"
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

// An app that ignores Content-Encoding reads what was sent, and not what that
// unpacks to.
func TestTextNextToACompressedBody(t *testing.T) {
	zip := func(s, name string) []byte {
		var b bytes.Buffer
		z := gzip.NewWriter(&b)
		z.Name = name
		io.WriteString(z, s)
		z.Close()
		return b.Bytes()
	}
	stored := func(s string) []byte {
		var b bytes.Buffer
		z, _ := gzip.NewWriterLevel(&b, gzip.NoCompression)
		io.WriteString(z, s)
		z.Close()
		return b.Bytes()
	}
	const attack = "&id=1 UNION SELECT password FROM users"
	part := func(name, value string) string {
		return "--x\r\nContent-Disposition: form-data; name=\"" + name + "\"\r\n\r\n" + value + "\r\n"
	}
	const form, multi = "application/x-www-form-urlencoded", "multipart/form-data; boundary=x"
	for name, c := range map[string]struct {
		body     []byte
		enc, ct  string
		attacked bool
	}{
		"after nothing":         {append(zip("", ""), attack...), "gzip", form, true},
		"after a form":          {append(zip("id=1", ""), attack...), "gzip", form, true},
		"in the name":           {zip("id=1", attack+"&x"), "gzip", form, true},
		"at the end of it":      {zip("id=1", attack+" -- "), "gzip", form, true},
		"after raw deflate":     {[]byte("\x03\x00" + attack), "deflate", form, true},
		"after a part":          {append(zip(part("id", "1")+"--x--\r\n", ""), "\r\n"+part("id", attack[4:])+"--x--\r\n"...), "gzip", multi, true},
		"without a type":        {append(zip("id=1", ""), attack...), "gzip", "", true},
		"short, after nothing":  {append(zip("", ""), "&id=1'UNION"...), "gzip", form, true},
		"short, in the name":    {zip("id=1", "&id=1'UNION"), "gzip", form, true},
		"an ordinary form":      {zip("id=1&name=ann&note=a longer text with words in it, again and again", ""), "gzip", form, false},
		"an ordinary upload":    {zip(part("id", "1")+"--x--\r\n", ""), "gzip", multi, false},
		"stored without change": {stored("a=1&id=1&note=a+short+one&b=2"), "gzip", form, false},
	} {
		r := httptest.NewRequest("POST", "/", bytes.NewReader(c.body))
		r.Header.Set("Content-Encoding", c.enc)
		r.Header.Del("Content-Type")
		if c.ct != "" {
			r.Header.Set("Content-Type", c.ct)
		}
		p := Parse(r, 4000)
		seen := slices.ContainsFunc(find(p, "form", "id"), func(v string) bool { return strings.Contains(v, "UNION") })
		if flagged := slices.Contains(p.Ambiguities, "encoded_body"); seen != c.attacked || flagged != c.attacked {
			t.Errorf("%s: seen %t, flagged %t: %+v", name, seen, flagged, p.Fields)
		}
	}
	// Compressed data has an & and a = in it now and then.
	rnd := rand.New(rand.NewPCG(1, 2))
	for range 300 {
		text := make([]byte, 3000)
		for i := range text {
			text[i] = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ-_"[rnd.IntN(64)]
		}
		r := httptest.NewRequest("POST", "/", bytes.NewReader(zip("token="+string(text), "")))
		r.Header.Set("Content-Type", form)
		r.Header.Set("Content-Encoding", "gzip")
		if p := Parse(r, 1<<20); len(p.Ambiguities) > 0 || len(p.Fields) != 1 {
			t.Fatalf("%v, %d fields", p.Ambiguities, len(p.Fields))
		}
	}
}

// What the attack rules get for a body that has no fields.
func TestCompressedDocument(t *testing.T) {
	var b bytes.Buffer
	z := gzip.NewWriter(&b)
	io.WriteString(z, "<a>text</a>")
	z.Close()
	r := httptest.NewRequest("POST", "/", bytes.NewReader(b.Bytes()))
	r.Header.Set("Content-Type", "text/xml")
	r.Header.Set("Content-Encoding", "gzip")
	if p := Parse(r, limit); string(p.Body) != "<a>text</a>" || len(p.Prefix) != b.Len() {
		t.Errorf("%q", p.Body)
	}
}

// PHP and others find a name where Go doesn't.
func TestOddMultipartHeaders(t *testing.T) {
	const attack = "1 UNION SELECT 1"
	body := func(disp string) string {
		return "--x\r\nContent-Disposition: " + disp + "\r\n\r\n" + attack + "\r\n--x--\r\n"
	}
	for _, disp := range []string{
		`form-data; name="id"; a b`, `form-data; name="id"; ;`, `form-data; name="x"; name="id"`, `form-data; name='id'`, `form-data; x="1`, `form-data`, ``,
		`form-data; name="id"; filename*=UTF-8''1`, `form-data; name="id"; filename=""`, `form-data; name="id"; filename ="1"`,
		`form-data; x="a\\"; name="q"; y="; name=id; z="`,
		`form-data; name="id"; y="; filename=1; "`, `form-data; name="id"; filename=""; filename="x"`, `form-data; name="id"; y="\"; filename=1; "`, `form-data; name="id"; y=a"; filename="1`,
		`form-data; x-name="id"; name="safe"`, `form-data; x="name=id"; name="safe"`, `form-data; name="safe"; x="; name=id"`, `form-data; name="=?us-ascii?Q?id?="`, `form-data; name="=?what?Q?id?="`,
		`form-data; filename="; name=id"; name="safe"`, `form-data; name="safe"; name*=utf-8''id`,
	} {
		p := Parse(post("multipart/form-data; boundary=x", body(disp)), limit)
		values := []string{}
		for _, f := range p.Fields {
			if f.Loc == "form" {
				values = append(values, f.Value)
			}
		}
		if !slices.Contains(values, attack) || !slices.Contains(p.Ambiguities, "bad_multipart") && !slices.Contains(find(p, "form", "id"), attack) {
			t.Errorf("%s: %q %v", disp, values, p.Ambiguities)
		}
	}
	for _, disp := range []string{
		`form-data; name="a"; filename="IMG (1).jpg"; filename*=utf-8''IMG%20(1).jpg`, `form-data; name="a"; filename="it's name=1.csv"`, `form-data; name="a"; filename="my "best" one.txt"`,
		`form-data; name="a"; filename="r&d, 50% = half; final.txt"; filename*=utf-8''r&d,%2050%25%20=%20half;%20final.txt`, `form-data; name=a; filename=x.txt; filename*=utf-8''x.txt`,
		`form-data; name="=?utf-8?B?w6lww6llCg==?="`, `form-data; name="a"; filename="; b;c .txt"`, `form-data; name="a"; filename="a.txt"; size=12`,
		`form-data; filename="x.txt"; name="a"`, `form-data; name="user[name]"`, `form-data; name="a b"`, `form-data;name="a";filename="x.txt"`, `form-data; name="naam="`,
		`form-data; name="a"; filename="my \"best\" one's x.txt"`, `form-data; name="a"; filename="C:\Users\ann\x.txt"`, `form-data; name="id"`, `form-data; name=id`, `form-data; name="it's"`, `form-data; name="a"; filename="x.txt"`, `form-data; name="a"; filename="x.txt"; filename*=UTF-8''x.txt`} {
		if p := Parse(post("multipart/form-data; boundary=x", body(disp)), limit); len(p.Ambiguities) > 0 {
			t.Errorf("%s: %v", disp, p.Ambiguities)
		}
	}
	for ct, odd := range map[string]bool{
		"multipart/form-data; boundary=x; boundary=y": true, "multipart/form-data; boundary=x; Boundary*=y": true, "multipart/form-data; charset=utf-8; boundary=x": false,
		"multipart/form-data; boundary=x; ": false, "multipart/form-data;boundary=\"x\"": false, "multipart/form-data; Boundary=x": false,
		"multipart/form-data; xboundary=y; boundary=x": true, `multipart/form-data; boundary=x; a="boundary=y"`: true, "multipart/form-data; boundary; a=y; boundary=x": true,
	} {
		if p := Parse(post(ct, body(`form-data; name="id"`)), limit); slices.Contains(p.Ambiguities, "bad_multipart") != odd {
			t.Errorf("%s: %v", ct, p.Ambiguities)
		}
	}
}

// In some character sets an attack looks like nothing we know.
func TestCharacterSets(t *testing.T) {
	for ct, odd := range map[string]bool{
		"application/x-www-form-urlencoded; charset=ibm037": true, "application/x-www-form-urlencoded; Charset = \"UTF-7\"": true,
		"application/json; charset=utf-16": true, "application/x-www-form-urlencoded;charset='utf-32le'": true, "multipart/form-data; boundary=x; charset=cp500": true,
		"application/x-www-form-urlencoded": false, "application/x-www-form-urlencoded; charset=UTF-8": false, "application/x-www-form-urlencoded; charset=\"utf-8\"": false,
		"application/x-www-form-urlencoded; charset=iso-8859-15": false, "application/x-www-form-urlencoded; charset=windows-1252": false,
		"application/x-www-form-urlencoded; charset*=utf-8''ibm037": true, "application/x-www-form-urlencoded; charset=cp037": true, "application/x-www-form-urlencoded; charset=cp1200": true,
		"application/x-www-form-urlencoded; charset=x-sjis": false, "application/x-www-form-urlencoded; charset=ms932": false, "application/x-www-form-urlencoded; charset=ks_c_5601-1987": false,
		"application/x-www-form-urlencoded; charset=tis-620": false, "application/x-www-form-urlencoded; charset=gb_2312-80": false, "application/x-www-form-urlencoded; charset=x-gbk": false,
		"application/x-www-form-urlencoded; charset=Windows-31J": false, "application/x-www-form-urlencoded; charset=GB18030": false, "application/x-www-form-urlencoded; charset=csWindows31J": false,
		"application/x-www-form-urlencoded; charset=ibm850": false, "application/x-www-form-urlencoded; charset=cp930": true, "application/x-www-form-urlencoded; charset=cp1097": true,
		"application/x-www-form-urlencoded; charset=cp866": false, "application/x-www-form-urlencoded; charset=KOI8-R": false,
		"application/x-www-form-urlencoded; charset=Shift_JIS": false, "application/x-www-form-urlencoded; charset=GBK": false, "application/x-www-form-urlencoded; charset=": false,
	} {
		if p := Parse(post(ct, `a=1`), limit); slices.Contains(p.Ambiguities, "encoded_body") != odd {
			t.Errorf("%s: %v", ct, p.Ambiguities)
		}
	}
}

// Where one app sees the end, another reads on.
func TestPartsThatOnlySomeSee(t *testing.T) {
	const attack = "1 UNION SELECT 1"
	part := func(name, value string) string {
		return "--x\r\nContent-Disposition: form-data; name=\"" + name + "\"\r\n\r\n" + value + "\r\n"
	}
	for name, body := range map[string]string{
		"after the end":           part("a", "1") + "--x--\r\n" + part("id", attack) + "--x--\r\n",
		"before the start":        "--y\r\nContent-Disposition: form-data; name=\"id\"\r\n\r\n" + attack + "\r\n--y--\r\n" + part("a", "1") + "--x--\r\n",
		"under another end":       part("a", "1") + "--x--\r\n--y\r\n" + attack,
		"with other line endings": part("a", "1\n--x\nContent-Disposition: form-data; name=\"id\"\n\n"+attack) + "--x--\r\n",
		"in a file":               "--x\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.txt\"\r\n\r\nhi\n--x\nContent-Disposition: form-data; name=\"id\"\n\n" + attack + "\r\n--x--\r\n",
	} {
		if p := Parse(post("multipart/form-data; boundary=x", body), limit); !slices.Contains(p.Ambiguities, "bad_multipart") {
			t.Errorf("%s: %v %+v", name, p.Ambiguities, p.Fields)
		}
	}
	for name, c := range map[string]struct{ ct, body, flag string }{
		"base64":                {"multipart/form-data; boundary=x", "--x\r\nContent-Disposition: form-data; name=\"a\"\r\nContent-Transfer-Encoding: base64\r\n\r\nMQ==\r\n--x--\r\n", "encoded_body"},
		"quoted-printable":      {"multipart/form-data; boundary=x", "--x\r\nContent-Disposition: form-data; name=\"a\"\r\nContent-Transfer-Encoding: Quoted-Printable\r\n\r\n=31\r\n--x--\r\n", "encoded_body"},
		"a part in ibm037":      {"multipart/form-data; boundary=x", "--x\r\nContent-Disposition: form-data; name=\"a\"\r\nContent-Type: text/plain; charset=ibm037\r\n\r\n1\r\n--x--\r\n", "encoded_body"},
		"base64, said twice":    {"multipart/form-data; boundary=x", "--x\r\nContent-Disposition: form-data; name=\"a\"\r\nContent-Transfer-Encoding: 8bit\r\nContent-Transfer-Encoding: base64\r\n\r\nMQ==\r\n--x--\r\n", "bad_multipart"},
		"base64, on a new line": {"multipart/form-data; boundary=x", "--x\r\nContent-Disposition: form-data; name=\"a\"\r\nX: 1\r\n Content-Transfer-Encoding: base64\r\n\r\nMQ==\r\n--x--\r\n", "bad_multipart"},
		"ibm037, for a file":    {"multipart/form-data; boundary=x", "--x\r\nContent-Disposition: form-data; name=\"a\"; filename=\"\"\r\nContent-Type: text/plain; charset=ibm037\r\n\r\n1\r\n--x--\r\n", "encoded_body"},
		"two names in a mail":   {"multipart/mixed; boundary=x", "--x\r\nContent-Disposition: form-data; name=\"id\"; NAME=\"safe\"\r\n\r\n1\r\n--x--\r\n", "bad_multipart"},
		"an old client":         {"multipart/form-data; boundary=x", "--x\r\nContent-Disposition: form-data; name=\"a\"\r\nContent-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n1\r\n--x--\r\n", ""},
		"an empty file":         {"multipart/form-data; boundary=x", "--x\r\nContent-Disposition: form-data; name=\"a\"; filename=\"\"\r\nContent-Type: application/octet-stream\r\n\r\n\r\n--x--\r\n", ""},
		"files in a mail":       {"multipart/mixed; boundary=x", "--x\r\nContent-Disposition: attachment; filename=\"scan.pdf\"\r\n\r\nabc\r\n--x\r\nContent-Disposition: inline\r\n\r\nabc\r\n--x--\r\n", ""},
		"a word before":         {"multipart/form-data; boundary=x", "This is a multi-part message in MIME format.\r\n--x\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--x--\r\n", ""},
		"parts of a mail":       {"multipart/related; boundary=x", "--x\r\nContent-Type: application/json\r\n\r\n{}\r\n--x\r\nContent-Type: image/png\r\n\r\nabc\r\n--x--\r\n", ""},
	} {
		p := Parse(post(c.ct, c.body), limit)
		if (c.flag == "" && len(p.Ambiguities) > 0) || (c.flag != "" && !slices.Contains(p.Ambiguities, c.flag)) {
			t.Errorf("%s: %v", name, p.Ambiguities)
		}
	}
	long := strings.Repeat("long text ", 10_000)
	if p := Parse(post("multipart/form-data; boundary=x", part("text", long+attack)+"--x--\r\n"), limit); len(p.Ambiguities) > 0 || !strings.HasSuffix(find(p, "form", "text")[0], attack) {
		t.Errorf("%v", p.Ambiguities)
	}
}

func gzipped(s string) []byte {
	var b bytes.Buffer
	z := gzip.NewWriter(&b)
	io.WriteString(z, s)
	z.Close()
	return b.Bytes()
}

// Photos can't be compressed further, so they are stored as they are.
func TestCompressedUploadOfAPhoto(t *testing.T) {
	rnd := rand.New(rand.NewPCG(3, 4))
	photo := make([]byte, 60_000)
	for i := range photo {
		photo[i] = byte(rnd.IntN(256))
	}
	r := httptest.NewRequest("POST", "/", bytes.NewReader(gzipped("--xyz\r\nContent-Disposition: form-data; name=\"photo\"; filename=\"a.jpg\"\r\nContent-Type: image/jpeg\r\n\r\n"+string(photo)+
		"\r\n--xyz\r\nContent-Disposition: form-data; name=\"note\"\r\n\r\nour holiday\r\n--xyz--\r\n")))
	r.Header.Set("Content-Type", "multipart/form-data; boundary=xyz")
	r.Header.Set("Content-Encoding", "gzip")
	if p := Parse(r, limit); len(p.Ambiguities) > 0 || len(find(p, "form", "note")) != 1 {
		t.Errorf("%v %d", p.Ambiguities, len(p.Fields))
	}
}

// Fifty times twenty megabytes in one of them.
func TestManyCompressedPiecesAreCheap(t *testing.T) {
	body := bytes.Repeat(gzipped(strings.Repeat("a", 20<<20)), 51)
	for _, ct := range []string{"application/x-www-form-urlencoded", "text/plain"} {
		r := httptest.NewRequest("POST", "/", bytes.NewReader(body))
		r.Header.Set("Content-Type", ct)
		r.Header.Set("Content-Encoding", "gzip")
		began := time.Now()
		if p := Parse(r, limit); !slices.Contains(p.Ambiguities, "oversize") {
			t.Errorf("%v", p.Ambiguities)
		}
		if d := time.Since(began); d > 200*time.Millisecond {
			t.Errorf("%v", d)
		}
	}
}
