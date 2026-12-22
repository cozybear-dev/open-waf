package decoy

import (
	"bytes"
	"io"
	"math/rand/v2"
	"strings"
	"testing"
	"testing/iotest"
	"time"
)

var day0 = time.Date(2026, 5, 4, 23, 50, 0, 0, time.UTC)

const ann, bob = "a_00000000000000a1", "a_ffffffffffffff02"

func TestALinkCountsForWhoeverGotItOnly(t *testing.T) {
	tr := NewTraps([]byte("key"))
	at := tr.Link("comment", ann, day0)
	if !strings.HasPrefix(at, tr.Folder()+"/") || at == tr.Link("comment", bob, day0) || at == tr.Link("link", ann, day0) {
		t.Fatalf("%s", at)
	}
	for _, c := range []struct {
		path, addr string
		later      time.Duration
		want       string
	}{
		{at, ann, 0, "comment"}, {at + "/", ann, time.Hour, "comment"}, {strings.ToUpper(at), ann, 0, "comment"}, {tr.Link("link", ann, day0), ann, 0, "link"},
		{at, bob, 0, ""}, {at, ann, 50 * time.Hour, ""}, {at + "x", ann, 0, ""}, {at + "/index.php", ann, 0, "comment"}, {tr.Folder(), ann, 0, ""}, {"/", ann, 0, ""},
	} {
		if got := tr.Kind(c.path, day0.Add(c.later), c.addr); got != c.want {
			t.Errorf("%s by %s after %v: %q, want %q", c.path, c.addr, c.later, got, c.want)
		}
	}
	if NewTraps([]byte("other")).Folder() == tr.Folder() {
		t.Error("every installation has the same folder")
	}
}

func TestASecretTellsWhoGotIt(t *testing.T) {
	tr := NewTraps([]byte("key"))
	s := tr.Secret(ann)
	if len(s) != 32 || s == tr.Secret(bob) || s != tr.Secret(ann) || strings.Contains(s, "a1a1") {
		t.Fatal(s)
	}
	for _, who := range []string{ann, bob} {
		if got, ok := tr.Owner(tr.Secret(who)); !ok || got != who {
			t.Errorf("%s: %q %t", who, got, ok)
		}
	}
	for _, v := range []string{"", s[1:], s + "0", "0" + s[1:], strings.Repeat("0", 32), "d41d8cd98f00b204e9800998ecf8427e", strings.Repeat("g", 32), NewTraps([]byte("other")).Secret(ann)} {
		if _, ok := tr.Owner(v); ok && v != s {
			t.Errorf("%q passes for one of ours", v)
		}
	}
}

func TestFakeFiles(t *testing.T) {
	tr := NewTraps([]byte("key"))
	for path, want := range map[string]string{
		"/.env": "PASSWORD=", "/.env.production": "PASSWORD=", "/.git/config": "[remote", "/.vscode/sftp.json": `"password"`, "/config.php.bak": "<?php", "/wp-config.php.bak": "<?php", "/backup.sql": "INSERT INTO",
	} {
		kind, body, ok := tr.File(path, "shop.example:8080", tr.Secret(ann))
		if !ok || !strings.Contains(body, want) || !strings.Contains(body, tr.Secret(ann)) || !strings.Contains(body, "shop.example") || strings.Contains(kind, "html") {
			t.Errorf("%s: %t %s %q", path, ok, kind, body)
		}
	}
	for _, path := range []string{"/wp-login.php", "/server-status", "/.ssh/id_rsa", "/.aws/credentials", "/backup.zip"} {
		if _, _, ok := tr.File(path, "shop.example", "x"); ok {
			t.Errorf("%s: something is made up", path)
		}
	}
	if _, body, _ := tr.File("/.env", "a\"<x>\nb", "x"); strings.ContainsAny(body, "<>\"") {
		t.Errorf("the host is taken as it is: %q", body)
	}
}

const comment, block = "<!-- C -->", "<div hidden>B</div>"

func plant(t *testing.T, page string, r func(io.Reader) io.Reader) string {
	t.Helper()
	b, err := io.ReadAll(Plant(r(strings.NewReader(page)), comment, block))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func whole(r io.Reader) io.Reader { return r }

func TestPlanting(t *testing.T) {
	big := strings.Repeat("<p>Zoë &amp; co</p>\r\n", 3000)
	for name, c := range map[string][2]string{
		"ordinary":            {"<!DOCTYPE html>\n<html><body><p>x</p></body></html>", "<!DOCTYPE html>" + comment + "\n<html><body><p>x</p>" + block + "</body></html>"},
		"in a script":         {"<!doctype html><body><script>var a='</body>';</script></BODY >", "<!doctype html>" + comment + "<body><script>var a='</body>';</script>" + block + "</BODY >"},
		"in a comment":        {"<!doctype html><!-- </body> --><p>", "<!doctype html>" + comment + "<!-- </body> --><p>"},
		"without an end":      {"<!doctype html><title>x</title>text", "<!doctype html>" + comment + "<title>x</title>text"},
		"space first":         {" \n<!doctype html><body></body>", " \n<!doctype html>" + comment + "<body>" + block + "</body>"},
		"a part of a page":    {"<div>part</div></body>", "<div>part</div></body>"},
		"not quite HTML":      {`{"a":"</body>"}`, `{"a":"</body>"}`},
		"nothing":             {"", ""},
		"cut off":             {"<!doctype html><p class=\"a", "<!doctype html>" + comment + "<p class=\"a"},
		"odd bytes":           {"<!doctype html>\x00\xff<b\x00>\r\n</body>", "<!doctype html>" + comment + "\x00\xff<b\x00>\r\n" + block + "</body>"},
		"large":               {"<!doctype html><body>" + big + "</body>", "<!doctype html>" + comment + "<body>" + big + block + "</body>"},
		"Next takes the page": {`<!doctype html><body><script id="__NEXT_DATA__">{}</script></body>`, `<!doctype html>` + comment + `<body><script id="__NEXT_DATA__">{}</script></body>`},
		"React streams":       {`<!doctype html><body><script>self.__next_f.push(1)</script></body>`, `<!doctype html>` + comment + `<body><script>self.__next_f.push(1)</script></body>`},
	} {
		if got := plant(t, c[0], whole); got != c[1] {
			t.Errorf("%s: %.300q", name, got)
		}
		if got := plant(t, c[0], iotest.OneByteReader); len(c[0]) < 10_000 && got != c[1] {
			t.Errorf("%s, byte by byte: %.300q", name, got)
		}
	}
	huge := "<!doctype html><body><script>" + strings.Repeat("x", 3<<20) + "</script></body>"
	if got := plant(t, huge, whole); strings.ReplaceAll(strings.ReplaceAll(got, comment, ""), block, "") != huge {
		t.Error("a page with a huge script is damaged")
	}
}

// Whatever a page is like, only our two pieces are added.
func TestPlantingChangesNothingElse(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	parts := []string{"<!doctype html>", "<html>", "<body>", "</body>", "<script>", "</script>", "<!--", "-->", "<p a='", "'>", "\"", "<", ">", "&amp;", "text ", "\x00", "\xff", "\r\n", "<textarea>", "</textarea>", "<svg>", "<![CDATA[", "]]>", "<?php", "</", "<title>", "=", "/"}
	for range 4000 {
		var b strings.Builder
		if rng.IntN(3) > 0 {
			b.WriteString(parts[0])
		}
		for range rng.IntN(25) {
			b.WriteString(parts[rng.IntN(len(parts))])
		}
		got := plant(t, b.String(), whole)
		if strings.Replace(strings.Replace(got, comment, "", 1), block, "", 1) != b.String() {
			t.Fatalf("%q became %q", b.String(), got)
		}
	}
}

// A page that is sent in pieces has to arrive in pieces.
func TestPlantingDoesNotHoldAPageBack(t *testing.T) {
	pr, pw := io.Pipe()
	out := Plant(pr, comment, block)
	go pw.Write([]byte("<!doctype html><body><h1>Hello</h1><p>first"))
	buf, got := make([]byte, 4096), []byte{}
	done := make(chan struct{})
	go func() {
		for !bytes.Contains(got, []byte("Hello</h1>")) {
			n, err := out.Read(buf)
			if got = append(got, buf[:n]...); err != nil {
				break
			}
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("the start of the page is held back")
	}
	pw.Close()
}

func TestAnErrorIsPassedOn(t *testing.T) {
	b, err := io.ReadAll(Plant(io.MultiReader(strings.NewReader("<!doctype html><p>half"), iotest.ErrReader(io.ErrUnexpectedEOF)), comment, block))
	if err != io.ErrUnexpectedEOF || string(b) != "<!doctype html>"+comment+"<p>half" {
		t.Errorf("%v %q", err, b)
	}
}

func TestKeepOut(t *testing.T) {
	for in, want := range map[string]string{
		"":                               "\nUser-agent: *\nDisallow: /x/\n",
		"User-agent: *\nDisallow: /cart": "User-agent: *\nDisallow: /x/\nDisallow: /cart\n",
		"# hi\nUser-agent: a\nUser-agent: b # both\n\nAllow: /\n\nUser-agent: *\nDisallow:\nSitemap: /s": "# hi\nUser-agent: a\nUser-agent: b # both\n\nDisallow: /x/\nAllow: /\n\nUser-agent: *\nDisallow: /x/\nDisallow:\nSitemap: /s\n",
		"user-agent:a\r\ndisallow: /b\r\n": "user-agent:a\r\nDisallow: /x/\ndisallow: /b\r\n\nUser-agent: *\nDisallow: /x/\n",
		"User-agent: *":                    "User-agent: *\nDisallow: /x/\n",
	} {
		if got := KeepOut(in, "/x"); got != want {
			t.Errorf("%q\n got %q\nwant %q", in, got, want)
		}
	}
}

// pieces hands out what it is given one by one, and says when it has to wait.
type pieces struct {
	left   []string
	waited int
}

func (p *pieces) Read(b []byte) (int, error) {
	if len(p.left) == 0 {
		return 0, io.EOF
	}
	n := copy(b, p.left[0])
	p.left = p.left[1:]
	return n, nil
}

func TestTextIsNotHeldBack(t *testing.T) {
	src := &pieces{left: []string{"<!doctype html><body><pre>", "one\n", "two, and more\n", "a & b\n", "three</pre>", "</bo", "dy>"}}
	r, b := Plant(src, "<!--c-->", "<a>"), make([]byte, 4096)
	got := ""
	for i, want := range []string{"<!doctype html><!--c--><body><pre>", "one\n", "two, and more\n", "a & b\n", "three</pre>"} {
		n, err := r.Read(b)
		if string(b[:n]) != want || err != nil {
			t.Errorf("piece %d: %q %v", i, b[:n], err)
		}
		got += string(b[:n])
	}
	rest, _ := io.ReadAll(r)
	if string(rest) != "<a></body>" {
		t.Errorf("%q", rest)
	}
}

func TestCommentBeforeTheDoctype(t *testing.T) {
	for in, want := range map[string]string{
		"<!--\n (c) us -->\n\n<!doctype html>\n<body></body>": "<!--\n (c) us -->\n\n<!doctype html><!--c-->\n<body><a></body>",
		"<!-- a part --><p>x</p></body>":                      "<!-- a part --><p>x</p></body>",
	} {
		if b, err := io.ReadAll(Plant(strings.NewReader(in), "<!--c-->", "<a>")); string(b) != want || err != nil {
			t.Errorf("%q %v", b, err)
		}
	}
}
