package lab

import (
	"math/rand/v2"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const page = `<html><head><link rel="stylesheet" href="/a.css?v=3"><script src="/b.js"></script></head><body>
<a href="?page=2&amp;sort=up">more</a><a name="x">no link</a><img src="data:image/png;base64,AA"><img src="c.png">
<form id="comment" action="/comment" method="post"><input type="hidden" name="nonce" value="ab&quot;c">
<input name="author"><textarea name="text">
old
text</textarea><input type="checkbox" name="mail" checked><input type="checkbox" name="news" value="yes">
<input type="radio" name="size" value="s" checked><input type="radio" name="size" value="m">
<select name="lang"><option value="en">English</option><option selected>Dutch</option></select>
<input type="file" name="photo"><input name="no" disabled><button name="act" value="save">Save</button><input type="submit" name="act2" value="Drop"></form>
<input form="comment" name="outside" value="1">`

func TestPagesAreReadLikeABrowserDoes(t *testing.T) {
	p := ParsePage([]byte(page))
	if !slices.Equal(p.Links, []string{"?page=2&sort=up"}) || !slices.Equal(p.Assets, []string{"/a.css?v=3", "/b.js", "c.png"}) {
		t.Errorf("links %q, assets %q", p.Links, p.Assets)
	}
	f := p.Form("comment")
	if f == nil || f.Method != "POST" || p.Form("author") != f || p.Form("nothing") != nil {
		t.Fatalf("form %+v", f)
	}
	got := f.Fill(map[string]string{"author": "Zoë", "text": "a\nb", "size": "m", "news": "yes"}, "act").Encode()
	want := "act=save&author=Zo%C3%AB&lang=Dutch&mail=on&news=yes&nonce=ab%22c&outside=1&size=m&text=a%0D%0Ab"
	if got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
	if got := f.Fill(nil, "").Get("text"); got != "old\r\ntext" {
		t.Errorf("kept %q", got)
	}
}

func TestHeldBackRequestsAreNeverLearned(t *testing.T) {
	s := &Site{}
	for i := range 500 {
		s.Requests = append(s.Requests, Recorded{Method: "GET", URL: "/p?id=" + strings.Repeat("1", i%200)})
	}
	learn, back := s.split(0.3, rand.New(rand.NewPCG(1, 2)))
	seen := map[string]bool{}
	for _, r := range learn {
		seen[r.key()] = true
	}
	for _, r := range back {
		if seen[r.key()] {
			t.Errorf("%s is in both, or held back twice", r.URL)
		}
		seen[r.key()] = true
	}
	if len(seen) != 200 || len(back) < 40 || len(back) > 80 {
		t.Errorf("%d different ones, %d held back", len(seen), len(back))
	}
}

func TestInject(t *testing.T) {
	const bad = `1' or "1"='1`
	for _, c := range []struct{ target, ct, body, loc, name, wantTarget, wantBody string }{
		{"/a?x=1&y=2", "", "", "query", "y", "/a?x=1&y=1%27+or+%221%22%3D%271", ""},
		{"/a?x=1", "application/x-www-form-urlencoded; charset=UTF-8", "b=1&a=2", "form", "a", "/a?x=1", "b=1&a=1%27+or+%221%22%3D%271"},
		{"/a", "application/json", `{"items":[{"id":7,"n":12345678901234567890}]}`, "json", "items[].id", "/a", `{"items":[{"id":"1' or \"1\"='1","n":12345678901234567890}]}`},
	} {
		target, body, ok := inject(c.target, c.ct, c.body, c.loc, c.name, bad)
		if !ok || target != c.wantTarget || body != c.wantBody {
			t.Errorf("%s %s: %t %s %s", c.loc, c.name, ok, target, body)
		}
	}
	if _, _, ok := inject("/a?x=1", "", "", "query", "z", bad); ok {
		t.Error("found a field that isn't there")
	}
}

func TestReport(t *testing.T) {
	dir := t.TempDir()
	put := func(name, text string) {
		os.MkdirAll(filepath.Join(dir, filepath.Dir(name)), 0o700)
		os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600)
	}
	put("apps/a.json", `{"app":"blog","requests":12345,"learning":{"sent":10000,"refused":2},"after":{"sent":2345},"people":50,"hit":0,"attacks":{"short text":{"sent":10,"refused":9,"classic":8}},"persistent":[{"sent":200,"through":3,"stopped":8},{"sent":200,"through":190,"stopped":0}]}`)
	put("traffic/x.json", `{"site":"x","learning":{"sent":100},"known":{"sent":10},"new":{"sent":20,"refused":1,"classic":2},"attacks":{"no rule":{"sent":4,"refused":0,"classic":4}}}`)
	put("traffic/y.json", `{"site":"y","error":"broken"}`)
	put("tools/s1.json", `[{"tool":"sqlmap","via":"straight","target":"Shop","way":"ordinary","hole_found":true,"rows_stolen":21}]`)
	put("tools/s2.json", `[{"tool":"sqlmap","via":"openwaf","target":"Shop","way":"ordinary"}]`)
	put("seeds.jsonl", `{"Seed":1,"Refused":0,"Sent":500,"Attacks":150,"Stopped":148}`+"\n")
	b, err := Report(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"| Blog | 12,345 | 2 of 10,000 (0.02%) | 0 of 2,345 | 0 of 50 |", "| Short text | 9 of 10 (90%) | 8 of 10 (80%) |",
		"1 of 2 were blocked altogether", "real websites", "1 websites could not be tried", "| Afterwards, never seen before | 1 of 20 (5%) | 2 of 20 (10%) |",
		"| sqlmap | Shop | found the hole, stole 21 records | found nothing |", "148 of 150 (99%)", "In 1 of 1 runs",
	} {
		if !strings.Contains(string(b), want) {
			t.Errorf("no %q in\n%s", want, b)
		}
	}
	put("apps/b.json", "{")
	if _, err := Report(dir); err == nil {
		t.Error("a damaged result went unnoticed")
	}
}

func TestTheAppsOwnRefusalsDoNotCount(t *testing.T) {
	h := func(v string) http.Header { return http.Header{"Cache-Control": {v}} }
	ours := &Answer{Status: 403, Header: h("no-store"), Body: []byte("Request blocked.\nReference: OW-ABVSUNWJZO7ADO4S")}
	if !ours.Refused() || ours.Ref() != "OW-ABVSUNWJZO7ADO4S" {
		t.Error("openwaf's refusal isn't recognised")
	}
	for name, a := range map[string]*Answer{
		"the app says no":            {Status: 403, Header: h("no-store"), Body: []byte("Forbidden")},
		"a page quoting a reference": {Status: 200, Header: h("no-store"), Body: ours.Body},
		"the same in a 403":          {Status: 403, Header: h("private"), Body: ours.Body},
	} {
		if a.Refused() {
			t.Errorf("%s counts as openwaf's", name)
		}
	}
}
