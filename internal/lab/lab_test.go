package lab

import (
	"math/rand/v2"
	"net/http"
	"slices"
	"strings"
	"testing"

	"openwaf/internal/backstop"
	"openwaf/internal/proxy"
	"openwaf/internal/request"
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

func TestRememberedVerdictsAreTheSame(t *testing.T) {
	fresh := attackRules()
	m := &remembering{Checker: proxy.Checker(fresh), seen: map[string]backstop.Result{}}
	none := func(int) bool { return false }
	for _, target := range []string{"/a?x=1", "/a?x=1'%20or%201=1--", "/a?x=%3Cscript%3Ealert(1)%3C/script%3E"} {
		r, _ := http.NewRequest("GET", "http://x"+target, nil)
		in := request.Parse(r, 1<<20)
		want := fresh.Check(r, in, "192.0.2.1", none)
		for range 2 {
			if got := m.Check(r, in, "192.0.2.2", none); !slices.Equal(got.Rules, want.Rules) || got.Points != want.Points {
				t.Errorf("%s: %v, want %v", target, got, want)
			}
		}
		if len(want.Rules) == 0 {
			continue
		}
		skip := func(id int) bool { return id == want.Rules[0] }
		if got := m.Check(r, in, "192.0.2.2", skip); slices.Contains(got.Rules, want.Rules[0]) {
			t.Errorf("%s: remembers rule %d, which no longer counts here", target, want.Rules[0])
		}
		if got := m.Check(r, in, "192.0.2.2", none); !slices.Equal(got.Rules, want.Rules) {
			t.Errorf("%s: forgot %v", target, want.Rules)
		}
	}
}
