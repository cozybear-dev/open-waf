package lab

import (
	"fmt"
	"math/rand/v2"
	"net/url"
	"strings"
)

// MediaWiki is a wiki. Nearly everything people send is free text, and page
// names are part of the address.
var MediaWiki = &App{Name: "mediawiki", Upstream: "http://mediawiki", Host: "wiki.example", Setup: setupMediaWiki, Visit: visitMediaWiki,
	SignIn:  signInBy("/index.php?title=Special:UserLogin", "wpName", "wpName", "wpPassword", "wploginattempt"),
	Record:  func(p *Person, n int) *Answer { return p.Do("GET", fmt.Sprintf("/index.php?oldid=%d", n), "", nil) },
	Records: "old versions of pages, by number"}

func escape(s string) string { return strings.ReplaceAll(url.QueryEscape(s), "+", "%20") }

func wikitext(rng *rand.Rand) string {
	var b strings.Builder
	fmt.Fprintf(&b, "'''%s''' %s<ref>{{cite web|url=%s|title=%s}}</ref>\n\n", Phrase(rng, 3), Prose(rng), Humans()[rng.IntN(1000)].Site, Phrase(rng, 4))
	for range 1 + rng.IntN(3) {
		fmt.Fprintf(&b, "== %s ==\n%s See [[%s|%s]] and [[Page %d]].\n\n", Phrase(rng, 4), Prose(rng), wikiTitle(rng), Phrase(rng, 2), rng.IntN(40))
		switch rng.IntN(5) {
		case 0:
			fmt.Fprintf(&b, "<syntaxhighlight lang=\"go\">\n%s\n</syntaxhighlight>\n\n", Code(rng))
		case 1:
			fmt.Fprintf(&b, "{| class=\"wikitable\"\n! %s !! %s\n|-\n| 12 || style=\"color:red\" | 50%%\n|}\n\n", Phrase(rng, 2), Phrase(rng, 2))
		case 2:
			fmt.Fprintf(&b, "<!-- %s -->\n* %s\n* <nowiki>[[x]]</nowiki>\n\n", Phrase(rng, 4), Phrase(rng, 8))
		}
	}
	return b.String() + "[[Category:" + Phrase(rng, 2) + "]]"
}

// wikiTitle is a name a page may have.
func wikiTitle(rng *rand.Rand) string {
	return strings.TrimSpace(strings.Map(func(r rune) rune {
		if strings.ContainsRune("#<>[]|{}_\n:/.", r) {
			return -1
		}
		return r
	}, Phrase(rng, 3)))
}

func setupMediaWiki(p *Person, rng *rand.Rand, people []Human) error {
	token := func(kind string) string {
		s, _ := p.Do("GET", "/api.php?action=query&meta=tokens&format=json&type="+kind, "", nil).Get("query", "tokens", kind+"token").(string)
		return s
	}
	post := func(v url.Values) *Answer {
		v.Set("format", "json")
		return p.Do("POST", "/api.php", "application/x-www-form-urlencoded", []byte(v.Encode()))
	}
	post(url.Values{"action": {"clientlogin"}, "username": {"Admin"}, "password": {labPassword}, "loginreturnurl": {"http://wiki.example/"}, "logintoken": {token("login")}})
	csrf := token("csrf")
	for i := range 40 {
		a := post(url.Values{"action": {"edit"}, "title": {fmt.Sprintf("Page %d", i)}, "text": {wikitext(rng)}, "token": {csrf}})
		if a.Get("edit", "result") != "Success" {
			return fmt.Errorf("mediawiki: page %d: %.300s", i, a.Body)
		}
	}
	for i := range people {
		v := url.Values{"action": {"createaccount"}, "username": {fmt.Sprintf("User%d", i)}, "password": {labPassword}, "retype": {labPassword}, "createreturnurl": {"http://wiki.example/"}, "createtoken": {token("createaccount")}}
		if a := post(v); a.Get("createaccount", "status") != "PASS" {
			return fmt.Errorf("mediawiki: user %d: %.300s", i, a.Body)
		}
	}
	return nil
}

func visitMediaWiki(p *Person, n int, rng *rand.Rand) {
	if rng.IntN(6) == 0 {
		p.Return()
	}
	at := p.Open("/index.php?title=Main_Page")
	content := func(l string) bool {
		return strings.HasPrefix(l, "/index.php/") && !strings.Contains(l, "Special:") || strings.HasPrefix(l, "/index.php?title=Page")
	}
	title := fmt.Sprintf("Page %d", rng.IntN(40))
	at = p.Open("/index.php/" + strings.ReplaceAll(title, " ", "_"))
	for range rng.IntN(3) {
		at = p.Follow(at, rng, content)
	}
	switch rng.IntN(5) {
	case 0: // the search box suggests while you type
		q := Phrase(rng, 3)
		for i := 1; i <= len([]rune(q)); i += 3 {
			p.Do("GET", "/api.php?action=opensearch&format=json&formatversion=2&search="+escape(string([]rune(q)[:i]))+"&namespace=0&limit=10", "", nil, "Accept", "application/json")
		}
		p.Open("/index.php?search=" + strings.ReplaceAll(escape(q), "%20", "+") + "&title=Special%3ASearch&go=Go")
		p.Open("/index.php?search=" + strings.ReplaceAll(escape(Phrase(rng, 2)), "%20", "+") + "&title=Special%3ASearch&profile=advanced&fulltext=1&ns0=1&ns4=1")
	case 1:
		h := p.Open("/index.php?title=" + strings.ReplaceAll(title, " ", "_") + "&action=history")
		p.Follow(h, rng, func(l string) bool { return strings.Contains(l, "diff=") || strings.Contains(l, "oldid=") })
	case 2:
		p.Open("/index.php/Special:RecentChanges")
		p.Open("/index.php/Special:Random")
	}
	if n < 0 && rng.IntN(4) > 0 || rng.IntN(3) > 0 {
		return
	}
	if n >= 0 && n%2 == 0 && p.Memo["in"] == "" { // half of the regulars have an account
		f := p.Open("/index.php?title=Special:UserLogin&returnto=" + escape(strings.ReplaceAll(title, " ", "_"))).Form("wpName")
		if in := p.Submit(f, map[string]string{"wpName": fmt.Sprintf("User%d", n), "wpPassword": labPassword, "wpRemember": "1"}, "wploginattempt"); in.Form("wpPassword") == nil && in.Answer.Status == 200 {
			p.Memo["in"] = "yes"
		}
	}
	target := strings.ReplaceAll(title, " ", "_")
	switch rng.IntN(4) {
	case 0:
		target = "Talk:" + target
	case 1:
		if t := wikiTitle(rng); t != "" {
			target = t
		}
	}
	f := p.Open("/index.php?title=" + escape(target) + "&action=edit").Form("editform")
	if f == nil {
		return
	}
	text := wikitext(rng)
	for _, i := range f.Fields {
		if i.Name == "wpTextbox1" && i.Value != "" && len(i.Value) < 8000 {
			text = i.Value + "\n\n" + Remark(rng, true) + " --~~~~"
		}
	}
	typed := map[string]string{"wpTextbox1": text, "wpSummary": Phrase(rng, 8)}
	if rng.IntN(3) == 0 {
		f = p.Submit(f, typed, "wpPreview").Form("editform")
	}
	p.Submit(f, typed, "wpSave")
	if n >= 0 && n%2 == 0 && rng.IntN(5) == 0 {
		p.Open("/index.php?title=Special:Preferences")
		p.Open("/index.php/Special:Contributions/User" + fmt.Sprint(n))
	}
}
