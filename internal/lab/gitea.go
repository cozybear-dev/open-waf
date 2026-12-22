package lab

import (
	"encoding/base64"
	"fmt"
	"math/rand/v2"
	"strings"
)

// Gitea hosts code. File names are part of the address, and people paste code
// into issues.
var Gitea = &App{Name: "gitea", Upstream: "http://gitea:3000", Host: "git.example", Setup: setupGitea, Visit: visitGitea,
	SignIn: signInBy("/user/login", "password", "user_name", "password", ""),
	Record: func(p *Person, n int) *Answer {
		return p.API("GET", fmt.Sprintf("/api/v1/repos/chief/%s/issues/%d", repos[n%len(repos)], n/len(repos)+1), nil)
	},
	Records: "issues through the API, by number"}

var repos = []string{"web-shop", "libparse", "docs", "infra.tools"}

func setupGitea(p *Person, rng *rand.Rand, people []Human) error {
	f := p.Open("/user/sign_up").Form("user_name") // the first one becomes administrator
	p.Submit(f, map[string]string{"user_name": "chief", "email": "chief@git.example", "password": labPassword, "retype": labPassword}, "")
	auth := []string{"Authorization", "Basic " + base64.StdEncoding.EncodeToString([]byte("chief:"+labPassword))}
	if a := p.API("GET", "/api/v1/user", nil, auth...); a.Status != 200 {
		return fmt.Errorf("gitea: can't sign in: %d %.200s", a.Status, a.Body)
	}
	for _, r := range repos {
		if a := p.API("POST", "/api/v1/user/repos", map[string]any{"name": r, "description": Phrase(rng, 8), "auto_init": true, "default_branch": "main"}, auth...); a.Status != 201 {
			return fmt.Errorf("gitea: repository %s: %d %.200s", r, a.Status, a.Body)
		}
		for i := range 12 {
			name := fmt.Sprintf("%s/file%d.go", []string{"cmd", "internal/parse", "docs", "web/static"}[i%4], i)
			p.API("POST", "/api/v1/repos/chief/"+r+"/contents/"+name, map[string]any{"content": base64.StdEncoding.EncodeToString([]byte(Code(rng))), "message": Phrase(rng, 6)}, auth...)
		}
		for range 8 {
			p.API("POST", "/api/v1/repos/chief/"+r+"/issues", map[string]any{"title": Phrase(rng, 8), "body": Remark(rng, true)}, auth...)
		}
		for _, l := range []string{"bug", "help wanted"} {
			p.API("POST", "/api/v1/repos/chief/"+r+"/labels", map[string]any{"name": l, "color": "#cc0000"}, auth...)
		}
	}
	for i, h := range people {
		a := p.API("POST", "/api/v1/admin/users", map[string]any{"username": fmt.Sprintf("user%d", i), "email": fmt.Sprintf("u%d.%s", i, h.Email), "password": labPassword, "full_name": h.Name(), "must_change_password": false}, auth...)
		if a.Status != 201 {
			return fmt.Errorf("gitea: user %d: %d %.200s", i, a.Status, a.Body)
		}
		if i%6 == 0 {
			for _, r := range repos {
				p.API("PUT", fmt.Sprintf("/api/v1/repos/chief/%s/collaborators/user%d", r, i), map[string]any{"permission": "write"}, auth...)
			}
		}
	}
	return nil
}

func visitGitea(p *Person, n int, rng *rand.Rand) {
	if rng.IntN(6) == 0 {
		p.Return()
	}
	if n >= 0 && n%2 == 0 && p.Memo["in"] == "" {
		p.Submit(p.Open("/user/login").Form("password"), map[string]string{"user_name": fmt.Sprintf("user%d", n), "password": labPassword, "remember": "on"}, "")
		p.Memo["in"] = "yes"
	}
	p.Open("/explore/repos")
	if rng.IntN(4) == 0 {
		p.Open("/explore/repos?q=" + escape(Phrase(rng, 2)) + "&topic=false&language=&sort=recentupdate")
	}
	repo := "/chief/" + repos[rng.IntN(len(repos))]
	at := p.Open(repo)
	for range 1 + rng.IntN(3) {
		at = p.Follow(at, rng, func(l string) bool { return strings.HasPrefix(l, repo+"/src/") })
	}
	switch rng.IntN(4) {
	case 0:
		c := p.Open(repo + "/commits/branch/main")
		p.Follow(c, rng, func(l string) bool { return strings.HasPrefix(l, repo+"/commit/") })
	case 1:
		p.Do("GET", strings.Replace(p.absolute("").Path, "/src/", "/raw/", 1), "", nil)
	case 2:
		p.Open(repo + "/search?q=" + escape(Phrase(rng, 1)))
	}
	list := p.Open(repo + "/issues")
	if rng.IntN(2) == 0 {
		list = p.Open(repo + "/issues?q=" + escape(Phrase(rng, 2)) + "&type=all&sort=recentupdate&state=open&labels=0&milestone=0&project=0&assignee=0&poster=0")
	}
	issue := p.Follow(list, rng, func(l string) bool {
		_, rest, ok := strings.Cut(l, repo+"/issues/")
		return ok && rest != "new" && !strings.Contains(rest, "/")
	})
	if n < 0 || n%2 != 0 {
		return
	}
	switch rng.IntN(4) {
	case 0:
		f := p.Open(repo + "/issues/new").Form("new-issue")
		text := Remark(rng, true)
		p.Do("POST", repo+"/markup", "application/x-www-form-urlencoded;charset=UTF-8", []byte("mode=comment&context="+escape(repo)+"&text="+escape(text)+"&wiki=false"), "X-Csrf-Token", p.Cookie("_csrf"))
		p.Submit(f, map[string]string{"title": Phrase(rng, 9), "content": text}, "")
	case 1:
		if f := issue.Form("comment-form"); f != nil {
			p.Submit(f, map[string]string{"content": Remark(rng, true)}, "")
		}
	case 2:
		p.Submit(p.Open("/user/settings").Form("full_name"), map[string]string{"full_name": p.Who.Name(), "website": p.Who.Site, "location": p.Who.City, "description": Phrase(rng, 12)}, "")
	case 3:
		if n%6 != 0 {
			return
		}
		f := p.Open(repo + "/_edit/main/cmd/file0.go").Form("tree_path")
		p.Submit(f, map[string]string{"content": Code(rng), "commit_summary": Phrase(rng, 6), "commit_message": Prose(rng), "commit_choice": "direct"}, "")
	}
}
