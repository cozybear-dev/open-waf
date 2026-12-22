package lab

import (
	"fmt"
	"math/rand/v2"
	"regexp"
	"strings"
)

// WordPress is a blog: people read, search and comment, some have an account,
// and a few write.
var WordPress = &App{Name: "wordpress", Upstream: "http://wordpress", Host: "blog.example", Setup: setupWordPress, Visit: visitWordPress,
	SignIn:  signInBy("/wp-login.php", "loginform", "log", "pwd", "wp-submit"),
	Record:  func(p *Person, n int) *Answer { return p.API("GET", fmt.Sprintf("/wp-json/wp/v2/posts/%d", n), nil) },
	Records: "posts through the API, by number"}

const labPassword = "only-for-the-lab-1"

var reNonce = regexp.MustCompile(`^[0-9a-f]{10}$`)

// wpLogin signs in and returns the key that the editor's scripts send along.
func wpLogin(p *Person, user string) string {
	if n := p.Memo["nonce"]; n != "" {
		return n
	}
	f := p.Open("/wp-login.php").Form("loginform")
	p.Submit(f, map[string]string{"log": user, "pwd": labPassword}, "wp-submit")
	n := strings.TrimSpace(string(p.Do("GET", "/wp-admin/admin-ajax.php?action=rest-nonce", "", nil).Body))
	if !reNonce.MatchString(n) {
		return ""
	}
	p.Memo["nonce"] = n
	return n
}

func wpBlocks(rng *rand.Rand, paragraphs int) string {
	var b strings.Builder
	for range paragraphs {
		switch rng.IntN(8) {
		case 0:
			fmt.Fprintf(&b, "<!-- wp:heading {\"level\":3} -->\n<h3 class=\"wp-block-heading\">%s</h3>\n<!-- /wp:heading -->\n\n", Phrase(rng, 6))
		case 1:
			code := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(Code(rng))
			fmt.Fprintf(&b, "<!-- wp:code -->\n<pre class=\"wp-block-code\"><code>%s</code></pre>\n<!-- /wp:code -->\n\n", code)
		case 2:
			fmt.Fprintf(&b, "<!-- wp:html -->\n<iframe src=\"https://www.youtube.com/embed/x\" onload=\"this.style.height='300px'\"></iframe>\n<script>console.log(\"%s\")</script>\n<!-- /wp:html -->\n\n", Phrase(rng, 3))
		default:
			fmt.Fprintf(&b, "<!-- wp:paragraph -->\n<p>%s <a href=\"%s\">%s</a></p>\n<!-- /wp:paragraph -->\n\n", Prose(rng), Humans()[rng.IntN(1000)].Site, Phrase(rng, 3))
		}
	}
	return b.String()
}

func setupWordPress(p *Person, rng *rand.Rand, people []Human) error {
	if p.Do("GET", "/", "", nil).Status == 302 { // to the installer
		p.Submit(p.Open("/wp-admin/install.php?step=1").Form("weblog_title"), map[string]string{
			"weblog_title": "The Lab's Blog", "user_name": "admin", "admin_password": labPassword, "admin_password2": labPassword, "pw_weak": "on", "admin_email": "admin@blog.example",
		}, "Submit")
	}
	nonce := wpLogin(p, "admin")
	if nonce == "" {
		return fmt.Errorf("wordpress: can't sign in")
	}
	f := p.Open("/wp-admin/options-permalink.php").Form("selection")
	p.Submit(f, map[string]string{"selection": "/%year%/%monthnum%/%postname%/", "permalink_structure": "/%year%/%monthnum%/%postname%/"}, "submit")
	key := []string{"X-WP-Nonce", nonce}
	var cats, tags []any
	for range 6 {
		cats = append(cats, p.API("POST", "/wp-json/wp/v2/categories", map[string]any{"name": Phrase(rng, 2)}, key...).Get("id"))
		tags = append(tags, p.API("POST", "/wp-json/wp/v2/tags", map[string]any{"name": Phrase(rng, 2)}, key...).Get("id"))
	}
	for i := range 40 {
		a := p.API("POST", "/wp-json/wp/v2/posts", map[string]any{"title": Phrase(rng, 7), "content": wpBlocks(rng, 5), "status": "publish",
			"categories": []any{cats[rng.IntN(len(cats))]}, "tags": []any{tags[rng.IntN(len(tags))]}}, key...)
		if a.Status != 201 {
			return fmt.Errorf("wordpress: post %d gives %d: %.200s", i, a.Status, a.Body)
		}
	}
	for i, h := range people {
		role := map[int]string{0: "editor", 1: "author"}[i%8]
		if role == "" {
			role = "subscriber"
		}
		a := p.API("POST", "/wp-json/wp/v2/users", map[string]any{"username": fmt.Sprintf("user%d", i), "email": fmt.Sprintf("u%d.%s", i, h.Email), "password": labPassword, "name": h.Name(), "roles": []string{role}}, key...)
		if a.Status != 201 {
			return fmt.Errorf("wordpress: user %d gives %d: %.200s", i, a.Status, a.Body)
		}
	}
	return nil
}

var rePost = regexp.MustCompile(`^/20\d\d/\d\d/[^/]+/$`)

func visitWordPress(p *Person, n int, rng *rand.Rand) {
	if rng.IntN(6) == 0 {
		p.Return()
	}
	at := p.Open("/")
	for range 1 + rng.IntN(3) {
		post := p.Follow(at, rng, rePost.MatchString)
		if rng.IntN(5) == 0 {
			f := post.Form("commentform")
			site := ""
			if rng.IntN(3) == 0 {
				site = p.Who.Site
			}
			p.Submit(f, map[string]string{"author": p.Who.Name(), "email": p.Who.Email, "url": site, "comment": Remark(rng, false)}, "submit")
		}
	}
	switch rng.IntN(5) {
	case 0:
		p.Submit(at.Form("s"), map[string]string{"s": Phrase(rng, 3)}, "")
		p.Open("/?s=" + strings.ReplaceAll(escape(Phrase(rng, 2)), "%20", "+"))
	case 1:
		p.Follow(at, rng, func(l string) bool { return strings.HasPrefix(l, "/category/") || strings.HasPrefix(l, "/page/") })
		p.Open(fmt.Sprintf("/page/%d/", 1+rng.IntN(4)))
	case 2:
		p.Do("GET", "/feed/", "", nil)
		p.Do("GET", "/wp-json/oembed/1.0/embed?url="+escape("http://blog.example/sample-page/"), "", nil)
	}
	if n < 0 || rng.IntN(3) > 0 {
		return
	}
	nonce := wpLogin(p, fmt.Sprintf("user%d", n))
	if rng.IntN(4) == 0 {
		p.Submit(p.Open("/wp-admin/profile.php").Form("your-profile"), map[string]string{"first_name": p.Who.First, "last_name": p.Who.Last, "nickname": p.Who.User, "url": p.Who.Site, "description": Prose(rng)}, "submit")
	}
	if n%8 > 1 || nonce == "" {
		return
	}
	// An editor or author, with the scripts of the block editor.
	key := []string{"X-WP-Nonce", nonce, "Accept", "application/json, */*;q=0.1"}
	p.Open("/wp-admin/")
	p.Open("/wp-admin/edit.php")
	p.Open("/wp-admin/edit.php?s=" + escape(Phrase(rng, 2)) + "&post_status=all&post_type=post&action=-1&m=0&cat=0&paged=1&action2=-1")
	p.Do("GET", "/wp-admin/post-new.php", "", nil)
	p.API("GET", "/wp-json/wp/v2/types/post?context=edit&_locale=user", nil, key...)
	p.API("GET", "/wp-json/wp/v2/taxonomies?context=edit&per_page=100&type=post&_locale=user", nil, key...)
	p.API("GET", "/wp-json/wp/v2/categories?context=view&per_page=100&orderby=name&order=asc&_fields=id%2Cname%2Cparent&_locale=user", nil, key...)
	id := p.API("POST", "/wp-json/wp/v2/posts?_locale=user", map[string]any{"title": "Auto Draft", "content": "", "status": "draft"}, key...).Get("id")
	if id == nil {
		return
	}
	post := map[string]any{"id": id, "title": Phrase(rng, 7), "content": wpBlocks(rng, 1)}
	p.API("POST", fmt.Sprintf("/wp-json/wp/v2/posts/%v/autosaves?_locale=user", id), post, key...)
	p.Do("POST", "/wp-admin/admin-ajax.php", "application/x-www-form-urlencoded; charset=UTF-8", []byte(fmt.Sprintf("data%%5Bwp-refresh-post-lock%%5D%%5Bpost_id%%5D=%v&data%%5Bwp-refresh-post-lock%%5D%%5Block%%5D=1767600000%%3A%d&interval=10&_nonce=%s&action=heartbeat&screen_id=post&has_focus=%t", id, n+2, nonce, rng.IntN(2) == 0)), "X-Requested-With", "XMLHttpRequest")
	post["content"], post["status"], post["excerpt"] = wpBlocks(rng, 3+rng.IntN(5)), "publish", Phrase(rng, 20)
	if a := p.API("POST", fmt.Sprintf("/wp-json/wp/v2/posts/%v?_locale=user", id), post, key...); a.Status == 200 {
		p.API("GET", "/wp-json/wp/v2/search?search="+escape(Phrase(rng, 2))+"&per_page=20&type=post&_locale=user", nil, key...)
	}
	if n%8 == 0 && rng.IntN(2) == 0 {
		c := p.Open("/wp-admin/edit-comments.php")
		p.Follow(c, rng, func(l string) bool { return strings.Contains(l, "action=editcomment") })
		p.Submit(p.Open("/wp-admin/edit-tags.php?taxonomy=category").Form("addtag"), map[string]string{"tag-name": Phrase(rng, 2), "description": Phrase(rng, 15)}, "submit")
	}
}
