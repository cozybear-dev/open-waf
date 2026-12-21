package mapper

import (
	"context"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"

	"golang.org/x/net/html"

	"openwaf/internal/request"
)

const (
	defaultPages = 200
	alikePages   = 3 // pages of the same shape to look at
	maxPageBytes = 2 << 20
	maxScripts   = 50
	maxFound     = 5000
	between      = 200 * time.Millisecond
)

type Options struct {
	Upstream *url.URL
	Host     string      // the public hostname, if the app cares
	Header   http.Header // such as a test login
	OpenAPI  string      // a file
	MaxPages int
	NoWait   bool // don't pause between requests
}

// harmful matches links that may change something, even with GET.
var harmful = regexp.MustCompile(`(?i)(log|sign)[-_ ]?(out|off)|delete|remove|destroy|unsubscribe|cancel|deactivate|disable|revoke|reset|clear|empty|purge|drop|` +
	`(^|[/?=&_.-])(re)?(start|stop|boot|run|execute|exec|trigger|send|refund|pay|buy|purchase|checkout|transfer|withdraw|ban|block|suspend|close|kill|` +
	`shutdown|terminate|approve|reject|accept|confirm|publish|unpublish|archive|restore|toggle|enable|activate|install|uninstall|upgrade|downgrade|` +
	`rollback|flush|wipe|erase|vote|like|follow|unfollow|subscribe|impersonate|import|sync|rebuild|reindex)([/?=&_.-]|$)`)

type crawler struct {
	Options
	client *http.Client
	res    *Result
	asked  int
	queue  []string
	queued map[string]bool
	alike  map[string]int
	script []string
}

// Map looks at an app from the outside: its pages, forms and scripts, and its
// OpenAPI file if there is one. It only ever sends GET requests.
func Map(ctx context.Context, o Options) (*Result, error) {
	if o.MaxPages == 0 {
		o.MaxPages = defaultPages
	}
	c := &crawler{Options: o, res: &Result{At: time.Now().UTC()}, queued: map[string]bool{}, alike: map[string]int{},
		client: &http.Client{Timeout: 15 * time.Second,
			Transport:     &http.Transport{Proxy: nil}, // a test login must not pass through anyone else
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	if o.OpenAPI != "" {
		if err := c.res.openAPI(o.OpenAPI); err != nil {
			return nil, fmt.Errorf("%s: %w", o.OpenAPI, err)
		}
	}
	home := strings.TrimSuffix(o.Upstream.Path, "/") + "/"
	if _, _, err := c.get(ctx, home); err != nil {
		return nil, fmt.Errorf("the app can't be reached: %w", err)
	}
	c.add(home)
	c.siteMaps(ctx)
	for len(c.queue) > 0 && c.asked < o.MaxPages && ctx.Err() == nil {
		at := c.queue[0]
		c.queue = c.queue[1:]
		c.asked++
		c.visit(ctx, at)
	}
	for _, s := range c.script {
		if _, body, err := c.get(ctx, s); err == nil {
			c.readScript(string(body))
		}
	}
	slices.Sort(c.res.Routes)
	return c.res, ctx.Err()
}

func (c *crawler) get(ctx context.Context, at string) (*http.Response, []byte, error) {
	if !c.NoWait {
		time.Sleep(between)
	}
	u, err := c.Upstream.Parse(at)
	if err != nil || u.Host != c.Upstream.Host {
		return nil, nil, errors.New("not a page of this app")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, nil, err
	}
	for k, v := range c.Header {
		req.Header[k] = v
	}
	req.Header.Set("User-Agent", "openwaf-map")
	if c.Host != "" {
		req.Host = c.Host
	}
	res, err := c.client.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, maxPageBytes))
	return res, body, err
}

// local turns a link into a path of this app, or "" if it leads elsewhere.
func (c *crawler) local(base, link string) string {
	b, err := url.Parse(base)
	if err != nil {
		return ""
	}
	u, err := b.Parse(strings.TrimSpace(link))
	if err != nil || (u.Scheme != "" && u.Scheme != "http" && u.Scheme != "https") {
		return ""
	}
	if u.Host != "" && u.Host != c.Upstream.Host && !strings.EqualFold(u.Host, c.Host) {
		return ""
	}
	u.Scheme, u.Host, u.User, u.Fragment = "", "", nil, ""
	if u.Path == "" {
		u.Path = "/"
	}
	return u.String()
}

func (c *crawler) add(at string) {
	if at == "" || c.queued[at] || harmful.MatchString(at) || len(c.queue) > 10*c.MaxPages {
		return
	}
	u, err := url.Parse(at)
	if err != nil {
		return
	}
	if ext := strings.ToLower(path.Ext(u.Path)); ext != "" && !slices.Contains([]string{".html", ".htm", ".php", ".asp", ".aspx", ".jsp", ".do", ".cgi"}, ext) {
		return
	}
	c.queued[at] = true
	var names []string
	for k := range u.Query() {
		names = append(names, k)
		c.found("GET", u.Path, "query", k, "link")
	}
	slices.Sort(names)
	shape := request.RouteShape(u.Path) + "?" + strings.Join(names, "&")
	if c.alike[shape]++; c.alike[shape] <= alikePages {
		c.queue = append(c.queue, at)
	}
}

func (c *crawler) found(method, at, loc, name, source string) {
	if name == "" || len(c.res.Fields) >= maxFound {
		return
	}
	f := Field{Route: method + " " + request.RouteShape(at), Name: loc + ":" + request.KeyShape(name), Source: source}
	if !slices.ContainsFunc(c.res.Fields, func(x Field) bool { return x.Route == f.Route && x.Name == f.Name }) {
		c.res.Fields = append(c.res.Fields, f)
	}
}

func (c *crawler) siteMaps(ctx context.Context) {
	maps := []string{"/sitemap.xml"}
	if res, body, err := c.get(ctx, "/robots.txt"); err == nil && res.StatusCode == 200 {
		for line := range strings.Lines(string(body)) {
			if k, v, ok := strings.Cut(line, ":"); ok && strings.EqualFold(strings.TrimSpace(k), "sitemap") {
				if at := c.local("/", v); at != "" && !slices.Contains(maps, at) {
					maps = append(maps, at)
				}
			}
		}
	}
	for _, m := range maps[:min(len(maps), 5)] {
		if res, body, err := c.get(ctx, m); err == nil && res.StatusCode == 200 {
			for _, loc := range reLoc.FindAllStringSubmatch(string(body), 1000) {
				c.add(c.local("/", html.UnescapeString(loc[1])))
			}
		}
	}
}

var reLoc = regexp.MustCompile(`<loc>\s*([^<\s]+)\s*</loc>`)

func (c *crawler) visit(ctx context.Context, at string) {
	res, body, err := c.get(ctx, at)
	if err != nil {
		return
	}
	if res.StatusCode/100 == 3 {
		c.add(c.local(at, res.Header.Get("Location")))
		return
	}
	kind, _, _ := mime.ParseMediaType(res.Header.Get("Content-Type"))
	if res.StatusCode >= 400 || kind != "text/html" {
		return
	}
	c.res.Pages++
	if u, err := url.Parse(at); err == nil {
		c.route(request.RouteShape(u.Path))
	}
	doc, err := html.Parse(strings.NewReader(string(body)))
	if err != nil {
		return
	}
	var walk func(n *html.Node, form *form)
	walk = func(n *html.Node, f *form) {
		if n.Type == html.ElementNode {
			a := map[string]string{}
			for _, x := range n.Attr {
				a[x.Key] = x.Val
			}
			switch n.Data {
			case "a", "area":
				c.add(c.local(at, a["href"]))
			case "iframe", "frame":
				c.add(c.local(at, a["src"]))
			case "script":
				if s := c.local(at, a["src"]); a["src"] != "" && s != "" && len(c.script) < maxScripts && !slices.Contains(c.script, s) {
					c.script = append(c.script, s)
				}
				if n.FirstChild != nil {
					c.readScript(n.FirstChild.Data)
				}
			case "form":
				f = &form{method: "GET", loc: "query", at: c.local(at, a["action"])}
				if a["action"] == "" {
					f.at = at
				}
				if strings.EqualFold(a["method"], "post") {
					f.method, f.loc = "POST", "form"
				}
			case "input", "select", "textarea":
				if f != nil && f.at != "" {
					if u, err := url.Parse(f.at); err == nil {
						c.found(f.method, u.Path, f.loc, a["name"], "form")
					}
				}
			}
		}
		for k := n.FirstChild; k != nil; k = k.NextSibling {
			walk(k, f)
		}
	}
	walk(doc, nil)
}

type form struct{ method, loc, at string }

func (c *crawler) route(shape string) {
	if len(c.res.Routes) < maxFound && !slices.Contains(c.res.Routes, shape) {
		c.res.Routes = append(c.res.Routes, shape)
	}
}

var (
	reScriptPath  = regexp.MustCompile("[\"'`](/[A-Za-z0-9_.~/{}$:-]{2,200})[\"'`?]")
	rePlaceholder = regexp.MustCompile(`^(\$?\{.*\}|:[A-Za-z_]+)$`)
)

// readScript collects paths a script seems to call.
func (c *crawler) readScript(js string) {
	for _, m := range reScriptPath.FindAllStringSubmatch(js, 2000) {
		if path.Ext(m[1]) != "" || strings.Contains(m[1], "//") {
			continue
		}
		segs := strings.Split(m[1], "/")
		for i, s := range segs {
			if rePlaceholder.MatchString(s) {
				segs[i] = "{any}"
			} else if i > 0 {
				segs[i] = strings.TrimPrefix(request.RouteShape("/"+s), "/")
			}
		}
		c.route(strings.Join(segs, "/"))
	}
}
