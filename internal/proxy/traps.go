package proxy

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"openwaf/internal/clients"
	"openwaf/internal/decoy"
	"openwaf/internal/features"
	"openwaf/internal/request"
)

// mayPlant reports whether the answer to a request can get traps in it: a whole
// page that a browser opens for someone who isn't a regular. Parts of pages that
// a script fetches stay as they are, and so does all that regulars get.
func (p *Proxy) mayPlant(c *call, r *http.Request) bool {
	h := r.Header
	if c == nil || !p.cfg.Honeytokens.InjectHTML || p.cfg.Watching() || c.ev.Est || c.trusted || r.Method != http.MethodGet || !p.decoys.Ready(p.traps.Folder()) {
		return false
	}
	for _, k := range []string{"Range", "X-Requested-With", "HX-Request", "Turbo-Frame", "X-PJAX", "X-Inertia"} {
		if h.Get(k) != "" {
			return false
		}
	}
	dest := h.Get("Sec-Fetch-Dest")
	return strings.Contains(h.Get("Accept"), "text/html") && (dest == "" || dest == "document") && decoy.CrawlerDomains(r.UserAgent()) == nil
}

// plant puts a comment and a hidden link in a page, both leading to an address
// that nobody else gets. Neither shows, and nobody has a reason to look for it.
func (p *Proxy) plant(c *call, res *http.Response) {
	h := res.Header
	kind, params, _ := mime.ParseMediaType(h.Get("Content-Type"))
	enc := strings.ToLower(strings.TrimSpace(h.Get("Content-Encoding")))
	charset := strings.ToLower(params["charset"])
	if res.StatusCode != http.StatusOK || kind != "text/html" || (enc != "" && enc != "gzip") || strings.HasPrefix(charset, "utf-16") || strings.HasPrefix(charset, "utf-32") ||
		shared(h) || strings.Contains(strings.ToLower(h.Get("Cache-Control")), "no-transform") || strings.HasPrefix(strings.ToLower(h.Get("Content-Disposition")), "attachment") ||
		h.Get("Digest") != "" || h.Get("Content-Digest") != "" || h.Get("Repr-Digest") != "" || h.Get("Content-Range") != "" {
		return
	}
	comment, block := "", ""
	if !slices.Contains(c.pol.NoTraps, "comment") {
		comment = fmt.Sprintf("<!-- moved: %s/ -->", p.traps.Link("comment", c.id.Addr, c.now))
	}
	if !slices.Contains(c.pol.NoTraps, "link") {
		block = fmt.Sprintf(`<a href="%s/" rel="nofollow" hidden aria-hidden="true" tabindex="-1">Archive</a>`, p.traps.Link("link", c.id.Addr, c.now))
	}
	if comment == "" && block == "" {
		return
	}
	page := io.Reader(res.Body)
	if enc == "gzip" {
		z, err := gzip.NewReader(res.Body)
		if err != nil { // it isn't gzip after all, and part of it has been read
			slog.Warn("a page says it is compressed, but isn't", "ref", c.ev.Ref)
			res.Body = body{failing{err}, res.Body}
			return
		}
		page = z
	}
	page = decoy.Plant(page, comment, block)
	if enc == "gzip" {
		page = squeeze(page)
	}
	res.Body = body{page, res.Body}
	res.ContentLength = -1
	for _, k := range []string{"Content-Length", "Accept-Ranges", "Content-Md5"} {
		h.Del(k)
	}
	makePrivate(h)
}

type body struct {
	io.Reader
	io.Closer
}

type failing struct{ err error }

func (f failing) Read([]byte) (int, error) { return 0, f.err }

// squeeze compresses what it reads. Whatever arrives is passed on at once, so
// that a page that comes in pieces still does.
func squeeze(from io.Reader) io.Reader {
	s := &squeezer{from: from, buf: make([]byte, 32<<10)}
	s.z = gzip.NewWriter(&s.out)
	return s
}

type squeezer struct {
	from io.Reader
	z    *gzip.Writer
	buf  []byte
	out  bytes.Buffer
	err  error
}

func (s *squeezer) Read(b []byte) (int, error) {
	for s.out.Len() == 0 {
		if s.err != nil {
			return 0, s.err
		}
		var n int
		n, s.err = s.from.Read(s.buf)
		s.z.Write(s.buf[:n])
		if s.err == io.EOF {
			s.z.Close()
		} else if s.err == nil {
			s.z.Flush()
		}
	}
	return s.out.Read(b)
}

func (p *Proxy) isRobots(r *http.Request) bool {
	return r.URL.Path == "/robots.txt" && r.Method == http.MethodGet && p.cfg.Honeytokens.InjectHTML && !p.cfg.Watching() && p.decoys.Ready(p.traps.Folder())
}

// keepOut adds the folder of the traps to robots.txt. Honest robots stay away
// from it then, and whoever reads that file for hints gets one.
func (p *Proxy) keepOut(c *call, res *http.Response) {
	kind, _, _ := mime.ParseMediaType(res.Header.Get("Content-Type"))
	if res.StatusCode != http.StatusOK || kind != "text/plain" || res.Header.Get("Content-Encoding") != "" || slices.Contains(c.pol.NoTraps, "robots") {
		return
	}
	more := "\n\nUser-agent: *\nDisallow: " + p.traps.Folder() + "/\n"
	res.Body = body{io.MultiReader(res.Body, strings.NewReader(more)), res.Body}
	for _, k := range []string{"Etag", "Last-Modified", "Accept-Ranges", "Content-Md5"} {
		res.Header.Del(k)
	}
	if res.ContentLength >= 0 {
		res.ContentLength += int64(len(more))
		res.Header.Set("Content-Length", strconv.FormatInt(res.ContentLength, 10))
	}
}

// makeUp answers a request for bait with a made-up file, so that whoever wanted
// a password gets one. Using it gives them away, from wherever they do.
func (p *Proxy) makeUp(c *call, res *http.Response) {
	if !p.cfg.Honeytokens.FakeSecrets || p.cfg.Watching() || c.trusted || res.Request.Method != http.MethodGet || decoy.CrawlerDomains(res.Request.UserAgent()) != nil {
		return
	}
	kind, text, ok := p.traps.File(c.bait, res.Request.Host, p.traps.Secret(c.id.Addr))
	if !ok {
		return
	}
	res.Body.Close()
	res.StatusCode, res.Status = http.StatusOK, "200 OK"
	res.Header = http.Header{"Content-Type": {kind}, "Cache-Control": {"no-store"}, "X-Content-Type-Options": {"nosniff"}}
	res.Body, res.ContentLength = io.NopCloser(strings.NewReader(text)), int64(len(text))
	res.Header.Set("Content-Length", strconv.Itoa(len(text)))
	res.TransferEncoding = nil
}

// usesSecret looks for one of our made-up passwords in the places where only
// someone who has it can put it. A link can carry one too, and a text that
// someone posted, so those don't count.
func (p *Proxy) usesSecret(r *http.Request, in *request.Parsed) (owner string, ok bool) {
	if decoy.Foreign(r) {
		return "", false
	}
	try := func(v string) bool {
		owner, ok = p.traps.Owner(strings.TrimSpace(v))
		return ok
	}
	for k, vals := range r.Header {
		if k == "Cookie" || (k != "Authorization" && !features.SecretName(k)) {
			continue
		}
		for _, v := range vals {
			scheme, rest, two := strings.Cut(v, " ")
			if !two {
				rest = v
			}
			if strings.EqualFold(scheme, "basic") {
				b, _ := base64.StdEncoding.DecodeString(strings.TrimSpace(rest))
				_, rest, _ = strings.Cut(string(b), ":")
			}
			if try(rest) {
				return owner, true
			}
		}
	}
	for _, f := range in.Fields {
		if (f.Loc == "form" || f.Loc == "json") && features.SecretName(f.Name) && try(f.Value) {
			return owner, true
		}
	}
	return "", false
}

// exposed blocks whoever uses a made-up password, and whoever it was given to:
// they are the same, or work together.
func (p *Proxy) exposed(c *call, owner string) *refusal {
	const kind = "decoy-secret"
	c.ev.Reasons = append(c.ev.Reasons, kind)
	ev := clients.Evidence{Kind: kind, Stage: 5}
	p.tracker.Charge(c.id, ev, c.now)
	p.tracker.ChargeAddr(owner, ev, c.now)
	d := p.tracker.Decide(c.id, c.now)
	c.ev.After = d.Stage
	return &refusal{"block", http.StatusForbidden, d.Until}
}
