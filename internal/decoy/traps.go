package decoy

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"

	"golang.org/x/net/html"
)

// Traps makes things that are planted for one visitor, and recognises them.
// Nothing about them has to be remembered: each holds a code that only we can
// make, for the address it was given to.
type Traps struct {
	key    []byte
	folder string
}

// Names a forgotten part of a website could have.
var folders = []string{"backoffice", "staff-tools", "old-admin", "intranet", "ops-console", "staging"}

func NewTraps(key []byte) *Traps {
	t := &Traps{key: key}
	h := t.mac("folder")
	t.folder = "/" + folders[int(h[0])%len(folders)] + "-" + hex.EncodeToString(h[1:3])
	return t
}

func (t *Traps) mac(parts ...string) []byte {
	m := hmac.New(sha256.New, t.key)
	for _, p := range parts {
		m.Write([]byte(p))
		m.Write([]byte{0})
	}
	return m.Sum(nil)
}

// Folder is where all planted links lead to. It is the same for everyone.
func (t *Traps) Folder() string { return t.folder }

// Link returns an address for whoever is at addr. It counts today and tomorrow.
func (t *Traps) Link(kind, addr string, now time.Time) string {
	return t.folder + "/" + hex.EncodeToString(t.mac("link", kind, addr, now.UTC().Format(time.DateOnly))[:8])
}

// LinkKinds are the places where links are planted.
var LinkKinds = []string{"comment", "link"}

// Kind returns which planted link an address is, if it was given to one of
// these visitors. A link that someone passes on to others means nothing.
func (t *Traps) Kind(at string, now time.Time, addrs ...string) string {
	at = normal(at)
	if !strings.HasPrefix(at, t.folder+"/") {
		return ""
	}
	code, _, _ := strings.Cut(strings.TrimPrefix(at, t.folder+"/"), "/")
	for _, kind := range LinkKinds {
		for _, addr := range addrs {
			for _, day := range []time.Time{now, now.Add(-24 * time.Hour)} {
				if hmac.Equal([]byte(t.folder+"/"+code), []byte(t.Link(kind, addr, day))) {
					return kind
				}
			}
		}
	}
	return ""
}

// Secret returns a made-up password for whoever is at addr. It looks like any
// random password, and tells us who got it when it turns up again.
func (t *Traps) Secret(addr string) string {
	var id [8]byte
	if _, err := hex.Decode(id[:], []byte(strings.TrimPrefix(addr, "a_"))); err != nil {
		copy(id[:], t.mac(addr))
	}
	sum := t.mac("secret", string(id[:]))[:8]
	mask := t.mac("mask", string(sum))
	for i := range id {
		id[i] ^= mask[i]
	}
	return hex.EncodeToString(append(sum, id[:]...))
}

// Owner returns the address a secret was given to.
func (t *Traps) Owner(secret string) (addr string, ok bool) {
	var b [16]byte
	if len(secret) != 32 {
		return "", false
	}
	if _, err := hex.Decode(b[:], []byte(secret)); err != nil {
		return "", false
	}
	mask := t.mac("mask", string(b[:8]))
	for i := range 8 {
		b[8+i] ^= mask[i]
	}
	if !hmac.Equal(b[:8], t.mac("secret", string(b[8:]))[:8]) {
		return "", false
	}
	return "a_" + hex.EncodeToString(b[8:]), true
}

// File makes up what a bait file could hold, with a secret in it. Nothing in it
// looks like the keys of a real provider.
func (t *Traps) File(at, host, secret string) (contentType, body string, ok bool) {
	host, _, _ = strings.Cut(host, ":")
	host = strings.Map(func(r rune) rune {
		if r == '.' || r == '-' || (r >= '0' && r <= '9') || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') {
			return r
		}
		return -1
	}, host)
	const plain = "text/plain; charset=utf-8"
	switch name := path.Base(normal(at)); {
	case strings.HasPrefix(name, ".env"):
		return plain, fmt.Sprintf("APP_ENV=production\nAPP_URL=https://%[1]s\nDB_HOST=127.0.0.1\nDB_NAME=app\nDB_USER=app\nDB_PASSWORD=%[2]s\nADMIN_EMAIL=ops@%[1]s\nADMIN_PASSWORD=%[2]s\n", host, secret), true
	case normal(at) == "/.git/config":
		return plain, fmt.Sprintf("[core]\n\trepositoryformatversion = 0\n\tbare = false\n[remote \"origin\"]\n\turl = https://deploy:%s@%s/git/site.git\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n", secret, host), true
	case strings.HasSuffix(name, ".json"):
		return "application/json", fmt.Sprintf("{\n  \"name\": \"production\",\n  \"host\": %q,\n  \"username\": \"deploy\",\n  \"password\": %q,\n  \"remotePath\": \"/var/www\"\n}\n", host, secret), true
	case strings.HasSuffix(name, ".php.bak"):
		return plain, fmt.Sprintf("<?php\n// %s\ndefine('DB_HOST', '127.0.0.1');\ndefine('DB_NAME', 'app');\ndefine('DB_USER', 'app');\ndefine('DB_PASSWORD', '%s');\n", host, secret), true
	case strings.HasSuffix(name, ".sql"):
		return plain, fmt.Sprintf("CREATE TABLE `staff` (`id` int, `email` varchar(190), `password` varchar(190));\nINSERT INTO `staff` VALUES (1,'ops@%s','%s');\n", host, secret), true
	}
	return "", "", false
}

// maxToken is the longest script or text that is looked through. After a longer
// one the page goes on as it is.
const maxToken = 1 << 20

// Frameworks that take charge of the whole page, and may start over if they
// find something they didn't put there. A comment doesn't disturb them.
var takesOver = [][]byte{
	[]byte("__NEXT_DATA__"), []byte("__next_f"), []byte("data-reactroot"), []byte("__NUXT"), []byte("data-server-rendered"), []byte("ng-version"),
	[]byte("ng-server-context"), []byte("data-sveltekit"), []byte("__remixContext"), []byte("__reactRouterContext"), []byte("___gatsby"), []byte("astro-island"), []byte("q:container"),
}

// Plant puts a comment after the doctype of a page and a block at the end of its
// body, while the page passes through. Anything that isn't a whole page is left
// alone.
func Plant(page io.Reader, comment, block string) io.Reader {
	p := &planter{page: page, comment: comment, block: block}
	p.look(nil)
	return p
}

type planter struct {
	page           io.Reader
	z              *html.Tokenizer
	held           *held // what has been read of the page and the tokenizer has yet to take
	out            []byte
	comment, block string // what is still to be planted
	begun, plain   bool   // past the doctype; nothing more to do
	raw            bool   // in a script or the like, which only ends at its own end tag
	err            error
}

// look goes on with a piece of the page that has been read already, and then the
// rest.
func (p *planter) look(b []byte) {
	p.held = &held{b}
	p.z = html.NewTokenizer(io.MultiReader(p.held, p.page))
	p.z.SetMaxBuf(maxToken)
}

// Read returns all there is, up to where it would have to wait for more. So a
// page that comes in pieces goes on in the same pieces, and any other in large
// ones.
func (p *planter) Read(b []byte) (int, error) {
	for p.err == nil && !p.plain && (len(p.out) == 0 || (len(p.out) < len(b) && p.more())) {
		p.next()
	}
	if len(p.out) == 0 {
		if p.err != nil {
			return 0, p.err
		}
		return p.page.Read(b)
	}
	n := copy(b, p.out)
	p.out = p.out[n:]
	return n, nil
}

// more reports whether the next tag or text is there already, as far as can be
// told without waiting for it.
func (p *planter) more() bool {
	b := p.z.Buffered()
	if len(b) == 0 {
		b = p.held.b
	}
	if len(b) == 0 || p.raw {
		return false
	}
	return b[0] != '<' || bytes.IndexByte(b, '>') > 0
}

type held struct{ b []byte }

func (h *held) Read(b []byte) (int, error) {
	if len(h.b) == 0 {
		return 0, io.EOF
	}
	n := copy(b, h.b)
	h.b = h.b[n:]
	return n, nil
}

// text passes on text that has no end yet. The tokenizer would wait for the next
// tag, and someone may be watching a log grow.
func (p *planter) text() bool {
	if p.raw || bytes.IndexByte(p.z.Buffered(), '<') >= 0 || bytes.IndexByte(p.held.b, '<') >= 0 {
		return false
	}
	b := slices.Concat(p.z.Buffered(), p.held.b)
	if len(b) == 0 {
		b = make([]byte, 32<<10)
		n, err := p.page.Read(b)
		b = b[:n]
		if err != nil {
			p.err = err
			if n > 0 { // the last piece may have the end of the page in it
				p.page, p.err = ended{err}, nil
			}
		}
	}
	at := bytes.IndexByte(b, '<')
	if at < 0 {
		at = len(b)
	}
	p.look(b[at:])
	p.pass(html.TextToken, b[:at:at])
	return true
}

type ended struct{ err error }

func (e ended) Read([]byte) (int, error) { return 0, e.err }

func (p *planter) next() {
	if p.text() {
		return
	}
	kind := p.z.Next()
	raw := bytes.Clone(p.z.Raw()) // reading the name of a tag changes it
	if kind == html.ErrorToken {
		if err := p.z.Err(); err != html.ErrBufferExceeded {
			p.out, p.err = append(p.out, raw...), err
			return
		}
		p.out, p.plain = slices.Concat(p.out, raw, p.z.Buffered(), p.held.b), true
		return
	}
	p.raw = false
	if kind == html.StartTagToken {
		name, _ := p.z.TagName()
		switch string(name) {
		case "script", "style", "textarea", "title", "iframe", "noembed", "noframes", "noscript", "plaintext", "xmp":
			p.raw = true
		}
	}
	p.pass(kind, raw)
}

var reEndBody = regexp.MustCompile(`(?i)^</body[\s/>]`)

var bom = []byte("\xef\xbb\xbf")

// pass hands on a piece of the page, with what has to be planted there.
func (p *planter) pass(kind html.TokenType, raw []byte) {
	switch {
	case !p.begun && kind == html.DoctypeToken:
		p.begun = true
		raw = append(raw, p.comment...)
	case !p.begun && kind == html.CommentToken: // a licence, for example
	case !p.begun && len(bytes.TrimSpace(bytes.TrimPrefix(raw, bom))) > 0:
		p.block = "" // a part of a page, or something else altogether
		p.begun = true
	case p.block != "" && kind == html.EndTagToken:
		if reEndBody.Match(raw) {
			raw = append([]byte(p.block), raw...)
			p.block = ""
		}
	case p.block != "":
		for _, sign := range takesOver {
			if bytes.Contains(raw, sign) {
				p.block = ""
				break
			}
		}
	}
	p.out = append(p.out, raw...)
}

// KeepOut adds a folder to every group of rules in a robots.txt, since a robot
// only follows the group that fits it best. It adds a group for all others if
// there is none.
func KeepOut(robots, folder string) string {
	var out strings.Builder
	rule, naming, everyone := "Disallow: "+folder+"/\n", false, false
	for line := range strings.Lines(robots) {
		if !strings.HasSuffix(line, "\n") {
			line += "\n"
		}
		name, value, _ := strings.Cut(line, ":")
		name = strings.ToLower(strings.TrimSpace(strings.TrimPrefix(name, string(bom))))
		plain := strings.TrimSpace(line) == "" || strings.HasPrefix(name, "#")
		if naming && !plain && name != "user-agent" {
			out.WriteString(rule)
			naming = false
		}
		if name == "user-agent" {
			value, _, _ = strings.Cut(value, "#")
			naming, everyone = true, everyone || strings.TrimSpace(value) == "*"
		}
		out.WriteString(line)
	}
	if naming {
		out.WriteString(rule)
	}
	if !everyone {
		out.WriteString("\nUser-agent: *\n" + rule)
	}
	return out.String()
}
