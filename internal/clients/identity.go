// Package clients works out who is making a request and how much trust they
// have left.
package clients

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"net/http"
	"net/netip"
	"strings"
	"time"
)

// CookieName is the cookie the proxy uses to recognise a browser.
const CookieName = "__ow_id"

// Identity names a client. Key, Addr and Net are keyed hashes, safe to log.
type Identity struct {
	Key  string // the cookie, token or address
	Addr string // the address (an IPv6 /64)
	Net  string // the wider network (/24 or /48)
	Kind string // cookie, token or addr

	Baited bool // the cookie came together with the decoy cookie

	IP netip.Addr // never logged or saved
}

type Identifier struct {
	cookieKey, nameKey []byte
	trusted            []netip.Prefix
	header             string
}

// NewIdentifier recognises clients by cookie, then by header (Authorization if
// empty), then by address. Forwarded addresses count only from trusted peers.
func NewIdentifier(key []byte, trusted []netip.Prefix, header string) *Identifier {
	if header == "" {
		header = "Authorization"
	}
	return &Identifier{cookieKey: derive(key, "cookie"), nameKey: derive(key, "name"), trusted: trusted, header: header}
}

func derive(key []byte, label string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(label))
	return m.Sum(nil)
}

func (i *Identifier) name(prefix, v string) string {
	return prefix + hex.EncodeToString(derive(i.nameKey, prefix+v)[:8])
}

func (i *Identifier) Identify(r *http.Request, _ time.Time) Identity {
	ip := i.clientIP(r)
	id := Identity{IP: ip, Kind: "addr"}
	addrBits, netBits := 32, 24
	if ip.Is6() {
		addrBits, netBits = 64, 48
	}
	id.Addr = i.name("a_", prefixOf(ip, addrBits))
	id.Net = i.name("n_", prefixOf(ip, netBits))
	id.Key = id.Addr
	for _, c := range r.CookiesNamed(CookieName) {
		if baited, ok := i.open(c.Value); ok {
			id.Key, id.Kind, id.Baited = i.name("c_", c.Value), "cookie", baited
			return id
		}
	}
	if v := r.Header.Get(i.header); v != "" {
		id.Key, id.Kind = i.name("t_", v), "token"
	}
	return id
}

func prefixOf(ip netip.Addr, bits int) string {
	p, err := ip.Prefix(bits)
	if err != nil {
		return "unknown"
	}
	return p.String()
}

// Trusted reports whether the direct peer is one of our own proxies.
func (i *Identifier) Trusted(r *http.Request) bool { return i.isTrusted(peer(r)) }

func (i *Identifier) isTrusted(a netip.Addr) bool {
	for _, p := range i.trusted {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

func peer(r *http.Request) netip.Addr {
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return netip.Addr{}
	}
	return ap.Addr().Unmap().WithZone("")
}

// clientIP walks X-Forwarded-For from the right, past our own proxies, and
// stops at the first address we don't control.
func (i *Identifier) clientIP(r *http.Request) netip.Addr {
	ip := peer(r)
	if !i.isTrusted(ip) {
		return ip
	}
	hops := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	for n := len(hops) - 1; n >= 0; n-- {
		a, ok := parseHop(hops[n])
		if !ok {
			break
		}
		ip = a
		if !i.isTrusted(ip) {
			break
		}
	}
	return ip
}

// parseHop reads one entry of X-Forwarded-For. Some load balancers add the port.
func parseHop(s string) (netip.Addr, bool) {
	s = strings.TrimSpace(s)
	a, err := netip.ParseAddr(strings.TrimSuffix(strings.TrimPrefix(s, "["), "]"))
	if err != nil {
		ap, err := netip.ParseAddrPort(s)
		if err != nil {
			return a, false
		}
		a = ap.Addr()
	}
	return a.Unmap().WithZone(""), true
}

const rawCookie = 25 // 16 random bytes, the issue time and whether bait went with it

// Issue makes a new signed cookie value. baited records that the visitor was
// given the decoy cookie too; only then can changing it mean anything.
func (i *Identifier) Issue(now time.Time, baited bool) string {
	b := make([]byte, rawCookie, rawCookie+16)
	rand.Read(b[:16])
	binary.BigEndian.PutUint64(b[16:], uint64(now.Unix()))
	if baited {
		b[24] = 1
	}
	return base64.RawURLEncoding.EncodeToString(append(b, i.sign(b)...))
}

func (i *Identifier) sign(b []byte) []byte { return derive(i.cookieKey, string(b))[:16] }

func (i *Identifier) open(v string) (baited, ok bool) {
	b, err := base64.RawURLEncoding.Strict().DecodeString(v)
	if err != nil || len(b) != rawCookie+16 || !hmac.Equal(b[rawCookie:], i.sign(b[:rawCookie])) {
		return false, false
	}
	return b[24] == 1, true
}
