package decoy

import (
	"context"
	"errors"
	"net"
	"slices"
	"strings"
)

// Search engines follow any link they find, including one planted on another
// site to get them blocked. These publish how to recognise the real thing.
var crawlers = map[string][]string{
	"googlebot":   {".googlebot.com", ".google.com", ".googleusercontent.com"},
	"bingbot":     {".search.msn.com"},
	"applebot":    {".applebot.apple.com"},
	"yandex":      {".yandex.ru", ".yandex.net", ".yandex.com"},
	"baiduspider": {".baidu.com", ".baidu.jp"},
}

// CrawlerDomains returns the domains a visitor claiming to be a search engine
// should belong to, or nil if it makes no such claim.
func CrawlerDomains(userAgent string) []string {
	ua := strings.ToLower(userAgent)
	for name, domains := range crawlers {
		if strings.Contains(ua, name) {
			return domains
		}
	}
	return nil
}

// Resolver is the part of net.Resolver used here.
type Resolver interface {
	LookupAddr(ctx context.Context, addr string) ([]string, error)
	LookupHost(ctx context.Context, host string) ([]string, error)
}

// VerifyCrawler checks that an address has a name in one of the domains, and
// that the name leads back to the address. Anyone can fake the first half.
func VerifyCrawler(ctx context.Context, dns Resolver, ip string, domains []string) bool {
	real, _ := AskCrawler(ctx, dns, ip, domains)
	return real
}

// AskCrawler does the same, and also says whether DNS gave an answer at all.
func AskCrawler(ctx context.Context, dns Resolver, ip string, domains []string) (real, sure bool) {
	unsure := func(err error) bool {
		var e *net.DNSError
		return errors.As(err, &e) && !e.IsNotFound
	}
	names, err := dns.LookupAddr(ctx, ip)
	if err != nil {
		return false, !unsure(err)
	}
	sure = true
	for _, n := range names[:min(len(names), 3)] {
		host := strings.ToLower(strings.TrimSuffix(n, "."))
		if !slices.ContainsFunc(domains, func(d string) bool { return strings.HasSuffix(host, d) }) {
			continue
		}
		back, err := dns.LookupHost(ctx, n)
		if err == nil && slices.Contains(back, ip) {
			return true, true
		}
		sure = sure && !unsure(err)
	}
	return false, sure
}

// Robots that look at pages for an honest reason and say who they are. That
// isn't checked, so all it gets them is a page without a hidden link.
var honest = []string{"adsbot", "ahrefsbot", "amazonbot", "archive.org_bot", "ccbot", "claudebot", "duckduckbot", "embedly", "facebookexternalhit", "facebot", "gptbot", "ia_archiver", "linkedinbot", "mastodon", "mj12bot", "naver", "oai-searchbot", "petalbot", "pingdom", "pinterest", "qwant", "semrushbot", "seznambot", "slackbot", "slurp", "telegrambot", "twitterbot", "uptimerobot", "whatsapp", "yeti"}

// Honest reports whether a visitor says it is a robot of a kind that mostly
// means no harm.
func Honest(userAgent string) bool {
	ua := strings.ToLower(userAgent)
	return CrawlerDomains(ua) != nil || slices.ContainsFunc(honest, func(name string) bool { return strings.Contains(ua, name) })
}
