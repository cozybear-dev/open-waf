package decoy

import (
	"context"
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
	names, err := dns.LookupAddr(ctx, ip)
	if err != nil {
		return false
	}
	for _, n := range names[:min(len(names), 3)] {
		host := strings.ToLower(strings.TrimSuffix(n, "."))
		if !slices.ContainsFunc(domains, func(d string) bool { return strings.HasSuffix(host, d) }) {
			continue
		}
		if back, err := dns.LookupHost(ctx, n); err == nil && slices.Contains(back, ip) {
			return true
		}
	}
	return false
}
