// Package config reads openwaf.yaml.
package config

import (
	"bytes"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"

	"gopkg.in/yaml.v3"
)

type Config struct {
	Listen          string      `yaml:"listen"`
	Upstream        string      `yaml:"upstream"`
	DataDir         string      `yaml:"data_dir"`
	TLS             TLS         `yaml:"tls"`
	TrustedProxies  []string    `yaml:"trusted_proxies"`
	TrustedSources  []string    `yaml:"trusted_sources"`
	OpenAPI         string      `yaml:"openapi"`
	IdentityHeader  string      `yaml:"identity_header"`
	LoginFailure    string      `yaml:"login_failure"`
	OnError         string      `yaml:"on_error"`
	MaxInspectBytes int64       `yaml:"max_inspect_bytes"`
	EventsMaxMB     int64       `yaml:"events_max_mb"`
	Backstop        Backstop    `yaml:"backstop"`
	Honeytokens     Honeytokens `yaml:"honeytokens"`
	Tuner           Tuner       `yaml:"tuner"`
	Webhook         string      `yaml:"webhook"`

	upstream *url.URL
	proxies  []netip.Prefix
	sources  []netip.Prefix
	secrets  []headerSecret
}

type headerSecret struct{ name, value string }

type TLS struct {
	Cert string `yaml:"cert"`
	Key  string `yaml:"key"`
}

// Backstop controls the OWASP rules. In "shadow" matches are only recorded; in
// "score" they raise suspicion about the client; "off" saves the time.
type Backstop struct {
	Mode string `yaml:"mode"`
}

type Honeytokens struct {
	InjectHTML bool `yaml:"inject_html"`
	Cookie     bool `yaml:"cookie"`
}

// Tuner says which AI helps with tuning, if any. Rules are learned without one.
type Tuner struct {
	AI               string   `yaml:"ai"`      // off, claude, claude-code, codex or command
	Model            string   `yaml:"model"`   // empty for the usual one
	Command          []string `yaml:"command"` // for ai: command
	MonthlyBudgetUSD float64  `yaml:"monthly_budget_usd"`
}

func Default() *Config {
	return &Config{
		Listen:          ":8080",
		DataDir:         "/var/lib/openwaf",
		OnError:         "open",
		MaxInspectBytes: 1 << 20,
		EventsMaxMB:     2048,
		Backstop:        Backstop{Mode: "shadow"},
		Honeytokens:     Honeytokens{InjectHTML: true, Cookie: true},
		Tuner:           Tuner{AI: "claude", MonthlyBudgetUSD: 20},
	}
}

func Load(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	c := Default()
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(c); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if err := c.Validate(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return c, nil
}

// Validate checks the settings and prepares the parsed forms. Call it after
// building a Config by hand.
func (c *Config) Validate() error {
	u, err := url.Parse(c.Upstream)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("upstream: %q must look like http://host:port", c.Upstream)
	}
	c.upstream = u
	c.proxies = nil
	for _, s := range c.TrustedProxies {
		p, err := parsePrefix(s)
		if err != nil {
			return fmt.Errorf("trusted_proxies: %q is not an address or range", s)
		}
		c.proxies = append(c.proxies, p)
	}
	if c.OnError != "open" && c.OnError != "closed" {
		return fmt.Errorf("on_error: %q must be open or closed", c.OnError)
	}
	if m := c.Backstop.Mode; m != "off" && m != "shadow" && m != "score" {
		return fmt.Errorf("backstop.mode: %q must be off, shadow or score", m)
	}
	c.sources, c.secrets = nil, nil
	for _, s := range c.TrustedSources {
		if h, ok := strings.CutPrefix(s, "header:"); ok {
			name, value, _ := strings.Cut(h, "=")
			if name == "" || len(value) < 12 {
				return errors.New("trusted_sources: a header needs a name and a secret of at least 12 characters, as in header:X-Test-Run=...")
			}
			c.secrets = append(c.secrets, headerSecret{http.CanonicalHeaderKey(name), value})
			continue
		}
		p, err := parsePrefix(s)
		if err != nil {
			return fmt.Errorf("trusted_sources: %q is not an address, a range or header:Name=secret", s)
		}
		c.sources = append(c.sources, p)
	}
	if (c.TLS.Cert == "") != (c.TLS.Key == "") {
		return errors.New("tls: set both cert and key, or neither")
	}
	if c.MaxInspectBytes < 1024 {
		return errors.New("max_inspect_bytes: must be at least 1024")
	}
	switch c.Tuner.AI {
	case "off", "claude", "claude-code", "codex":
	case "command":
		if len(c.Tuner.Command) == 0 {
			return errors.New("tuner.command: say which program to run")
		}
	default:
		return fmt.Errorf("tuner.ai: %q must be off, claude, claude-code, codex or command", c.Tuner.AI)
	}
	if c.Tuner.MonthlyBudgetUSD < 0 {
		return errors.New("tuner.monthly_budget_usd: can't be negative")
	}
	if c.EventsMaxMB < 16 {
		return errors.New("events_max_mb: must be at least 16")
	}
	if c.DataDir == "" {
		return errors.New("data_dir: must be set")
	}
	return nil
}

func parsePrefix(s string) (netip.Prefix, error) {
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		return p.Masked(), err
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	return netip.PrefixFrom(a, a.BitLen()), nil
}

func (c *Config) UpstreamURL() *url.URL         { return c.upstream }
func (c *Config) ProxyPrefixes() []netip.Prefix { return c.proxies }

// Trusts reports whether a request comes from a source that shows what is
// normal, such as the owner's own tests.
func (c *Config) Trusts(ip netip.Addr, h http.Header) bool {
	for _, p := range c.sources {
		if p.Contains(ip) {
			return true
		}
	}
	for _, s := range c.secrets {
		if subtle.ConstantTimeCompare([]byte(h.Get(s.name)), []byte(s.value)) == 1 {
			return true
		}
	}
	return false
}

// SecretHeaders lists the headers that must not reach the app.
func (c *Config) SecretHeaders() (out []string) {
	for _, s := range c.secrets {
		out = append(out, s.name)
	}
	return out
}
