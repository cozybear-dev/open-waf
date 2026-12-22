package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func load(t *testing.T, body string) (*Config, error) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "openwaf.yaml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return Load(p)
}

func TestDefaults(t *testing.T) {
	c, err := load(t, "upstream: http://localhost:3000\n")
	if err != nil {
		t.Fatal(err)
	}
	if c.Listen != ":8080" || c.DataDir != "/var/lib/openwaf" || c.OnError != "open" ||
		c.Backstop.Mode != "shadow" || c.MaxInspectBytes != 1<<20 || !c.Honeytokens.Cookie || !c.Honeytokens.InjectHTML {
		t.Fatalf("unexpected defaults: %+v", c)
	}
	if c.UpstreamURL().Host != "localhost:3000" {
		t.Fatalf("upstream host = %q", c.UpstreamURL().Host)
	}
}

func TestSpecExampleLoads(t *testing.T) {
	c, err := load(t, `
listen: ":8080"
upstream: "http://localhost:3000"
data_dir: "/var/lib/openwaf"
trusted_proxies: ["10.0.0.0/8", "192.0.2.7"]
trusted_sources: []
openapi: ""
identity_header: ""
login_failure: ""
honeytokens:
  inject_html: true
analyst: false
webhook: ""
`)
	if err != nil {
		t.Fatal(err)
	}
	if c.Analyst {
		t.Error("analyst: false is ignored")
	}
	if got := c.ProxyPrefixes(); len(got) != 2 || got[1].String() != "192.0.2.7/32" {
		t.Fatalf("prefixes = %v", got)
	}
}

// Settings from when openwaf could ask an external AI must not keep it from
// starting.
func TestOldSettingsStillLoad(t *testing.T) {
	c, err := load(t, "upstream: http://a\ntuner:\n  ai: claude\n  model: x\n  monthly_budget_usd: 20\n")
	if err != nil || !c.Analyst {
		t.Errorf("%+v %v", c, err)
	}
}

func TestRejects(t *testing.T) {
	for name, tc := range map[string]struct{ body, want string }{
		"unknown key":    {"upstream: http://a\nupstrem: x\n", "upstrem"},
		"no upstream":    {"listen: ':1'\n", "upstream"},
		"bad scheme":     {"upstream: ftp://a\n", "upstream"},
		"no host":        {"upstream: 'http://'\n", "upstream"},
		"bad cidr":       {"upstream: http://a\ntrusted_proxies: ['10.0.0.0/99']\n", "trusted_proxies"},
		"bad on_error":   {"upstream: http://a\non_error: maybe\n", "on_error"},
		"bad backstop":   {"upstream: http://a\nbackstop: {mode: block}\n", "backstop.mode"},
		"bad source":     {"upstream: http://a\ntrusted_sources: ['somewhere']\n", "trusted_sources"},
		"weak secret":    {"upstream: http://a\ntrusted_sources: ['header:X-A=short']\n", "trusted_sources"},
		"half a TLS set": {"upstream: http://a\ntls: {cert: x}\n", "tls"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := load(t, tc.body)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want mention of %q", err, tc.want)
			}
		})
	}
}

func TestMode(t *testing.T) {
	c := Default()
	c.Upstream = "http://app:3000"
	if c.Validate() != nil || c.Watching() {
		t.Error("protecting should be the default")
	}
	c.Mode = "watch"
	if c.Validate() != nil || !c.Watching() {
		t.Error("watch mode is not on")
	}
	c.Mode = "observe"
	if err := c.Validate(); err == nil {
		t.Error("an unknown mode was accepted")
	}
}

func TestOwnBait(t *testing.T) {
	c := Default()
	c.Upstream = "http://app"
	c.Honeytokens.Paths = []string{"/old-admin", "/api/internal/export.csv"}
	if err := c.Validate(); err != nil {
		t.Error(err)
	}
	for _, bad := range []string{"", "/", "//", "old-admin", "/a b", "/a?x=1", "https://x/y", "/../"} {
		c.Honeytokens.Paths = []string{bad}
		if c.Validate() == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
}

func TestLoginFailure(t *testing.T) {
	c := Default()
	c.Upstream = "http://app"
	for _, bad := range []string{"200", "status=ok", "status=99", "redirect=login", "status=200, redirect=/x"} {
		c.LoginFailure = bad
		if c.Validate() == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
	c.LoginFailure = "status=302 redirect=/login"
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, x := range []struct {
		status int
		path   string
		want   bool
	}{{302, "/login", true}, {302, "/home", false}, {200, "", false}} {
		if failed, known := c.LoginFailed(x.status, x.path); failed != x.want || !known {
			t.Errorf("%+v: %t %t", x, failed, known)
		}
	}
	c.LoginFailure = ""
	c.Validate()
	if _, known := c.LoginFailed(200, ""); known {
		t.Error("knows without being told")
	}
}
