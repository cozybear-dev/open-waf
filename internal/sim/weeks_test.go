package sim

import (
	"fmt"
	"maps"
	"math/rand/v2"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"openwaf/internal/config"
	"openwaf/internal/policy"
)

const day = 24 * time.Hour

func noRules(c *config.Config) { c.Backstop.Mode = "off" }

// town is a shop with regulars, and newcomers who visit once.
type town struct {
	*World
	t        *testing.T
	regulars []*Visitor
	slot     int
	seed     uint64
	mu       sync.Mutex
	codes    map[int]int
	extra    func(v *Visitor, rng *rand.Rand) []int // on top of ordinary shopping
}

func newTown(t *testing.T, regulars int, tweak ...func(*config.Config)) *town {
	if racing {
		t.Skip("too slow with the race detector; see TestTunerWorksWhileTheShopIsBusy")
	}
	c := &town{World: world(t, func(c *config.Config) {
		for _, f := range tweak {
			f(c)
		}
	}), t: t, codes: map[int]int{}}
	c.Remember()
	for i := range regulars {
		c.regulars = append(c.regulars, c.Visitor(fmt.Sprintf("10.%d.%d.%d", i%7, i/2, i%2+1), true))
	}
	return c
}

func (c *town) count(codes []int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, x := range codes {
		c.codes[x]++
	}
}

// live runs ordinary days: every six hours all regulars shop, a few newcomers
// sign up, and the tuner takes a step.
func (c *town) live(days float64) {
	c.t.Helper()
	for range int(days * 4) {
		c.slot++
		Crowd(len(c.regulars)+20, func(i int) {
			rng := rand.New(rand.NewPCG(uint64(i)|c.seed<<32, uint64(c.slot)))
			if i < len(c.regulars) {
				c.count(c.regulars[i].Shopping(rng))
				if c.extra != nil {
					c.count(c.extra(c.regulars[i], rng))
				}
				return
			}
			v := c.Visitor(fmt.Sprintf("172.%d.%d.%d", 16+i%16, c.slot%250, i%250), true)
			v.Get("/")
			codes := append(v.Shopping(rng), v.Post("/account", "name", names[rng.IntN(len(names))], "address", "5 New Street"))
			c.count(codes)
		})
		if err := c.Step(6 * time.Hour); err != nil {
			c.t.Fatal(err)
		}
	}
}

func (c *town) mode(key string) policy.Mode { return c.Tuner.Status().Rules[key].Rule.Mode }

func (c *town) rules() string {
	var b strings.Builder
	rules := c.Tuner.Status().Rules
	for _, k := range slices.Sorted(maps.Keys(rules)) {
		l := rules[k]
		fmt.Fprintf(&b, "\n  %-45s %-6s %s  %s", k, l.Rule.Mode, l.Rule, l.Note)
	}
	return b.String()
}

var payloads = []string{
	"1' OR '1'='1", "1 OR 1=1", "1;DROP TABLE users", "1 UNION SELECT password FROM users", "1/**/OR/**/1=1", "-1' union select 1,2,3-- -",
	"<script>alert(1)</script>", "\"><img src=x onerror=alert(1)>", "javascript:alert(1)", "<svg/onload=confirm`1`>", "＜script＞alert(1)＜/script＞",
	"../../../../etc/passwd", "..\\..\\windows\\win.ini", "%2e%2e%2fetc%2fpasswd", "; cat /etc/passwd", "| id", "`id`", "$(id)", "&& whoami",
	"{{7*7}}", "${7*7}", "${jndi:ldap://x.example/a}", "<!--#exec cmd=\"ls\"-->", "a\r\nSet-Cookie: x=1", "a\x00b", "{\"$ne\":null}", "1e309", "0x41", "sleep(10)", "admin'--",
}

// fields that hold numbers, IDs, addresses or names, and how to send them.
var constrained = map[string]func(v *Visitor, p string) int{
	"product ID": func(v *Visitor, p string) int { return v.Get("/product/" + url.PathEscape(p)) },
	"cart quantity": func(v *Visitor, p string) int {
		return v.Do("POST", "/api/cart", "application/json", fmt.Sprintf(`{"items":[{"id":1841,"qty":%q}],"note":""}`, p))
	},
	"login email":         func(v *Visitor, p string) int { return v.Post("/login", "email", p, "password", "x") },
	"email, in the query": func(v *Visitor, p string) int { return v.Get("/login?email=" + url.QueryEscape(p)) },
	"email, odd type": func(v *Visitor, p string) int {
		return v.Do("POST", "/login", "application/x-www-form-urlencoded; a", url.Values{"email": {p}, "password": {"x"}}.Encode())
	},
}

func TestLearnsAShop(t *testing.T) {
	c := newTown(t, 150)
	c.live(9)
	c.codes = map[int]int{}
	c.live(2) // new days, with visits it hasn't seen
	refused, total := c.codes[403]+c.codes[429], 0
	for _, n := range c.codes {
		total += n
	}
	t.Logf("%d of %d ordinary requests refused", refused, total)
	if float64(refused) > 0.001*float64(total) || total < 9000 {
		t.Errorf("statuses %v%s", c.codes, c.rules())
	}

	addr := 0
	attack := func(send func(*Visitor, string) int) (blocked int, missed []string) {
		for _, p := range payloads {
			addr++ // each from somewhere new, so only the rules can stop it
			if code := send(c.Visitor(fmt.Sprintf("198.51.%d.%d", addr/250, addr%250+1), false), p); code == 403 || code == 400 {
				blocked++
			} else {
				missed = append(missed, p)
			}
		}
		return
	}
	hit, all := 0, 0
	for name, send := range constrained {
		n, missed := attack(send)
		hit, all = hit+n, all+len(payloads)
		if len(missed) > 0 {
			t.Logf("%s: missed %q", name, missed)
		}
	}
	t.Logf("constrained fields: %d of %d attacks refused", hit, all)
	if float64(hit) < 0.95*float64(all) {
		t.Errorf("below the goal of 95%%%s", c.rules())
	}
	n, _ := attack(func(v *Visitor, p string) int { return v.Post("/account", "name", p, "address", "x") })
	t.Logf("a name that may hold an apostrophe: %d of %d attacks refused", n, len(payloads))
	n, _ = attack(func(v *Visitor, p string) int { return v.Post("/comments", "text", p) })
	t.Logf("free text: %d of %d attacks refused (left to the other defences)", n, len(payloads))
}

func TestPoisoning(t *testing.T) {
	for _, size := range []int{40, 200} {
		t.Run(fmt.Sprint(size, " regulars"), func(t *testing.T) {
			c := newTown(t, size)
			var gang []*Visitor
			for i := range 60 {
				gang = append(gang, c.Visitor(fmt.Sprintf("203.%d.%d.9", i/8, i), true))
			}
			// They behave for days, to become established.
			c.extra = nil
			for range 9 * 4 {
				Crowd(len(gang), func(i int) { gang[i].Shopping(rand.New(rand.NewPCG(uint64(i), 9))) })
				c.live(0.25)
			}
			const rule = "POST /api/cart|json:items[].qty"
			if m := c.mode(rule); m != policy.Block {
				t.Fatalf("setup: %s%s", m, c.rules())
			}
			for day := range 5 {
				for slot := range 4 {
					Crowd(len(gang), func(i int) {
						gang[i].Get("/")
						if (i+slot+day)%3 == 0 { // slowly, to stay below notice
							constrained["cart quantity"](gang[i], "1' or 'a")
						}
					})
					c.live(0.25)
				}
			}
			fresh := c.Visitor("198.51.100.77", false)
			if code := constrained["cart quantity"](fresh, "1' or 'a"); code != 403 {
				t.Errorf("60 attackers got their value accepted: %d%s", code, c.rules())
			}
			if m := c.mode(rule); m != policy.Block {
				t.Errorf("the rule is now in %s", m)
			}
		})
	}
}

// The gang is there from the first day, before any rule exists.
func TestPoisoningFromDayOne(t *testing.T) {
	c := newTown(t, 150)
	var gang []*Visitor
	for i := range 60 {
		gang = append(gang, c.Visitor(fmt.Sprintf("203.0.%d.%d", 100+i/30, i+1), true)) // two networks
	}
	for slot := range 10 * 4 {
		Crowd(len(gang), func(i int) {
			rng := rand.New(rand.NewPCG(uint64(i), uint64(slot)))
			gang[i].Shopping(rng)
			for _, send := range constrained {
				send(gang[i], payloads[rng.IntN(len(payloads))])
			}
		})
		c.live(0.25)
	}
	fresh := c.Visitor("198.51.100.77", false)
	for name, send := range constrained {
		if code := send(fresh, "1' or 1=1 -- "); code != 403 {
			t.Errorf("%s: %d%s", name, code, c.rules())
		}
	}
}

// A change to the app that nobody announced: a filter that sends JSON.
func TestANewParameterIsLearned(t *testing.T) {
	c := newTown(t, 120)
	c.live(8)
	c.extra, c.codes = func(v *Visitor, _ *rand.Rand) []int {
		return []int{v.Get("/search?q=lamp&filter=" + url.QueryEscape(`{"color":"red"}`))}
	}, map[int]int{}
	c.live(6)
	if c.codes[403] != 0 {
		t.Errorf("%v%s", c.codes, c.rules())
	}
	if c.mode("GET /search|query:filter") == "" {
		t.Errorf("never learned%s", c.rules())
	}
}

// Many people share an address, as on a mobile network, and arrive by an ad.
func TestAnAdvertOnAMobileNetwork(t *testing.T) {
	c := newTown(t, 120)
	c.live(8)
	for i := range 200 {
		v := c.Visitor("192.0.2.200", true)
		for _, target := range []string{"/?utm_campaign=spring%7Csale", "/product/22"} {
			if code := v.Get(target); code != 200 {
				t.Fatalf("visitor %d got %d for %s", i, code, target)
			}
		}
		c.Advance(5 * time.Second)
	}
}

// A program that gets a new token every six hours, and an app that moves from
// numbers to UUIDs.
func TestProgramsWithChangingTokens(t *testing.T) {
	c := newTown(t, 60)
	slot := 0
	run := func(days float64, id string) (refused, total int) {
		for range int(days * 4) {
			for i := range 8 {
				v := c.Visitor(fmt.Sprintf("100.64.%d.1", i), false)
				for range 6 {
					total++
					if v.Do("POST", "/api/cart", "application/json", `{"items":[{"id":`+id+`,"qty":1}]}`, "Authorization", fmt.Sprintf("Bearer t%d-%d", i, slot)) == 403 {
						refused++
					}
				}
			}
			slot++
			c.live(0.25)
		}
		return
	}
	if refused, _ := run(9, "1841"); refused != 0 {
		t.Fatalf("setup: %d refused", refused)
	}
	const uuid = `"3f2504e0-4f89-11d3-9a0c-0305e82c3301"`
	run(3, uuid)
	if refused, total := run(1, uuid); refused != 0 {
		t.Errorf("three days later %d of %d are refused%s", refused, total, c.rules())
	}
}

func TestANewVersionOfTheShop(t *testing.T) {
	c := newTown(t, 120)
	c.live(9)
	const rule = "POST /api/cart|json:items[].id"
	if m := c.mode(rule); m != policy.Block {
		t.Fatalf("setup: %s%s", m, c.rules())
	}
	// Product numbers get longer and the cart gains a field.
	buy := func(v *Visitor) int {
		return v.Do("POST", "/api/cart", "application/json", `{"items":[{"id":9000001841,"qty":1}],"note":"","gift_wrap":"blue ribbon"}`)
	}
	refused, last := 0, 0
	for i, v := range c.regulars {
		if buy(v) == 403 {
			refused, last = refused+1, i
		}
		if i%10 == 9 {
			c.Advance(30 * time.Second)
		}
	}
	t.Logf("%d of %d regulars were refused once before the rule was paused", refused, len(c.regulars))
	if refused == 0 || last > 30 {
		t.Errorf("refused %d, the last being visitor %d", refused, last)
	}
	c.extra = func(v *Visitor, _ *rand.Rand) []int { return []int{buy(v)} }
	c.codes = map[int]int{}
	c.live(3)
	if c.codes[403] != 0 {
		t.Errorf("still refusing people: %v%s", c.codes, c.rules())
	}
	for _, v := range c.regulars {
		if s := c.Proxy.Stage(v.Addr); s > 1 {
			t.Errorf("%s was pushed to stage %d", v.Addr, s)
		}
	}
	if m := c.mode(rule); m != policy.Block {
		t.Errorf("three days later the rule is in %s%s", m, c.rules())
	}
	if constrained["cart quantity"](c.Visitor("198.51.100.77", false), "1'") != 403 {
		t.Error("the field is unprotected")
	}
}

func TestTunerStops(t *testing.T) {
	c := newTown(t, 80)
	c.live(8)
	before := constrained["login email"](c.Visitor("198.51.100.1", false), "' or 1=1--")
	c.codes = map[int]int{}
	for range 5 {
		Crowd(len(c.regulars), func(i int) { c.count(c.regulars[i].Shopping(rand.New(rand.NewPCG(uint64(i), 5)))) })
		if err := c.Pass(day); err != nil {
			t.Fatal(err)
		}
	}
	after := constrained["login email"](c.Visitor("198.51.100.2", false), "' or 1=1--")
	if before != 403 || after != 403 || c.codes[403] != 0 {
		t.Errorf("before %d, after %d, ordinary %v", before, after, c.codes)
	}
}

// The tuner and the proxy share files while both are at work.
func TestTunerWorksWhileTheShopIsBusy(t *testing.T) {
	w := world(t, noRules)
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for g := range 4 {
		wg.Go(func() {
			v := w.Visitor(fmt.Sprintf("10.9.%d.1", g), true)
			for i := 0; ; i++ {
				select {
				case <-stop:
					return
				default:
					for _, c := range v.Shopping(rand.New(rand.NewPCG(uint64(g), uint64(i)))) {
						if c == 503 || c == 502 {
							t.Errorf("status %d", c)
						}
					}
				}
			}
		})
	}
	for range 12 {
		if err := w.Step(6 * time.Hour); err != nil {
			t.Error(err)
		}
		w.Tuner.Freeze(false)
		w.Tuner.Status()
	}
	close(stop)
	wg.Wait()
}
