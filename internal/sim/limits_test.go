package sim

import (
	"fmt"
	"math/rand/v2"
	"testing"
	"time"

	"openwaf/internal/config"
	"openwaf/internal/policy"
)

// limitsTown is a shop where people look at products and sign in with an account
// of their own, sometimes with a typo. The shop says 200 to a wrong password.
func limitsTown(t *testing.T, tweak ...func(*config.Config)) *town {
	c := newTown(t, 120, append(tweak, noRules, func(c *config.Config) { c.LoginFailure = "status=200" })...)
	c.extra = func(v *Visitor, rng *rand.Rand) (seen []int) {
		for range 1 + rng.IntN(6) {
			seen = append(seen, v.Get(fmt.Sprint("/product/", 1+rng.IntN(10_000))))
		}
		if rng.IntN(3) == 0 {
			seen = append(seen, v.Post("/login", "email", "typo-"+v.Addr+"@example.com", "password", "oops"))
		}
		return append(seen, v.Post("/login", "email", v.Addr+"@example.com", "password", "right"))
	}
	c.live(6)
	if n := c.codes[403] + c.codes[429]; n > 0 {
		t.Fatalf("%d ordinary requests refused while learning: %v", n, c.codes)
	}
	if m := c.Proxy.Policy().Items["/product/{int}"].Max; m < 25 || m > 60 {
		t.Fatalf("a limit of %d on products\n%v", m, c.Proxy.Policy().Items)
	}
	return c
}

// Twenty addresses, each going through its part of the list until it is blocked.
func (c *town) twenty(try func(v *Visitor, n int) int) (through int) {
	bots := make([]*Visitor, 20)
	for i := range bots {
		bots[i] = c.Visitor(fmt.Sprintf("198.18.%d.7", i), i%2 == 0)
	}
	for n, blocked := 0, 0; blocked < len(bots) && n < 10_000; n++ {
		if n%len(bots) == 0 {
			blocked = 0
			c.Advance(time.Second)
		}
		switch try(bots[n%len(bots)], n) {
		case 200, 303:
			through++
		case 403:
			blocked++
		}
	}
	return
}

func TestLimitsInAShop(t *testing.T) {
	c := limitsTown(t)
	got := c.twenty(func(v *Visitor, n int) int { return v.Get(fmt.Sprint("/product/", n+1)) })
	t.Logf("20 addresses got %d of 10,000 products before they were blocked", got)
	if m := c.Proxy.Policy().Items["/product/{int}"].Max; got > 20*(m+1) { // one more before they have a cookie
		t.Errorf("%d products, with a limit of %d", got, m)
	}
	c.Advance(26 * time.Hour)
	got = c.twenty(func(v *Visitor, n int) int {
		if n%600 == 599 { // now and then someone else signs in, or it could be that nobody can
			r := c.regulars[n/600%len(c.regulars)]
			r.Post("/login", "email", r.Addr+"@example.com", "password", "right")
		}
		return v.Post("/login", "email", fmt.Sprintf("victim%d@example.com", n), "password", "leaked")
	})
	t.Logf("20 addresses tried %d of 10,000 passwords before they were blocked", got)
	if got > 500 {
		t.Errorf("%d passwords", got)
	}
	c.codes = map[int]int{}
	c.live(1)
	if n := c.codes[403] + c.codes[429]; n > 0 {
		t.Errorf("%d ordinary requests refused after the attacks: %v", n, c.codes)
	}
}

func TestBotnetInAShop(t *testing.T) {
	c := limitsTown(t)
	bots := make([]*Visitor, 1000)
	for i := range bots {
		bots[i] = c.Visitor(fmt.Sprintf("198.%d.%d.7", 18+i/250, i%250), false)
	}
	through, late, regulars, newcomers, people := 0, 0, 0, 0, 0
	const seconds = 3600
	for s := range seconds {
		for i := range 4 {
			n := s*4 + i
			if code := bots[n%1000].Post("/login", "email", fmt.Sprintf("victim%d@example.com", n), "password", "leaked"); code == 200 {
				if through++; s >= seconds/2 {
					late++
				}
			}
		}
		if s%10 == 0 {
			v := c.regulars[s/10%len(c.regulars)]
			if code := v.Post("/login", "email", v.Addr+"@example.com", "password", "right"); code != 303 {
				regulars++
			}
			people++
			if code := c.Visitor(fmt.Sprintf("172.31.%d.%d", s/10%250, s/2500), true).Post("/login", "email", fmt.Sprintf("new%d@example.com", s), "password", "right"); code != 303 {
				newcomers++
			}
		}
		c.Advance(time.Second)
	}
	t.Logf("%d of %d tries got through in an hour, %d of them in the last half; %d regulars and %d newcomers of %d each had to wait", through, seconds*4, late, regulars, newcomers, people)
	// About 200 people sign in at the same moment every six hours, so that is
	// normal for ten minutes. Twice that, for half an hour, is the most.
	if regulars > 0 || newcomers > people/50 || late > 3*2*200 {
		t.Error("that isn't good enough")
	}
}

func TestLimitsWhenSwitchedOff(t *testing.T) {
	c := newTown(t, 30, noRules, func(c *config.Config) { c.Limits = false })
	c.live(5)
	v := c.Visitor("198.18.1.1", false)
	for n := range 200 {
		if code := v.Get(fmt.Sprint("/product/", n)); code != 200 {
			t.Fatal(code)
		}
	}
	if m := c.Proxy.Policy().Items; len(m) > 0 {
		t.Errorf("%v", map[string]policy.Items(m))
	}
}
