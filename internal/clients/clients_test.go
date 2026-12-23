package clients

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

var t0 = time.Date(2026, 12, 21, 9, 0, 0, 0, time.UTC)

func ids(trusted ...string) *Identifier {
	var ps []netip.Prefix
	for _, s := range trusted {
		ps = append(ps, netip.MustParsePrefix(s))
	}
	return NewIdentifier([]byte("key"), ps, "")
}

func req(addr string, hdr ...string) *http.Request {
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = netip.AddrPortFrom(netip.MustParseAddr(addr), 1234).String()
	for i := 0; i+1 < len(hdr); i += 2 {
		r.Header.Add(hdr[i], hdr[i+1])
	}
	return r
}

// settle makes a client established and returns the time at which it is.
func settle(tr *Tracker, id Identity) time.Time {
	for i := range 20 {
		tr.Success(id, t0.Add(time.Duration(i)*time.Minute))
	}
	return t0.Add(25 * time.Hour)
}

func TestSuspicionDecays(t *testing.T) {
	tr, id := NewTracker(100), ids().Identify(req("192.0.2.1"), t0)
	tr.Charge(id, Evidence{Kind: "x", Points: 10}, t0)
	for after, want := range map[time.Duration]int{0: 1, 30 * time.Minute: 1, time.Hour: 0} {
		if got := tr.Decide(id, t0.Add(after)).Stage; got != want {
			t.Errorf("after %v: stage %d, want %d", after, got, want)
		}
	}
}

func TestStagesClimb(t *testing.T) {
	tr, id := NewTracker(100), ids().Identify(req("192.0.2.1"), t0)
	for i, want := range []int{0, 1, 1, 2, 2, 2, 3} { // 4, 8, 12, 16, 20, 24, 30+
		p := 4.0
		if i == 6 {
			p = 6
		}
		tr.Charge(id, Evidence{Kind: "x", Points: p}, t0)
		if got := tr.Decide(id, t0).Stage; got != want {
			t.Errorf("step %d: stage %d, want %d", i, got, want)
		}
	}
}

func TestCapLimitsWeakEvidence(t *testing.T) {
	tr, id := NewTracker(100), ids().Identify(req("192.0.2.1"), t0)
	for range 500 {
		tr.Charge(id, Evidence{Kind: "backstop", Points: 10, Cap: 3}, t0)
	}
	if got := tr.Decide(id, t0).Stage; got != 3 {
		t.Fatalf("stage %d, want 3", got)
	}
}

func TestLongBlocksDouble(t *testing.T) {
	tr, id := NewTracker(100), ids().Identify(req("192.0.2.1"), t0)
	now := t0
	for i, want := range []time.Duration{1, 2, 4, 8, 16, 32, 64, 128, 168, 168} {
		tr.Charge(id, Evidence{Kind: "tamper", Stage: 5}, now)
		d := tr.Decide(id, now)
		if d.Stage != 5 || d.Until.Sub(now) != want*time.Hour {
			t.Fatalf("block %d: stage %d for %v, want %v", i, d.Stage, d.Until.Sub(now), want*time.Hour)
		}
		now = d.Until
		if got := tr.Decide(id, now).Stage; got != 2 {
			t.Fatalf("after block %d: stage %d, want 2", i, got)
		}
	}
}

func TestShortBlock(t *testing.T) {
	tr, id := NewTracker(100), ids().Identify(req("192.0.2.1"), t0)
	tr.Charge(id, Evidence{Kind: "decoy:/.env", Stage: 4}, t0)
	if d := tr.Decide(id, t0); d.Stage != 4 || d.Until.Sub(t0) != 10*time.Minute {
		t.Fatalf("%+v", d)
	}
	// A second short block within a day is a long one.
	tr.Charge(id, Evidence{Kind: "decoy:/.git", Stage: 4}, t0.Add(time.Hour))
	if d := tr.Decide(id, t0.Add(time.Hour)); d.Stage != 5 {
		t.Fatalf("repeat: %+v", d)
	}
}

func TestEstablishedKeepWorkingBehindABlockedAddress(t *testing.T) {
	tr, in := NewTracker(100), ids()
	good := in.Identify(req("192.0.2.1", "Cookie", CookieName+"="+in.Issue(t0, false)), t0)
	now := settle(tr, good)
	if !tr.Decide(good, now).Established {
		t.Fatal("client should be established")
	}
	fresh := in.Identify(req("192.0.2.1", "Cookie", CookieName+"="+in.Issue(now, false)), now)
	tr.Charge(in.Identify(req("192.0.2.1"), now), Evidence{Kind: "tamper", Stage: 5}, now)
	if got := tr.Decide(good, now).Stage; got != 0 {
		t.Errorf("established neighbour at stage %d", got)
	}
	if got := tr.Decide(fresh, now).Stage; got != 5 {
		t.Errorf("a new cookie should share its address's stage, got %d", got)
	}
}

func TestInventedIdentitiesGainNothing(t *testing.T) {
	tr, in := NewTracker(100), ids()
	forged := in.Issue(t0, false)
	if forged[0] == 'A' { // as one in 64 does
		forged = "B" + forged[1:]
	} else {
		forged = "A" + forged[1:]
	}
	if id := in.Identify(req("192.0.2.1", "Cookie", CookieName+"="+forged), t0); id.Kind != "addr" {
		t.Errorf("forged cookie accepted as %q", id.Kind)
	}
	for i := range 1000 {
		id := in.Identify(req("192.0.2.1", "Authorization", fmt.Sprint("Bearer ", i)), t0)
		tr.Charge(id, Evidence{Kind: "x", Points: 1}, t0)
	}
	if got := tr.Decide(in.Identify(req("192.0.2.1"), t0), t0).Stage; got < 4 {
		t.Errorf("address only reached stage %d", got)
	}
	if n := len(tr.Snapshot(t0)); n > 1 {
		t.Errorf("%d clients tracked for one address", n)
	}
}

func TestClientAddress(t *testing.T) {
	in := ids("10.0.0.0/8")
	for _, c := range []struct{ peer, xff, want string }{
		{"192.0.2.1", "198.51.100.9", "192.0.2.1"},
		{"10.0.0.1", "198.51.100.9", "198.51.100.9"},
		{"10.0.0.1", "203.0.113.5, 198.51.100.9, 10.2.2.2", "198.51.100.9"},
		{"10.0.0.1", "198.51.100.9:55123", "198.51.100.9"},
		{"10.0.0.1", "[2001:db8::1]:443", "2001:db8::1"},
		{"10.0.0.1", "[2001:db8::1]", "2001:db8::1"},
		{"10.0.0.1", "garbage", "10.0.0.1"},
		{"10.0.0.1", "", "10.0.0.1"},
		{"::ffff:192.0.2.1", "", "192.0.2.1"},
	} {
		r := req(c.peer)
		if c.xff != "" {
			r.Header.Set("X-Forwarded-For", c.xff)
		}
		if got := in.Identify(r, t0).IP.String(); got != c.want {
			t.Errorf("peer %s xff %q: %s, want %s", c.peer, c.xff, got, c.want)
		}
	}
	a, b := in.Identify(req("2001:db8:1:2::1"), t0), in.Identify(req("2001:db8:1:2:ffff::9"), t0)
	if a.Addr != b.Addr {
		t.Error("one IPv6 /64 should be one client")
	}
	if c := in.Identify(req("2001:db8:1:3::1"), t0); c.Addr == a.Addr || c.Net != a.Net {
		t.Error("another /64 in the same /48 is another client in the same network")
	}
}

func TestEstablishedGetOneMistake(t *testing.T) {
	tr, in := NewTracker(100), ids()
	id := in.Identify(req("192.0.2.1", "Cookie", CookieName+"="+in.Issue(t0, false)), t0)
	now := settle(tr, id)
	for range 3 { // reloading the same bad link stays one mistake
		tr.Charge(id, Evidence{Kind: "decoy:/.env", Stage: 4}, now)
		if got := tr.Decide(id, now).Stage; got != 1 {
			t.Fatalf("first decoy: stage %d, want 1", got)
		}
	}
	tr.Charge(id, Evidence{Kind: "decoy:/.git/config", Stage: 4}, now)
	if got := tr.Decide(id, now).Stage; got != 4 {
		t.Fatalf("second decoy: stage %d, want 4", got)
	}
}

func TestRateLimit(t *testing.T) {
	tr, id := NewTracker(100), ids().Identify(req("192.0.2.1"), t0)
	n := 0
	for range 200 {
		if tr.Allow(id, t0) {
			n++
		}
	}
	if n != 60 {
		t.Errorf("%d allowed at once, want 60", n)
	}
	later := t0.Add(2 * time.Second)
	if !tr.Allow(id, later) || !tr.Allow(id, later) || tr.Allow(id, later) {
		t.Error("allowance should refill at one a second")
	}
}

func TestRestart(t *testing.T) {
	tr, in := NewTracker(100), ids()
	bad := in.Identify(req("192.0.2.1"), t0)
	good := in.Identify(req("192.0.2.2"), t0)
	now := settle(tr, good)
	tr.Charge(bad, Evidence{Kind: "tamper", Stage: 5}, now)
	path := filepath.Join(t.TempDir(), "clients.json")
	if err := tr.Save(path, now); err != nil {
		t.Fatal(err)
	}
	again := NewTracker(100)
	if err := again.Load(path); err != nil {
		t.Fatal(err)
	}
	if again.Decide(bad, now).Stage != 5 || !again.Decide(good, now).Established {
		t.Fatal("state lost across restart")
	}
	if err := NewTracker(1).Load(filepath.Join(t.TempDir(), "none.json")); err != nil {
		t.Fatalf("a first run has no file: %v", err)
	}
}

func TestUnblock(t *testing.T) {
	tr, in := NewTracker(100), ids()
	id := in.Identify(req("192.0.2.1", "Cookie", CookieName+"="+in.Issue(t0, false)), t0)
	tr.Success(id, t0)
	tr.Charge(id, Evidence{Kind: "tamper", Stage: 5}, t0)
	if !tr.Unblock(id.Key) || tr.Decide(id, t0).Stage != 0 {
		t.Fatal("still blocked")
	}
	if tr.Unblock("a_nope") {
		t.Fatal("unknown client reported as unblocked")
	}
}

func TestEvictionKeepsWhoMatters(t *testing.T) {
	tr, in := NewTracker(200), ids()
	bad, good := in.Identify(req("192.0.2.1"), t0), in.Identify(req("192.0.2.2"), t0)
	now := settle(tr, good)
	tr.Charge(bad, Evidence{Kind: "tamper", Stage: 5}, now)
	for i := range 5000 {
		tr.Success(in.Identify(req(fmt.Sprintf("10.%d.%d.1", i/250, i%250)), now), now)
	}
	if n := tr.Len(); n > 200 {
		t.Errorf("%d clients held, limit 200", n)
	}
	if tr.Decide(bad, now).Stage != 5 || !tr.Decide(good, now).Established {
		t.Error("blocked or established client evicted")
	}
}

func TestAForgivenMistakeCostsNeighboursNothing(t *testing.T) {
	tr, in := NewTracker(100), ids()
	id := in.Identify(req("192.0.2.1", "Cookie", CookieName+"="+in.Issue(t0, false)), t0)
	for i := range 20 {
		tr.Success(id, t0.Add(time.Duration(i)*time.Minute))
	}
	now := t0.Add(25 * time.Hour)
	for range 10 {
		tr.Charge(id, Evidence{Kind: "decoy:/.env", Stage: 4}, now)
	}
	if got := tr.Decide(in.Identify(req("192.0.2.1"), now), now).Stage; got != 0 {
		t.Fatalf("a newcomer at the same address is at stage %d", got)
	}
}

func TestInventedTokensAreLimitedPerAddress(t *testing.T) {
	tr, in := NewTracker(100_000), ids()
	for i := range 5000 {
		tr.Success(in.Identify(req("192.0.2.1", "Authorization", fmt.Sprint("Bearer ", i)), t0), t0)
	}
	if n := tr.Len(); n > 101 {
		t.Errorf("one address holds %d records", n)
	}
	later := t0.Add(2 * time.Hour)
	id := in.Identify(req("192.0.2.1", "Authorization", "Bearer real"), later)
	before := tr.Len()
	tr.Success(id, later)
	if tr.Len() != before+1 {
		t.Error("the limit should ease with time")
	}
}

func TestOldRecordsExpire(t *testing.T) {
	tr, in := NewTracker(100), ids()
	passer, regular, bad := in.Identify(req("192.0.2.1"), t0), in.Identify(req("192.0.2.2"), t0), in.Identify(req("192.0.2.3"), t0)
	tr.Success(passer, t0)
	now := settle(tr, regular)
	tr.Success(regular, now)
	tr.Charge(bad, Evidence{Kind: "tamper", Stage: 5}, t0)
	path := filepath.Join(t.TempDir(), "c.json")
	if err := tr.Save(path, t0.Add(5*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if tr.Len() != 2 {
		t.Errorf("%d records after 5 days, want the regular and the offender", tr.Len())
	}
	if err := tr.Save(path, t0.Add(90*24*time.Hour)); err != nil || tr.Len() != 0 {
		t.Errorf("%d records after 90 days (%v)", tr.Len(), err)
	}
}

// Saving happens every minute, so it must not hold up visitors.
func TestSavingDoesNotStallRequests(t *testing.T) {
	tr, in := NewTracker(200_000), ids()
	for i := range 150_000 {
		tr.Success(in.Identify(req(fmt.Sprintf("10.%d.%d.%d", i>>16, i>>8&255, i&255)), t0), t0)
	}
	id := in.Identify(req("192.0.2.1"), t0)
	done := make(chan error, 1)
	go func() { done <- tr.Save(filepath.Join(t.TempDir(), "c.json"), t0) }()
	var worst time.Duration
	for {
		select {
		case err := <-done:
			if err != nil {
				t.Fatal(err)
			}
			if worst > 100*slowdown*time.Millisecond {
				t.Errorf("a request waited %v", worst)
			}
			return
		default:
			at := time.Now()
			tr.Decide(id, t0)
			worst = max(worst, time.Since(at))
		}
	}
}

func TestUnblockReachesEveryRecord(t *testing.T) {
	tr, in := NewTracker(100), ids()
	id := in.Identify(req("192.0.2.1", "Cookie", CookieName+"="+in.Issue(t0, false)), t0)
	tr.Charge(id, Evidence{Kind: "tamper", Stage: 5}, t0)
	if !tr.Unblock(id.Addr) || tr.Decide(id, t0).Stage != 0 {
		t.Error("releasing an address should release the browsers behind it")
	}
	tok := in.Identify(req("192.0.2.2", "Authorization", "Bearer x"), t0)
	tr.Charge(tok, Evidence{Kind: "decoy:/.env", Stage: 4}, t0)
	if !tr.Unblock(tok.Key) || tr.Decide(tok, t0).Stage != 0 {
		t.Error("the ID that explain shows for a token should work")
	}
}

func TestCookieRemembersBait(t *testing.T) {
	in := ids()
	for _, want := range []bool{true, false} {
		if id := in.Identify(req("192.0.2.1", "Cookie", CookieName+"="+in.Issue(t0, want)), t0); id.Kind != "cookie" || id.Baited != want {
			t.Errorf("%+v, want baited %t", id, want)
		}
	}
}

func TestConcurrentUse(t *testing.T) {
	tr, in := NewTracker(100), ids()
	var wg sync.WaitGroup
	for g := range 50 {
		wg.Go(func() {
			for i := range 200 {
				id := in.Identify(req(fmt.Sprintf("10.0.%d.%d", g%5, i)), t0)
				tr.Success(id, t0)
				tr.Charge(id, Evidence{Kind: "x", Points: 1}, t0)
				tr.Decide(id, t0)
				tr.Allow(id, t0)
			}
		})
	}
	wg.Wait()
}

// What one person at an address does isn't held against the others there, also
// when so many have come by that there is no room to remember this one.
func TestChargeForOneself(t *testing.T) {
	x, now := ids(), time.Date(2026, 5, 4, 9, 0, 0, 0, time.UTC)
	tr := NewTracker(1000)
	known := map[int]Identity{}
	from := func(n int) Identity {
		if _, ok := known[n]; !ok {
			known[n] = x.Identify(req("203.0.113.9", "Cookie", CookieName+"="+x.Issue(now, false)), now)
		}
		return known[n]
	}
	bad := Evidence{Kind: "x", Points: 30, Cap: 4}
	for range 5 {
		tr.ChargeSelf(from(0), bad, now)
	}
	if one, other := tr.Decide(from(0), now).Stage, tr.Decide(from(1), now).Stage; one < 4 || other != 0 {
		t.Errorf("stages %d and %d", one, other)
	}
	for n := range newPerHour {
		tr.Success(from(n), now)
	}
	for range 5 {
		tr.ChargeSelf(from(500), bad, now)
	}
	if s := tr.Decide(from(1), now).Stage; s != 1 {
		t.Errorf("stage %d", s)
	}
}
