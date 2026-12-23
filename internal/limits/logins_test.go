package limits

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var t0 = time.Date(2026, 5, 4, 9, 0, 0, 0, time.UTC)

type bench struct {
	*Logins
	now time.Time
	n   int
}

func mail(n uint64) []Name { return []Name{{"email", 1, n}} }

// newBench is a page where someone has signed in before.
func newBench() *bench {
	b := &bench{Logins: NewLogins(), now: t0.Add(-day)}
	b.signIn("first", "first", true, false, "x")
	b.wait(time.Hour)
	b.signIn("first", "first", true, false, "x")
	b.now = t0
	return b
}

func (b *bench) wait(d time.Duration) { b.now = b.now.Add(d) }

func code(s string) (h uint64) {
	for _, c := range []byte(s) {
		h = h*1099511628211 + uint64(c) + 1
	}
	return h
}

// signIn tries once, with a password that nobody used before unless one is given.
func (b *bench) signIn(who, account string, works, regular bool, password ...string) (why string, stuffing bool) {
	b.n++
	secret := fmt.Sprint(account, password, b.n)
	if len(password) > 0 {
		secret = account + password[0]
	}
	net, _, _ := strings.Cut(who, "/")
	t := Try{Who: who, Addr: who, Net: "n_" + net, Regular: regular, Names: mail(code(account)), Password: code(secret), Page: "POST /login"}
	if regular {
		t.Who = "c_" + account
	}
	if why = b.Ask(t, b.now); why != "" {
		return why, false
	}
	how := Denied
	if works {
		how = Worked
	}
	return "", b.Done(t, how, b.now)
}

func TestStuffingFromOneAddress(t *testing.T) {
	b, caught := newBench(), 0
	for n := range 12 {
		if _, s := b.signIn("a", fmt.Sprint("victim", n), false, false); s {
			caught++
		}
		b.wait(20 * time.Second)
	}
	if caught != 8 { // from the fifth account on
		t.Errorf("charged %d times", caught)
	}
	// Signing in to an account of one's own doesn't help.
	b, caught = newBench(), 0
	for n := range 30 {
		b.signIn("a", "mine", true, false, "secret")
		if _, s := b.signIn("a", fmt.Sprint("victim", n), false, false); s {
			caught++
		}
	}
	if caught < 6 { // which is a block, and by then they have to take turns
		t.Errorf("charged %d times when mixed with successes", caught)
	}
}

func TestOfficeOnMondayMorning(t *testing.T) {
	b := newBench()
	for n := range 400 { // one address; one in five mistypes, some twice
		who := fmt.Sprint("person", n)
		for range map[bool]int{true: 1 + n%2, false: 0}[n%5 == 0] {
			if why, s := b.signIn("office", who, false, false); why != "" || s {
				t.Fatalf("%d: %q %t", n, why, s)
			}
		}
		if why, s := b.signIn("office", who, true, false); why != "" || s {
			t.Fatalf("%d: %q %t", n, why, s)
		}
		b.wait(3 * time.Second)
	}
}

func TestForgottenPassword(t *testing.T) {
	for _, regular := range []bool{true, false} {
		b := newBench()
		for n := range 10 {
			if why, _ := b.signIn("a", "ann", false, regular); why != "" {
				t.Fatalf("try %d: %s", n, why)
			}
			b.wait(10 * time.Second)
		}
		if why, _ := b.signIn("a", "ann", true, regular); why != Again {
			t.Errorf("guessing goes on: %q", why)
		}
		if why, _ := b.signIn("a", "bob", true, regular); why != "" {
			t.Errorf("someone else there: %q", why)
		}
		b.wait(time.Minute)
		if why, _ := b.signIn("a", "ann", true, regular); why != "" {
			t.Errorf("after waiting: %q", why)
		}
		if why, _ := b.signIn("a", "ann", true, regular); why != "" {
			t.Errorf("once signed in: %q", why)
		}
	}
}

// A program with an old password isn't guessing.
func TestSamePasswordAgain(t *testing.T) {
	b := newBench()
	for n := range 500 {
		for i := range 8 {
			if why, s := b.signIn("a", fmt.Sprint("program", i), false, false, "old"); why != "" || s && n > 0 {
				t.Fatalf("%d: %q %t", n, why, s)
			}
		}
		b.wait(time.Second)
	}
	if b.pages["POST /login"].guarded(b.now) {
		t.Error("the page is guarded")
	}
}

func TestOneAccountFromEverywhere(t *testing.T) {
	b := newBench()
	b.signIn("home", "ann", true, true)
	b.signIn("phone", "ann", true, false, "hers")
	through := 0
	for n := range 600 { // ten a second, each from another address
		if why, _ := b.signIn(fmt.Sprint("bot", n), "ann", false, false); why == "" {
			through++
		}
		b.wait(time.Second)
	}
	if through > underAttack+6*11+11 { // six a minute from addresses that are new to it
		t.Errorf("%d tries got through in ten minutes", through)
	}
	for _, x := range []struct {
		who     string
		regular bool
	}{{"home", true}, {"phone", false}} { // she has been there before
		if why, _ := b.signIn(x.who, "ann", true, x.regular, "hers"); why != "" {
			t.Errorf("%s: %s", x.who, why)
		}
	}
	if why, _ := b.signIn("new", "bob", true, false); why != "" && why != Crowded {
		t.Errorf("other accounts: %q", why)
	}
}

// crowd signs people in the way they do on an ordinary day.
func (b *bench) crowd(t *testing.T, day, perTen int, d time.Duration) (refused int) {
	for n := range int(d/slot) * perTen {
		who := fmt.Sprintf("p%d-%d", day, n)
		if n%6 == 0 {
			if why, _ := b.signIn(who, who, false, false); why != "" {
				refused++
			}
		}
		if why, _ := b.signIn(who, who, true, n%2 == 0); why != "" {
			refused++
		}
		b.wait(slot / time.Duration(perTen))
	}
	return
}

func TestBotnet(t *testing.T) {
	b := newBench()
	for day := range 5 {
		if n := b.crowd(t, day, 40, 3*time.Hour); n > 0 {
			t.Fatalf("%d refused on an ordinary day", n)
		}
		b.wait(21 * time.Hour)
	}
	normal := b.pages["POST /login"].normal
	if normal < 25 || normal > 55 { // the regulars' failures don't count, their successes do
		t.Fatalf("normal is %d", normal)
	}
	// A thousand addresses, two accounts each per hour, so none stands out.
	through, regulars, newcomers := 0, 0, 0
	const minutes = 120
	for m := range minutes {
		for s := range 60 {
			for i := range 5 {
				n := (m*60+s)*5 + i
				if why, _ := b.signIn(fmt.Sprint("bot", n%1000), fmt.Sprint("victim", n), false, false); why == "" && m >= 20 {
					through++
				}
			}
			if s%15 == 0 {
				if why, _ := b.signIn("home", fmt.Sprint("regular", m, s), true, true); why != "" {
					regulars++
				}
				if why, _ := b.signIn(fmt.Sprint("new", m, s), fmt.Sprint("newcomer", m, s), true, false); why != "" && m >= 20 {
					newcomers++
				}
			}
			b.wait(time.Second)
		}
	}
	if perTen := through / ((minutes - 20) / 10); perTen > 2*normal+2 {
		t.Errorf("%d tries per ten minutes got through, normal is %d", perTen, normal)
	}
	if regulars > 0 || newcomers > 0 {
		t.Errorf("%d regulars and %d newcomers had to wait", regulars, newcomers)
	}
	b.wait(25 * time.Minute)
	if b.pages["POST /login"].guarded(b.now) {
		t.Error("still guarded long after the attack")
	}
	if got := b.pages["POST /login"].normal; got != normal {
		t.Errorf("the attack changed what is normal from %d to %d", normal, got)
	}
}

func TestBusyDayIsNoAttack(t *testing.T) {
	b := newBench()
	for day := range 4 {
		b.crowd(t, day, 10, time.Hour)
		b.wait(23 * time.Hour)
	}
	if n := b.crowd(t, 9, 600, time.Hour); n > 0 { // sixty times as busy
		t.Errorf("%d refused", n)
	}
}

func TestSignInIsBroken(t *testing.T) {
	b := newBench()
	regular := func(n int, works bool) {
		b.signIn(fmt.Sprintf("home%d", n%30), fmt.Sprint("regular", n%30), works, true, "the same as always")
	}
	for n := range 30 {
		regular(n, true)
	}
	b.signIn("office", "someone there", true, false)
	b.wait(30 * time.Minute)
	for n := range 300 { // nobody gets in, whoever they are
		regular(n, false)
		if why, s := b.signIn("office", fmt.Sprint("person", n), false, false); (why != "" && why != Crowded) || s {
			t.Fatalf("%d: %q %t", n, why, s)
		}
		b.wait(time.Second)
	}
	// Once it works again, everyone is back in soon.
	waited := 0
	for n := range 60 {
		regular(n, true)
		if why, _ := b.signIn("office", fmt.Sprint("person", n), true, false); why != "" {
			waited++
		}
		b.wait(10 * time.Second)
	}
	if waited > 10 {
		t.Errorf("%d of 60 had to wait after that", waited)
	}
}

// One regular who fails doesn't make the page broken, nor do several who never
// signed in.
func TestAttackersCantPretendItIsBroken(t *testing.T) {
	b, through := newBench(), 0
	b.signIn("evil", "mine", true, true)
	for n := range 60 {
		t := Try{Who: "c_mine", Addr: "evil", Net: "n_evil", Regular: true, Names: mail(uint64(n + 1)), Password: uint64(n + 1), Page: "POST /login"}
		if b.Ask(t, b.now) == "" {
			b.Done(t, Denied, b.now)
			through++
		}
		b.signIn(fmt.Sprint("friend", n), fmt.Sprint("nobody", n), false, true)
		b.wait(time.Second)
	}
	if through > 20 {
		t.Errorf("%d of 60 got through", through)
	}
	// Not even with friends who all have a clean record, on a quiet night.
	b, through = newBench(), 0
	for n := range 60 {
		for i := range 5 {
			b.signIn(fmt.Sprint("friend", i), fmt.Sprint("victim", i, n), false, true)
		}
		x := Try{Who: "evil", Addr: "evil", Net: "n_evil", Known: true, Names: mail(uint64(n + 1)), Password: uint64(n + 1), Page: "POST /login"}
		if b.Ask(x, b.now) == "" && b.Done(x, Denied, b.now) {
			through++
		}
		if n%10 == 9 { // someone else, which shows that it works
			b.signIn("home", fmt.Sprint("ann", n), true, false)
		}
		b.wait(time.Second)
	}
	if through < 6 {
		t.Errorf("charged %d times", through)
	}
	// Strangers aren't excused, even when it does look broken.
	b = newBench()
	for n := range 3 {
		b.signIn(fmt.Sprint("net", n), fmt.Sprint("own", n), true, true, "x")
	}
	b.wait(30 * time.Minute)
	caught := 0
	for n := range 20 {
		b.signIn(fmt.Sprint("net", n%3), fmt.Sprint("own", n%3), false, true, "x")
		if _, s := b.signIn("evil", fmt.Sprint("victim", n), false, false); s {
			caught++
		}
		b.wait(time.Second)
	}
	if caught < 6 {
		t.Errorf("a stranger is charged %d times", caught)
	}
}

func TestAtTheSameTime(t *testing.T) {
	b, through := newBench(), 0
	for n := range 200 {
		if b.Ask(Try{Who: "a", Addr: "a", Net: "n", Names: mail(uint64(n + 1)), Password: uint64(n + 1), Page: "p"}, b.now) == "" {
			through++
		}
	}
	if through != maxUnderway {
		t.Errorf("%d under way at once", through)
	}
	same := Try{Who: "b", Addr: "b", Net: "n", Names: mail(7), Password: 7, Page: "p"}
	for range 200 { // a program that has the right password
		if why := b.Ask(same, b.now); why != "" {
			t.Fatal(why)
		}
	}
	for n := range 10 {
		b.Done(Try{Who: "a", Addr: "a", Net: "n", Names: mail(uint64(n + 1)), Password: uint64(n + 1), Page: "p"}, Unknown, b.now)
	}
	if why := b.Ask(Try{Who: "a", Addr: "a", Net: "n", Names: mail(99), Password: 99, Page: "p"}, b.now); why != "" {
		t.Error("answers we can't read count as failures:", why)
	}
}

func TestNormalSurvivesARestart(t *testing.T) {
	b, path := newBench(), filepath.Join(t.TempDir(), "logins.json")
	for day := range 5 {
		b.crowd(t, day, 40, time.Hour)
		b.wait(23 * time.Hour)
	}
	if err := b.Save(path); err != nil {
		t.Fatal(err)
	}
	l := NewLogins()
	if err := l.Load(path); err != nil || l.pages["POST /login"] == nil || l.pages["POST /login"].normal != b.pages["POST /login"].normal {
		t.Errorf("%v %+v", err, l.pages["POST /login"])
	}
	if err := NewLogins().Load(filepath.Join(t.TempDir(), "none")); err != nil {
		t.Error(err)
	}
}

func TestMemoryIsBounded(t *testing.T) {
	b := newBench()
	for n := range 200_000 {
		tr := Try{Who: fmt.Sprint("a", n), Addr: fmt.Sprint("a", n), Net: fmt.Sprint("n", n/9), Names: mail(uint64(n + 1)), Password: uint64(n + 1), Page: fmt.Sprint("p", n%5000)}
		if b.Ask(tr, b.now) == "" {
			b.Done(tr, Denied, b.now)
		}
	}
	if len(b.visitors) > maxVisitors || len(b.accounts) > maxAccounts || len(b.pages) > maxPages {
		t.Errorf("%d visitors, %d accounts, %d pages", len(b.visitors), len(b.accounts), len(b.pages))
	}
}

func TestSomeGiveUp(t *testing.T) {
	b := newBench()
	for n := range 200 {
		who := fmt.Sprint("person", n)
		if why, s := b.signIn("office", who, n%4 != 0, false); why != "" || s { // one in four never gets in
			t.Fatalf("%d: %q %t", n, why, s)
		}
		b.wait(10 * time.Second)
	}
}

// Bots that sign in to an account of their own as often as they guess.
func TestBotnetWithAnAccount(t *testing.T) {
	b, early, late := newBench(), 0, 0
	for n := range 6000 { // each may fail twice before it has to queue
		who := fmt.Sprint("bot", n%401)
		b.signIn(who, "mine", true, false, "secret")
		if why, _ := b.signIn(who, fmt.Sprint("victim", n), false, false); why == "" {
			if n < 400 {
				early++
			} else if n >= 5600 {
				late++
			}
		}
		b.wait(time.Second)
	}
	if early > 280 || late > 60 {
		t.Errorf("%d of the first 400 and %d of the last got through", early, late)
	}
}

// People who sign in every day with the same password show that all is well.
func TestSameRegularsEveryDay(t *testing.T) {
	b := newBench()
	for day := range 12 { // half days
		for n := range 100 {
			who := fmt.Sprint("person", n)
			if n%4 == 0 {
				if why, _ := b.signIn("new"+who+fmt.Sprint(day), "x"+who, false, false); why != "" {
					t.Fatalf("day %d, %d: %s", day, n, why)
				}
			}
			if why, _ := b.signIn(who, who, true, n%2 == 0, "always the same"); why != "" {
				t.Fatalf("day %d, %d: %s", day, n, why)
			}
			b.wait(time.Second)
		}
		b.wait(12 * time.Hour)
	}
	if n := b.pages["POST /login"].normal; n < 100 {
		t.Errorf("normal is %d", n)
	}
}

// A crowd on the first day, before anything is known. Half of them mistype.
func TestCrowdOnTheFirstDay(t *testing.T) {
	b := newBench()
	for n := range 500 {
		who := fmt.Sprint("person", n)
		for _, works := range [][]bool{{true}, {false, true}, {false, false, true}, {false, true}}[n%4] {
			if why, _ := b.signIn(who, who, works, false); why != "" {
				t.Fatalf("person %d: %s", n, why)
			}
		}
	}
}

// Where nobody has ever signed in, a page that asks for a password again may
// mean that all went well.
func TestPageThatAlwaysAsks(t *testing.T) {
	l := NewLogins()
	for n := range 100 {
		x := Try{Who: "admin", Addr: "admin", Net: "n", Names: mail(uint64(n + 1)), Password: uint64(n + 1), Page: "POST /users/new"}
		if why := l.Ask(x, t0); why != "" || l.Done(x, Asked, t0) {
			t.Fatalf("user %d: %q", n, why)
		}
	}
}

// Some send you back to the same page once you are in, and ask again otherwise.
func TestBackToTheSamePage(t *testing.T) {
	l, stuffing, now := NewLogins(), 0, t0
	try := func(who string, n int, how Outcome) {
		x := Try{Who: who, Addr: who, Net: who, Names: mail(uint64(n + 1)), Password: code(fmt.Sprint(n, how)), Page: "POST /my-account"}
		if how == Sent {
			x.To, x.Follows = []Part{{Shape: "/my-account"}}, []string{"here"}
		} else {
			x.Leaves = []string{"here"}
		}
		if why := l.Ask(x, now); why != "" {
			if who == "office" {
				t.Fatalf("%s %d: %s", who, n, why)
			}
			return
		}
		if l.Done(x, how, now) {
			stuffing++
		}
	}
	for _, home := range []string{"a", "b", "c"} { // so that it is clear how the page answers
		try(home, 1000, Asked)
	}
	for n := range 120 {
		if n%3 == 0 {
			try("office", n%60, Asked)
		}
		try("office", n%60, Sent)
		now = now.Add(5 * time.Second)
	}
	if stuffing > 0 {
		t.Errorf("an office is charged %d times", stuffing)
	}
	for n := range 12 {
		try("attacker", 100+n, Asked)
	}
	if stuffing < 6 {
		t.Errorf("an attacker is charged %d times", stuffing)
	}
}

// Someone who keeps failing for an account doesn't take the owner's turn, and a
// network full of addresses doesn't take everyone's.
func TestOthersKeepTheirTurn(t *testing.T) {
	b := newBench()
	for n := range 60 {
		b.signIn(fmt.Sprint("bot", n), "ann", false, false)
	}
	owner := 0
	for n := range 600 {
		b.signIn("bot1", "ann", false, false)
		if n%60 == 30 {
			if why, _ := b.signIn(fmt.Sprint("hotel", n), "ann", true, false); why != "" {
				owner++
			}
		}
		b.wait(time.Second)
	}
	if owner > 0 {
		t.Errorf("the owner had to wait %d of 10 times", owner)
	}
	b = newBench()
	newcomers := 0
	for n := range 6000 {
		b.signIn(fmt.Sprint("evil/", n), fmt.Sprint("victim", n), false, false)
		if n%100 == 50 {
			if why, _ := b.signIn(fmt.Sprint("new", n), fmt.Sprint("new", n), true, false); why != "" {
				newcomers++
			}
		}
		b.wait(100 * time.Millisecond)
	}
	if newcomers > 0 {
		t.Errorf("%d of 60 newcomers had to wait", newcomers)
	}
}

func TestSchoolClass(t *testing.T) {
	b := newBench()
	for n := range 30 { // all press the button at once
		if why := b.Ask(Try{Who: "school", Addr: "school", Net: "n", Names: mail(uint64(n + 1)), Password: uint64(n + 1), Page: "POST /login"}, b.now); why != "" {
			t.Fatalf("pupil %d: %s", n, why)
		}
	}
}

// Another field that looks like a user name doesn't hide the real one.
func TestHiddenAmongOthers(t *testing.T) {
	b, through := newBench(), 0
	for n := range 400 {
		x := Try{Who: fmt.Sprint("bot", n), Addr: fmt.Sprint("bot", n), Net: fmt.Sprint("net", n), Names: []Name{{"username", 1, uint64(n + 1)}, {"email", 1, code("ann")}}, Password: uint64(n + 1), Page: "POST /login"}
		if b.Ask(x, b.now) == "" {
			b.Done(x, Denied, b.now)
			through++
		}
	}
	if through > 30 {
		t.Errorf("%d of 400 got through", through)
	}
}

// Staying just below what sets off the guard doesn't move what is normal.
func TestNormalIsHardToRaise(t *testing.T) {
	b := newBench()
	for day := range 30 {
		for n := range 60 {
			b.signIn(fmt.Sprint("p", day, n), fmt.Sprint("p", n), true, false)
			if normal := b.pages["POST /login"].normal; n < normal*2 {
				b.signIn(fmt.Sprint("bot", day, n), fmt.Sprint("victim", day, n), false, false)
				b.signIn(fmt.Sprint("bat", day, n), fmt.Sprint("victim", day, n), false, false)
			}
			b.wait(20 * time.Second)
		}
		b.wait(23*time.Hour + 40*time.Minute)
	}
	if n := b.pages["POST /login"].normal; n > 80 {
		t.Errorf("normal went up to %d", n)
	}
}

// Signing up fails for all kinds of reasons, and works once for everyone.
func TestSigningUp(t *testing.T) {
	l, now := NewLogins(), t0
	for n := range 200 {
		x := Try{Who: "school", Addr: "school", Net: "n", Names: mail(uint64(n + 1)), Password: uint64(n + 1), Page: "POST /register"}
		how := Denied
		if n%5 == 0 {
			how = Worked
		}
		if why := l.Ask(x, now); why != "" || l.Done(x, how, now) {
			t.Fatalf("pupil %d: %q", n, why)
		}
		now = now.Add(20 * time.Second)
	}
}

// form is a sign-in with more in it than the account and the password.
func (b *bench) form(who string, works bool, password uint64, names ...Name) (string, bool) {
	x := Try{Who: who, Addr: who, Net: "n_" + who, Names: names, Password: password, Page: "POST /login"}
	if why := b.Ask(x, b.now); why != "" {
		return why, false
	}
	how := Denied
	if works {
		how = Worked
	}
	return "", b.Done(x, how, b.now)
}

func TestFieldsThatDontNameTheAccount(t *testing.T) {
	b := newBench()
	form := func(who string, works bool, password uint64) (string, bool) {
		b.n++
		return b.form(who, works, password, Name{"email", 1, code(who)}, Name{"form_id", 2, uint64(b.n)}, Name{"tenant_id", 2, 7})
	}
	for n := range 40 {
		form(fmt.Sprint("p", n), true, uint64(n))
		b.wait(time.Minute)
	}
	for n := range 9 { // someone who has forgotten it
		if why, s := form("ann", false, uint64(1000+n)); why != "" || s {
			t.Fatalf("try %d: %q %t", n, why, s)
		}
		b.wait(time.Minute)
	}
	b = newBench() // here the same field comes first
	form = func(who string, works bool, password uint64) (string, bool) {
		return b.form(who, works, password, Name{"account", 1, 7}, Name{"email", 1, code(who)})
	}
	for n := range 10 {
		form(fmt.Sprint("p", n), true, uint64(n))
	}
	for n := range 60 { // an attack on many accounts from many places
		form(fmt.Sprint("bot", n), false, uint64(n))
		b.wait(20 * time.Second)
	}
	for n := range 10 {
		who := fmt.Sprint("new", n)
		form(who, false, 1)
		if why, _ := form(who, true, 2); why != "" {
			t.Errorf("newcomer %d with one typo: %s", n, why)
		}
	}
}

// Fields that the form doesn't have are ignored, however good they look.
func TestInventedFields(t *testing.T) {
	b := newBench()
	for n := range 20 {
		b.form(fmt.Sprint("p", n), true, uint64(n), Name{"login", 2, uint64(n + 1)})
	}
	through := 0
	for n := range 400 {
		junk := []Name{{"email", 1, uint64(10_000 + n)}, {"username", 1, uint64(20_000 + n)}, {"login", 2, code("ann")}}
		if why, _ := b.form("evil", false, uint64(n), junk...); why == "" {
			through++
		}
		b.wait(time.Second)
	}
	if through > 20 {
		t.Errorf("%d of 400 guesses for one account", through)
	}
	// An account of one's own next to it doesn't wipe the failures.
	b, through = newBench(), 0
	for n := range 300 {
		b.form("evil", true, 1, Name{"user", 1, code("mine")}, Name{"email", 1, code("ann")})
		if why, _ := b.form("evil", false, uint64(n+5), Name{"user", 1, code("ann")}); why == "" {
			through++
		}
		b.wait(time.Second)
	}
	if through > 20 {
		t.Errorf("%d of 300 guesses next to an account of their own", through)
	}
}

func TestStockOfOldCookies(t *testing.T) {
	b, through := newBench(), 0
	try := func(n int, account uint64) {
		x := Try{Who: fmt.Sprint("c_", n%90), Addr: "evil", Net: "n_evil", Regular: true, Names: mail(account), Password: uint64(n + 1), Page: "POST /login"}
		if b.Ask(x, b.now) == "" {
			through++
			b.Done(x, Denied, b.now)
		}
		b.wait(time.Second)
	}
	for n := range 1800 {
		try(n, uint64(n+1))
	}
	if through > 2*90+31*6 { // two a day for each cookie, and then six a minute for all
		t.Errorf("%d of 1800 accounts", through)
	}
	b, through = newBench(), 0
	for n := range 810 {
		try(n, 1)
	}
	if through > 2*90+15*6 {
		t.Errorf("%d passwords for one account", through)
	}
}

func TestOneTypoBeforeTheClass(t *testing.T) {
	b := newBench()
	b.signIn("school", "pupil0", false, false)
	b.wait(20 * time.Minute)
	for n := range 30 {
		if why := b.Ask(Try{Who: "school", Addr: "school", Net: "n", Names: mail(uint64(n + 1)), Password: uint64(n + 1), Page: "POST /login"}, b.now); why != "" {
			t.Fatalf("pupil %d: %s", n, why)
		}
	}
}

func TestStuffingThroughAnotherWebsite(t *testing.T) {
	b, through := newBench(), 0
	for n := range 300 {
		x := Try{Who: "x|a", Addr: "x|a", Net: "x|n", Foreign: true, Names: mail(uint64(n + 1)), Password: uint64(n + 1), Page: "POST /login"}
		if b.Ask(x, b.now) == "" {
			b.Done(x, Denied, b.now)
			through++
		}
		b.wait(31 * time.Second)
	}
	if through > 30 {
		t.Errorf("%d of 300", through)
	}
}

// Pages that take any password don't push out the one where people sign in.
func TestMadeUpSignInPages(t *testing.T) {
	b := newBench()
	for n := range 50 {
		b.signIn(fmt.Sprint("p", n), fmt.Sprint("p", n), true, false)
	}
	for n := range 2000 {
		x := Try{Who: "evil", Addr: "evil", Net: "evil", Password: uint64(n%2 + 1), Page: fmt.Sprint("GET /", n/2)}
		b.Ask(x, b.now)
		b.Done(x, Worked, b.now)
		b.wait(time.Minute)
	}
	if !b.Known("POST /login") {
		t.Error("forgotten")
	}
}

// Slow requests tell of an earlier time than those that came after them.
func TestTimeThatGoesBack(t *testing.T) {
	var w window
	at := t0.Add(slot + time.Second)
	for range 30 {
		w.add(at, slot)
	}
	if n := w.count(at.Add(-2*time.Second), slot); n < 29 {
		t.Errorf("%v left", n)
	}
	if n := w.count(at, slot); n != 30 {
		t.Errorf("%v left", n)
	}
	s, v := NewItems(), Visitor{Key: "c_1", Addr: "a", Cookie: true}
	half := t0.Add(30 * time.Minute)
	for n := range 20 {
		s.Came(Visitor{Key: fmt.Sprint("c_", n), Addr: "a", Cookie: true}, half)
		s.Add(v, "p", uint64(n), half)
	}
	s.Came(v, half.Add(-time.Second))
	s.Add(v, "p", 1, half.Add(-time.Second))
	if c := s.Look(v, "p", 99, half); c.People != 20 || c.Own != 21 {
		t.Errorf("%+v", c)
	}
}

// An address that says it is for signing in needs to have worked only once.
func TestNamedForSigningIn(t *testing.T) {
	for named, want := range map[bool]int{true: 8, false: 0} {
		l, caught := NewLogins(), 0
		l.Done(Try{Who: "ann", Addr: "ann", Net: "n", Names: mail(1), Password: 1, Page: "POST /x", Named: named}, Worked, t0)
		for n := range 12 {
			if l.Done(Try{Who: "evil", Addr: "evil", Net: "e", Names: mail(uint64(n + 2)), Password: 1, Page: "POST /x", Named: named}, Denied, t0) {
				caught++
			}
		}
		if caught != want {
			t.Errorf("named %t: charged %d times", named, caught)
		}
	}
}

// colleague is a regular at an office where someone with old cookies is at work.
func colleague(b *bench, who string, account, password uint64, how Outcome) (string, bool) {
	x := Try{Who: who, Addr: "office", Net: "n_office", Regular: true, Names: mail(account), Password: password, Page: "POST /login"}
	if why := b.Ask(x, b.now); why != "" {
		return why, false
	}
	return "", b.Done(x, how, b.now)
}

// What one person does isn't held against the others there.
func TestColleaguesDontPayForEachOther(t *testing.T) {
	b := newBench()
	colleague(b, "c_teacher", 7, 7, Worked)
	b.wait(2 * time.Hour)
	for n := range 14 {
		colleague(b, "c_evil", uint64(100+n), 1, Denied)
	}
	for n := range 2 {
		if why, s := colleague(b, "c_new", 8, uint64(n+1), Denied); why != "" || s {
			t.Errorf("typo %d: %q, charged %t", n, why, s)
		}
	}
	for n := range 60 { // and now for the teacher's account
		colleague(b, fmt.Sprint("c_evil", n%2), 7, uint64(1000+n), Denied)
		if n%5 == 0 {
			for _, who := range []string{"c_teacher", fmt.Sprint("c_phone", n)} {
				if why, _ := colleague(b, who, 7, 7, Worked); why != "" {
					t.Errorf("minute %d, %s: %s", n, who, why)
				}
			}
		}
		b.wait(20 * time.Second)
	}
}

func TestSignInIsBrokenAtTheOnlyOffice(t *testing.T) {
	b := newBench()
	for n := range 36 { // twelve people, three tries each
		if why, s := colleague(b, fmt.Sprint("c_", n%12), uint64(n%12+1), uint64(n+1), Denied); (why != "" && n < 24) || s { // the third time they may have to wait a little
			t.Errorf("%d: %q, charged %t", n, why, s)
		}
		b.wait(5 * time.Second)
	}
}

func TestExam(t *testing.T) {
	b := newBench()
	for n := range 4 {
		b.signIn("school", fmt.Sprint("forgot", n), false, false)
	}
	for n := range 30 {
		if why := b.Ask(Try{Who: "school", Addr: "school", Net: "n", Names: mail(uint64(n + 1)), Password: uint64(n + 1), Page: "POST /login"}, b.now); why != "" {
			t.Fatalf("pupil %d: %s", n, why)
		}
	}
}

// Something we can't read on a page where people also sign in is most likely an
// upload.
func TestUnread(t *testing.T) {
	b, through := newBench(), 0
	for n := range 100 {
		x := Try{Who: "a", Addr: "a", Net: "n", Unread: true, Password: uint64(n + 1), Page: "POST /login"}
		if why := b.Ask(x, b.now); why != "" {
			t.Fatalf("upload %d: %s", n, why)
		}
		b.Done(x, Worked, b.now)
	}
	for n := range 100 {
		x := Try{Who: "evil", Addr: "evil", Net: "n", Unread: true, Password: uint64(n + 1), Page: "POST /login"}
		if b.Ask(x, b.now) == "" {
			b.Done(x, Denied, b.now)
			through++
		}
		b.wait(time.Second)
	}
	if through > 12 {
		t.Errorf("%d of 100 guesses", through)
	}
}

// Everyone in class types the password that the teacher gave them, which is out
// of date.
func TestWholeClassIsWrong(t *testing.T) {
	b, waited := newBench(), 0
	try := func(n int, password uint64, how Outcome) {
		x := Try{Who: "school", Addr: "school", Net: "n", People: 24, Names: mail(uint64(n + 1)), Password: password, Page: "POST /login"}
		for b.Ask(x, b.now) != "" {
			waited++
			b.wait(10 * time.Second)
		}
		if b.Done(x, how, b.now) {
			t.Errorf("pupil %d is blamed", n)
		}
	}
	for n := range 24 {
		try(n, 1, Denied)
	}
	for n := range 24 {
		try(n, 2, Worked)
	}
	if waited > 45 {
		t.Errorf("they waited %d times ten seconds", waited)
	}
}

// After a restart nobody remembers who signed in before.
func TestOutageRightAfterARestart(t *testing.T) {
	b := newBench()
	for n := range 60 {
		b.signIn(fmt.Sprint("home", n%5), fmt.Sprint("regular", n%5), false, true)
		x := Try{Who: "office", Addr: "office", Net: "n", Known: true, Names: mail(uint64(n + 1)), Password: uint64(n + 1), Page: "POST /login"}
		if b.Ask(x, b.now) == "" && b.Done(x, Denied, b.now) {
			t.Fatalf("person %d is blamed", n)
		}
		b.wait(5 * time.Second)
	}
}

// A busy site had an outage. When it works again, so does signing in.
func TestQueueEndsAfterAnOutage(t *testing.T) {
	b, waited := newBench(), 0
	for n := range 75 * 40 { // 75 a minute, for 40 minutes
		if why, _ := b.signIn(fmt.Sprint("p", n), fmt.Sprint("p", n), n > 750, false); why != "" && n > 75*30 {
			waited++
		}
		b.wait(800 * time.Millisecond)
	}
	if waited > 0 {
		t.Errorf("%d had to wait twenty minutes after the outage", waited)
	}
}

// A hundred programs at one address, a few of them with an old password.
func TestOfficeFullOfPrograms(t *testing.T) {
	b, refused := newBench(), 0
	for n := range 6000 {
		i := n % 100
		x := Try{Who: "office", Addr: "office", Net: "n", Names: mail(uint64(i + 1)), Password: uint64(i + 1), Page: "Basic"}
		how := Worked
		if i%33 == 0 {
			how = Denied
		}
		why := b.Ask(x, b.now)
		if why == "" && b.Done(x, how, b.now) {
			t.Fatalf("%d: blamed", n)
		} else if why != "" && how == Worked {
			refused++
		}
		b.wait(600 * time.Millisecond)
	}
	if refused > 0 {
		t.Errorf("%d of the right ones refused", refused)
	}
}

func TestSigningInForgivesUploads(t *testing.T) {
	b := newBench()
	for n := range 12 {
		x := Try{Who: "a", Addr: "a", Net: "n", Unread: true, Password: uint64(n + 1), Page: "POST /login"}
		if b.Ask(x, b.now) == "" {
			b.Done(x, Denied, b.now)
		}
	}
	b.signIn("a", "ann", true, false)
	for n := range 30 {
		x := Try{Who: "a", Addr: "a", Net: "n", Unread: true, Password: uint64(n + 100), Page: "POST /login"}
		if why := b.Ask(x, b.now); why != "" {
			t.Fatalf("photo %d: %s", n, why)
		}
		b.Done(x, Worked, b.now)
	}
}

// A hundred pupils sign in at the same moment, before anyone gets an answer.
func TestWholeSchoolAtOnce(t *testing.T) {
	b := newBench()
	for n := range 100 {
		try := Try{Who: "school", Addr: "school", Net: "n_school", People: 100, Names: mail(uint64(n + 1)), Password: uint64(n + 1), Page: "POST /login"}
		if why := b.Ask(try, b.now); why != "" {
			t.Fatalf("pupil %d: %s", n, why)
		}
	}
}

// Someone who gets in with ever more accounts can't fill the memory.
func TestSuccessesAreBounded(t *testing.T) {
	b := newBench()
	for n := range 3000 {
		b.signIn(fmt.Sprint("a", n%5), fmt.Sprint("account", n), true, false)
	}
	total := 0
	for who, v := range b.visitors {
		if len(v.wins) > maxWins || len(v.tries) > maxTries {
			t.Errorf("%s: %d and %d", who, len(v.wins), len(v.tries))
		}
		total += len(v.wins) + len(v.tries)
	}
	if off := total - b.kept; off < -5 || off > 5 {
		t.Errorf("%d kept, %d counted", total, b.kept)
	}
	b.kept = maxKept + 1000
	before := len(b.visitors)
	b.signIn("z", "z", true, false)
	if b.kept > maxKept || len(b.visitors) >= before {
		t.Errorf("%d kept, %d visitors", b.kept, len(b.visitors))
	}
}

// A password that worked may be tried again without waiting, but not when it
// turns out wrong time and again.
func TestSuccessThatWasNone(t *testing.T) {
	b := newBench()
	through := 0
	for n := range 60 {
		b.signIn("a", "boss", true, false, fmt.Sprint(n))
		if why, _ := b.signIn("a", "boss", false, false, fmt.Sprint(n)); why == "" {
			through++
		}
		b.wait(5 * time.Second)
	}
	if through > 20 {
		t.Errorf("%d of 60 guesses", through)
	}
}

// Nobody has signed in yet when the sign-in of the only office breaks. They have
// been here before, so all we know is that nobody gets in.
func TestOutageBeforeAnyoneIsIn(t *testing.T) {
	for _, people := range []int{0, 9} {
		b := newBench()
		for n := range 60 {
			x := Try{Who: "office", Addr: "office", Net: "n", Known: people == 0, People: people, Names: mail(uint64(n%30 + 1)), Password: uint64(n%30 + 1), Page: "POST /login"}
			if people > 0 {
				x.Names, x.Password = mail(uint64(n%9+1)), uint64(n%9+1)
			}
			if b.Ask(x, b.now) == "" && b.Done(x, Denied, b.now) {
				t.Fatalf("person %d is blamed", n)
			}
			b.wait(15 * time.Second)
		}
	}
}

// Attempts on pages where nobody signs in don't make openwaf forget real ones.
func TestAttemptsElsewhereHideNothing(t *testing.T) {
	b := newBench()
	through := 0
	for n := range 100 {
		for i := range 40 {
			x := Try{Who: "a", Addr: "a", Net: "n_a", Names: mail(uint64(1000*n + i + 1)), Password: uint64(i + 1), Page: "POST /about", To: []Part{{Shape: "about"}}}
			if b.Ask(x, b.now) == "" {
				b.Done(x, Sent, b.now)
			}
		}
		if why, _ := b.signIn("a", fmt.Sprint("victim", n), false, false); why == "" {
			through++
		}
		b.wait(2 * time.Second)
	}
	if through > 35 {
		t.Errorf("%d of 100 guesses", through)
	}
}
