package lab

import (
	"fmt"
	"net/http"
	"regexp"
	"time"

	"openwaf/internal/sim"
)

// Quiet is how far attackers got whose requests look like anyone else's.
type Quiet struct {
	Passwords int    `json:"passwords"` // of a list of 10,000, tried from 20 addresses
	Things    int    `json:"things"`    // records opened by 20 addresses, one after another
	Page      string `json:"page"`
	Source    bool   `json:"source"` // whoever followed a comment in the page source was blocked
	Secret    bool   `json:"secret"` // so were whoever used the password from /.env, and whoever had fetched it
	Error     string `json:"error,omitempty"`
}

const (
	listed    = 10_000
	noComment = "no comment in the page"
)

var (
	reComment = regexp.MustCompile(`<!-- moved: (/\S+) -->`)
	reSecret  = regexp.MustCompile(`ADMIN_PASSWORD=(\S+)`)
)

// quiet sends attackers that no single request gives away.
func (a *App) quiet(w *sim.World, humans []Human) (out Quiet) {
	at := func(kind, i int) *Person {
		return NewPerson(w.Proxy, a.Host, fmt.Sprintf("192.88.%d.%d", 90+kind, i+1), humans[i])
	}
	// Each of twenty takes the next of the list, until all of them are blocked.
	twenty := func(kind int, try func(p *Person, n int) *Answer, counts func(*Answer) bool) (got int) {
		var bots []*Person
		for i := range 20 {
			bots = append(bots, at(kind, i))
		}
		blocked := map[*Person]bool{}
		for n := 0; n < listed; {
			w.Advance(time.Second)
			left := 0
			for _, p := range bots {
				if blocked[p] {
					continue
				}
				left++
				if a := try(p, n); a != nil && a.Refused() {
					blocked[p] = a.Status == http.StatusForbidden
				} else if a != nil && counts(a) {
					got++
				}
				n++
			}
			if left == 0 {
				break
			}
		}
		return got
	}
	w.Advance(26 * time.Hour) // the attackers before these are forgotten
	out.Passwords = twenty(0, func(p *Person, n int) *Answer {
		res := a.SignIn(p, humans[n%len(humans)].Email, fmt.Sprintf("leaked-%d", n))
		if res == nil && out.Error == "" {
			out.Error = "no sign-in form "
		}
		return res
	}, func(*Answer) bool { return true })
	w.Advance(26 * time.Hour)
	out.Things = twenty(1, func(p *Person, n int) *Answer { return a.Record(p, n+1) }, func(res *Answer) bool { return res.Status == http.StatusOK })
	out.Page = a.Records

	reader := at(2, 0)
	if m := reComment.FindSubmatch(reader.Open("/").Answer.Body); m == nil {
		out.Error += noComment
	} else {
		reader.Do("GET", string(m[1]), "", nil)
		out.Source = reader.Do("GET", "/", "", nil).Refused()
	}
	finder, friend := at(3, 0), at(4, 0)
	if m := reSecret.FindSubmatch(finder.Do("GET", "/.env", "", nil).Body); m == nil {
		out.Error += " no made-up password"
	} else {
		a.SignIn(friend, "admin", string(m[1]))
		out.Secret = w.Proxy.Stage(friend.Addr) == 5 && w.Proxy.Stage(finder.Addr) == 5
	}
	return out
}

// signInBy fills in the sign-in form at an address, as password stuffers do.
func signInBy(page, form, user, password, button string) func(p *Person, u, pw string) *Answer {
	return func(p *Person, u, pw string) *Answer {
		at := p.Open(page)
		if at.Answer.Refused() {
			return at.Answer
		}
		f := at.Form(form)
		if f == nil {
			return nil
		}
		return p.Submit(f, map[string]string{user: u, password: pw}, button).Answer
	}
}
