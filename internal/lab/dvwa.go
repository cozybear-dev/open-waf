package lab

import (
	"fmt"
	"math/rand/v2"
	"net/url"
)

// DVWA is a set of small pages, each with one hole. People use them for what
// they are meant for. It is here for the attack tools.
var DVWA = &App{Name: "dvwa", Upstream: "http://dvwa", Host: "dvwa.example", Setup: setupDVWA, Visit: visitDVWA,
	SignIn: signInBy("/login.php", "username", "username", "password", "Login"),
	Record: func(p *Person, n int) *Answer {
		dvwaLogin(p)
		return p.Do("GET", fmt.Sprintf("/vulnerabilities/sqli/?id=%d&Submit=Submit", n), "", nil)
	},
	Records: "users, by number"}

func setupDVWA(p *Person, _ *rand.Rand, _ []Human) error {
	p.Submit(p.Open("/setup.php").Form("create_db"), nil, "create_db")
	if !dvwaLogin(p) {
		return fmt.Errorf("dvwa: can't sign in")
	}
	return nil
}

func dvwaLogin(p *Person) bool {
	if p.Memo["in"] == "" {
		at := p.Submit(p.Open("/login.php").Form("username"), map[string]string{"username": "admin", "password": "password"}, "Login")
		if at.Answer.Status == 200 && at.Form("username") == nil {
			p.Memo["in"] = "yes"
		}
	}
	return p.Memo["in"] != ""
}

func visitDVWA(p *Person, _ int, rng *rand.Rand) {
	if !dvwaLogin(p) {
		return
	}
	p.Open("/index.php")
	p.Open("/vulnerabilities/sqli/")
	p.Open(fmt.Sprintf("/vulnerabilities/sqli/?id=%d&Submit=Submit", 1+rng.IntN(5)))
	p.Open(fmt.Sprintf("/vulnerabilities/sqli_blind/?id=%d&Submit=Submit", 1+rng.IntN(9)))
	p.Open("/vulnerabilities/xss_r/?name=" + url.QueryEscape(p.Who.First))
	p.Open("/vulnerabilities/fi/?page=" + []string{"include.php", "file1.php", "file2.php", "file3.php"}[rng.IntN(4)])
	p.Open("/vulnerabilities/xss_d/?default=" + []string{"English", "French", "Spanish", "German"}[rng.IntN(4)])
	if rng.IntN(3) == 0 {
		p.Submit(p.Open("/vulnerabilities/xss_s/").Form("mtxMessage"), map[string]string{"txtName": p.Who.First, "mtxMessage": Phrase(rng, 6)}, "btnSign")
	}
	if rng.IntN(3) == 0 {
		p.Open("/vulnerabilities/brute/?username=" + url.QueryEscape(p.Who.User) + "&password=" + url.QueryEscape(p.Who.Password) + "&Login=Login")
	}
	if rng.IntN(4) == 0 {
		p.Submit(p.Open("/vulnerabilities/exec/").Form("ip"), map[string]string{"ip": "127.0.0.1"}, "Submit")
	}
}
