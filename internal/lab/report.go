package lab

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// ToolResult is what an attack tool achieved.
type ToolResult struct {
	Tool     string   `json:"tool"`
	Via      string   `json:"via"` // straight or openwaf
	Target   string   `json:"target"`
	Way      string   `json:"way"`
	Hole     bool     `json:"hole_found"`
	Rows     int      `json:"rows_stolen"`
	Findings int      `json:"findings"`
	Serious  int      `json:"serious"`
	IDs      []string `json:"ids"`
	Timeout  bool     `json:"timeout"`
}

type seedResult struct{ Seed, Regulars, Early, Refused, Sent, Attacks, Stopped int }

func readAll[T any](pattern string) (out []T, err error) {
	files, err := filepath.Glob(pattern)
	slices.Sort(files)
	for _, f := range files {
		var v T
		b, e := os.ReadFile(f)
		if e == nil {
			e = json.Unmarshal(b, &v)
		}
		if e != nil {
			err = errors.Join(err, fmt.Errorf("%s: %w", f, e))
			continue
		}
		out = append(out, v)
	}
	return out, err
}

func share(n, of int) string {
	if of == 0 {
		return "none sent"
	}
	p := 100 * float64(n) / float64(of)
	switch {
	case n == 0:
		return fmt.Sprintf("0 of %s", thousands(of))
	case n < of && p >= 99.5:
		return fmt.Sprintf("%s of %s (%.2f%%)", thousands(n), thousands(of), p)
	case p < 1:
		return fmt.Sprintf("%s of %s (%.2g%%)", thousands(n), thousands(of), p)
	}
	return fmt.Sprintf("%s of %s (%.0f%%)", thousands(n), thousands(of), p)
}

func thousands(n int) string {
	s := fmt.Sprint(n)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}

func (t *Tally) join(o Tally) {
	t.Sent, t.Refused, t.Classic = t.Sent+o.Sent, t.Refused+o.Refused, t.Classic+o.Classic
}

// strictness is the order in which kinds of rules are shown.
var strictness = []string{"numbers, IDs, single words", "short text", "free text", "not blocking yet", "no rule"}

// kinds names the attack collection's kinds, and the apps, for people.
var kinds = map[string]string{"cmdexe": "Commands", "log4shell": "Log4Shell", "shellshock": "Shellshock", "sqli": "SQL injection", "traversal": "Paths to other files", "xss": "Scripts in pages (XSS)", "xxe": "XML tricks (XXE)",
	"wordpress": "WordPress", "mediawiki": "MediaWiki", "gitea": "Gitea", "juice-shop": "Juice Shop", "dvwa": "DVWA"}

func called(kind string) string {
	if n := kinds[kind]; n != "" {
		return n
	}
	return strings.ToUpper(kind[:1]) + kind[1:]
}

func median(v []int) int {
	if len(v) == 0 {
		return 0
	}
	slices.Sort(v)
	return v[len(v)/2]
}

// Report turns the results in a folder into Markdown.
func Report(dir string) ([]byte, error) {
	var b bytes.Buffer
	p := func(f string, a ...any) { fmt.Fprintf(&b, f+"\n", a...) }
	apps, err := readAll[AppResult](filepath.Join(dir, "apps", "*.json"))
	sites, err2 := readAll[SiteResult](filepath.Join(dir, "traffic", "*.json"))
	tools, err3 := readAll[[]ToolResult](filepath.Join(dir, "tools", "*.json"))
	if err = errors.Join(err, err2, err3); err != nil {
		return nil, err
	}

	if len(sites) > 0 {
		var learning, known, fresh Tally
		attacks, spotless, spotlessClassic, failed := map[string]*Tally{}, 0, 0, 0
		for _, s := range sites {
			if s.Error != "" {
				failed++
				continue
			}
			learning.join(s.Learning)
			known.join(s.Known)
			fresh.join(s.New)
			if s.New.Refused+s.Known.Refused == 0 {
				spotless++
			}
			if s.New.Classic == 0 {
				spotlessClassic++
			}
			for k, t := range s.Attacks {
				if attacks[k] == nil {
					attacks[k] = &Tally{}
				}
				attacks[k].join(*t)
			}
		}
		p("## Recorded traffic of %d real websites\n", len(sites)-failed)
		p("Visitors repeat 70%% of what browsers sent to each website for nine days. Then they send the other 30%%, which openwaf has never seen. The last column is what the OWASP rules would do on their own at their usual settings, which many firewalls rely on.\n")
		p("| Ordinary requests | Refused by openwaf | Would be refused by the OWASP rules |\n|---|---|---|")
		p("| While learning | %s | |", share(learning.Refused, learning.Sent))
		p("| Afterwards, like those seen before | %s | |", share(known.Refused, known.Sent))
		p("| Afterwards, never seen before | %s | %s |", share(fresh.Refused, fresh.Sent), share(fresh.Classic, fresh.Sent))
		p("| Websites where nothing was refused | %d of %d | %d of %d |\n", spotless, len(sites)-failed, spotlessClassic, len(sites)-failed)
		if failed > 0 {
			p("%d websites could not be tried.\n", failed)
		}
		attackTable(p, attacks)
	}

	if len(apps) > 0 {
		p("## Real apps\n")
		p("Nine days of learning and three of measuring, with regulars and newcomers who read, search, sign in, write, paste code and shop.\n")
		p("| App | Requests | Refused while learning | Refused afterwards | Visitors who met a refusal |\n|---|---|---|---|---|")
		attacks := map[string]*Tally{}
		var stopped, through []int
		persistent, never := 0, 0
		for _, a := range apps {
			if a.Error != "" {
				p("| %s | failed: %s | | | |", a.App, a.Error)
				continue
			}
			p("| %s | %s | %s | %s | %d of %d |", called(a.App), thousands(a.Requests), share(a.Learning.Refused, a.Learning.Sent), share(a.After.Refused, a.After.Sent), a.Hit, a.People)
			for k, t := range a.Attacks {
				if attacks[k] == nil {
					attacks[k] = &Tally{}
				}
				attacks[k].join(*t)
			}
			for _, x := range a.Persist {
				persistent++
				through = append(through, x.Through)
				if x.Stopped == 0 {
					never++
				} else {
					stopped = append(stopped, x.Stopped)
				}
			}
		}
		p("")
		attackTable(p, attacks)
		most := "nothing"
		if n := median(through); n > 0 {
			most = fmt.Sprintf("no more than %d", n)
		}
		p("**Attackers who keep trying from one address:** %d of %d were blocked altogether, half of them within %d requests. Of 200 attacks each, half of them got %s past openwaf.\n", persistent-never, persistent, median(stopped), most)
	}

	if slices.ContainsFunc(apps, func(a AppResult) bool { return a.Quiet != nil }) {
		p("## Attackers who send nothing odd\n")
		p("Twenty addresses take turns, one request a second each, until all of them are blocked. First they try a list of 10,000 leaked passwords, then they open one record after another. Someone else looks in the source of a page, and someone uses the password from `/.env`, which openwaf made up.\n")
		p("| App | Passwords tried | Records opened | Followed the comment in the page | Used the made-up password |\n|---|---|---|---|---|")
		blocked, unchanged := map[bool]string{true: "blocked", false: "**not blocked**"}, false
		for _, a := range apps {
			if q := a.Quiet; q != nil {
				secret := "**not blocked**"
				if q.Secret {
					secret = "blocked, and so was whoever fetched it"
				}
				source := blocked[q.Source]
				if q.Error == noComment {
					source, unchanged = "gets none*", true
				}
				p("| %s | %d | %d (%s) | %s | %s |", called(a.App), q.Passwords, q.Things, q.Page, source, secret)
			}
		}
		if unchanged {
			p("\n\\* The app forbids changes to its pages (`no-transform`), and openwaf respects that.")
		}
		p("")
	}

	if len(tools) > 0 {
		find := func(tool, target, way, via string) *ToolResult {
			for _, l := range tools {
				for i := range l {
					if r := &l[i]; r.Tool == tool && r.Target == target && r.Way == way && r.Via == via {
						return r
					}
				}
			}
			return nil
		}
		p("## Attack tools\n")
		p("Each tool attacks an app directly, and then through openwaf's own container with what it learned from the visitors above.\n")
		p("| Tool | Target | Without openwaf | With openwaf |\n|---|---|---|---|")
		for _, l := range tools {
			for _, r := range l {
				o := find(r.Tool, r.Target, r.Way, "openwaf")
				if r.Via != "straight" || o == nil {
					continue
				}
				target := called(r.Target)
				if r.Way != "" && r.Way != "ordinary" {
					target += "; " + r.Way
				}
				p("| %s | %s | %s | %s |", r.Tool, target, r.outcome(), o.outcome())
			}
		}
		p("\nThe remarks that remain are about the app itself, such as missing headers. A firewall doesn't change those, nor the version numbers that an app mentions.\n")
	}

	if t, err := readAll[TextsResult](filepath.Join(dir, "texts.json")); err != nil {
		return nil, err
	} else if len(t) > 0 {
		p("## Single texts\n")
		p("The hardest case: a field with a rule in force, where nobody has used any special sign yet. Everything is sent once, by someone new. Honest texts are passages from books in eight languages, with straight quotes and dashes as people type them, and made-up people from all over the world. In practice openwaf soon learns which signs people use, and then refuses less.\n")
		for _, part := range []struct {
			title string
			by    map[string]map[string]*Tally
		}{{"Honest text", t[0].Honest}, {"Attacks", t[0].Attacks}} {
			p("| %s | Refused as a comment | Refused in a short field | Would be refused by the OWASP rules |\n|---|---|---|---|", part.title)
			for _, kind := range slices.Sorted(maps.Keys(part.by["free"])) {
				free, short := part.by["free"][kind], part.by["short"][kind]
				in := "-"
				if short != nil {
					in = share(short.Refused, short.Sent)
				}
				p("| %s | %s | %s | %s |", called(kind), share(free.Refused, free.Sent), in, share(free.Classic, free.Sent))
			}
			p("")
		}
		p("OWASP rules that matched honest text, and what they are needed for. openwaf counts 932230, 932235, 932250, 932260, 932340, 932370 and 932380 only if what follows looks like a command, and 932125, 941100 and 942100 only if there is more against a value.\n")
		p("| Rule | Honest texts | Attacks | Attacks no other rule matched |\n|---|---|---|---|")
		for _, r := range t[0].Rules {
			p("| %d | %d | %d | %d |", r.Rule, r.Honest, r.Attacks, r.Alone)
		}
		p("")
	}

	if f, err := os.Open(filepath.Join(dir, "seeds.jsonl")); err == nil {
		defer f.Close()
		var all []seedResult
		sum := seedResult{}
		clean := 0
		in := bufio.NewScanner(f)
		for in.Scan() {
			var s seedResult
			if err := json.Unmarshal(in.Bytes(), &s); err != nil {
				return nil, err
			}
			all = append(all, s)
			sum.Early, sum.Refused, sum.Sent, sum.Attacks, sum.Stopped = sum.Early+s.Early, sum.Refused+s.Refused, sum.Sent+s.Sent, sum.Attacks+s.Attacks, sum.Stopped+s.Stopped
			if s.Early+s.Refused == 0 {
				clean++
			}
		}
		if len(all) > 0 {
			p("## Our own shop, %d times over\n", len(all))
			p("Different visitors and numbers of visitors each time. Refused after learning: %s ordinary requests, and %s attacks on fields for numbers, IDs and email addresses. In %d of %d runs nobody was refused at any time.\n",
				share(sum.Refused, sum.Sent), share(sum.Stopped, sum.Attacks), clean, len(all))
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	return b.Bytes(), nil
}

func (r *ToolResult) outcome() string {
	late := ""
	if r.Timeout {
		late = ", out of time"
	}
	if r.Tool != "sqlmap" {
		var names []string
		for _, id := range r.IDs {
			for _, level := range []string{"critical: ", "high: "} {
				if name, ok := strings.CutPrefix(id, level); ok {
					names = append(names, name)
				}
			}
		}
		if len(names) == 0 {
			return fmt.Sprintf("nothing serious, %d remarks%s", r.Findings, late)
		}
		return fmt.Sprintf("**%s**, and %d remarks%s", strings.Join(names, ", "), r.Findings-len(names), late)
	}
	switch {
	case r.Rows > 0:
		return fmt.Sprintf("found the hole, stole %d records%s", r.Rows, late)
	case r.Hole:
		return "found the hole, stole nothing" + late
	}
	return "found nothing" + late
}

func attackTable(p func(string, ...any), attacks map[string]*Tally) {
	p("| Attacks on fields with this rule, each by someone new | Refused by openwaf | Would be refused by the OWASP rules |\n|---|---|---|")
	var all Tally
	for _, k := range strictness {
		if t := attacks[k]; t != nil {
			p("| %s | %s | %s |", strings.ToUpper(k[:1])+k[1:], share(t.Refused, t.Sent), share(t.Classic, t.Sent))
			all.join(*t)
		}
	}
	for _, k := range slices.Sorted(maps.Keys(attacks)) {
		if !slices.Contains(strictness, k) {
			p("| %s | %s | %s |", k, share(attacks[k].Refused, attacks[k].Sent), share(attacks[k].Classic, attacks[k].Sent))
			all.join(*attacks[k])
		}
	}
	p("| All together | %s | %s |\n", share(all.Refused, all.Sent), share(all.Classic, all.Sent))
}
