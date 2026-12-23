package features

import (
	"encoding/json"
	"math/rand/v2"
	"strings"
	"testing"
	"time"
)

var x = New([]byte("test key"))

func TestTypes(t *testing.T) {
	for v, want := range map[string]Type{
		"": Empty, "1841": Int, "-5": Int, "3.50": Decimal, "true": Bool,
		"2026-12-21": Date, "2026-12-21T10:00:00Z": Date, "2026-99-99": Word,
		"a@b.co": Email, "red-shoes": Word, "Zoë": Word,
		"3f2504e0-4f89-11d3-9a0c-0305e82c3301": UUID,
		"9f86d081884c7d659a2feaa0c55ad015":     Token,
		"https://example.com/a?b=1":            URL,
		"Great product, arrived on time!":      Text,
		"red-shoes-size-42-extra-wide":         Word,
		"1 OR 1=1":                             Text,
	} {
		if got := x.Extract("f", v).Type; got != want {
			t.Errorf("%q: type %q, want %q", v, got, want)
		}
	}
}

func TestNumbers(t *testing.T) {
	if f := x.Extract("n", "1841"); f.Digits != 4 || f.Neg {
		t.Errorf("1841: %+v", f)
	}
	if f := x.Extract("n", "-5"); f.Digits != 1 || !f.Neg {
		t.Errorf("-5: %+v", f)
	}
}

func TestRisky(t *testing.T) {
	for _, v := range []string{"O'Brien", "<b>", "a;b", "../x", `..\x`, "1--", "a\x00b", "`id`", "$(id)", "{{7*7}}", "a|b", "/*", "＜script＞"} {
		if !x.Extract("f", v).Risky {
			t.Errorf("%q should be risky", v)
		}
	}
	for _, v := range []string{"Zoë", "Anne-Marie", "10 Main St.", "line one\nline two", "Hi! How are you?", "a/b", "(ok)"} {
		if x.Extract("f", v).Risky {
			t.Errorf("%q should be harmless", v)
		}
	}
}

func TestRiskyFollowsFromTheGroups(t *testing.T) {
	for _, v := range []string{"a[0]", "../x", "1--", "/*", "{a}", "O'Brien", "plain", "a/b"} {
		if f := x.Extract("f", v); f.Risky != (f.Classes&Risky != 0) {
			t.Errorf("%q: %+v", v, f)
		}
	}
	if x.Extract("f", "a[0]").Risky {
		t.Error("square brackets are common in ordinary values")
	}
}

func TestSecretsAreNotDescribed(t *testing.T) {
	for _, n := range []string{"password", "newPassword", "user[password]", "api_key", "csrf_token", "cardNumber", "cvv", "PIN", "userpassword"} {
		if got := x.Extract(n, "hunter2"); got != (Features{Type: Secret}) {
			t.Errorf("%s: %+v", n, got)
		}
	}
	for _, n := range []string{"shipping", "keyboard", "author", "passenger", "discard"} {
		if x.Extract(n, "hunter2").Type == Secret {
			t.Errorf("%s should not count as a secret", n)
		}
	}
}

func TestHash(t *testing.T) {
	a, b := x.Extract("f", "Jane Doe"), x.Extract("f", "Jane Doe")
	if a.Hash == "" || a.Hash != b.Hash {
		t.Fatal("same value must hash the same")
	}
	if New([]byte("other")).Extract("f", "Jane Doe").Hash == a.Hash {
		t.Fatal("hash must depend on the key")
	}
	out, _ := json.Marshal(a)
	if strings.Contains(string(out), "Jane") {
		t.Fatalf("value leaked: %s", out)
	}
}

// Some sites encode names twice. What that hides counts, not that it is done.
func TestDoubleEncodingIsJudgedByWhatItHides(t *testing.T) {
	for v, want := range map[string]Classes{
		"Family%20Meal.jpg": Upper | Lower | Dot | Space,
		"a%2Cb%21":          Lower | Sentence,
		"caf%C3%A9":         Lower | Letter,
		"%E6%9D%8E":         Letter,
	} {
		if _, c, risky := Classify(v); risky || c != want {
			t.Errorf("%q: risky %t, groups %b, want %b", v, risky, c, want)
		}
	}
	for _, v := range []string{
		"%27", "%22", "%3Cscript%3E", "%2e%2e%2f", "..%2F", "%5c", "%00", "%0a", "%73elect", "%2520", "%2527",
		"%c0%af", "%C3", "%C3x", "%ed%a0%80", "%EF%BC%9Cscript", "%EF%BC%87", "%EF%BC%9B", "%E2%80%8B", "%E2%80%AE", "%", "%2", "%zz", "%u0027", "a%20b%27",
	} {
		if _, c, risky := Classify(v); !risky || c&Percent == 0 {
			t.Errorf("%q passes as harmless", v)
		}
	}
}

// Signs that attacks use, the way ordinary people write them. They count as
// everyday writing, and the rest of the value still counts as before.
func TestEverydayWriting(t *testing.T) {
	const signs = Risky &^ (Apostrophe | Everyday)
	for _, v := range []string{
		"Smith & Sons", "Kids/Collections & Features/Foamies", "Co. & Partners", "Müller & Söhne", "AT&T", "R&D", "12 & 14 Main Street",
		"50% off", "100%", "10%, or more", "(5%)", "$80", "for $80 or less", "US $5", `"red shoes"`, `say "hi" now`, `"a" and "b"`, `the "Zoë" case.`, `("so-called")`,
		"Bed & Breakfast / Guesthouse", "R&D / Sales", `24" monitor`, `Monitor 24", black`, "nice colour; find the sizes small", "vie;", "dances--and more", "yes -- no",
		`all came different!" Alice replied`, `"Pat! Where are you?`, `כ"ח`, "--Não precisa", "the door-- Pray", `voice--"Pat!"`, "Alguien --respondió él--, que", "470; et", "atended!; que", `he said "no"; I left`,
		"See https://a.example/?id=12&lang=en#top :-)", "https://a.example/?x=1&y=2 and /b?c=3&d=4",
		"https://a.example/it%E2%80%99s-on%E2%80%93off?q=%EF%BC%8C&b=%F0%9F%98%80", "Scan & Print", "https://a.example/?id=5&print=1", "/list?filter%5Bcolor%5D=red&page=2",
		"Pk2--f-", "PkBTz--", "3x--Kq_9--", "--aB3", "ern:outfit::jh--8KtRvy", "Shoes | Women", "Well.\n\n> as you said\n\nNo.", "Ross & ¡Oh", "so:--then", `Tom & "Jerry"`, "Home | My Shop",
		"si%3D3c80%2Csid%3Dp2334", "a%2Fb", "x%3Ay",
		"$500-$1000", "80$", "80$.", "US$50", "Thanks ;)", "thanks;-)", "Tom&Jerry", "100%-cotton", "Bonjour ; merci", "Smith &amp; Sons", "caf&eacute; noir",
		"I <3 you", "it broke </3", "5 < 6", "a <- b", "10 > 9", "=> next", "-> here", "> quoted", "x <= 3",
	} {
		if _, c, _ := Classify(v); c&Everyday == 0 || c&signs != 0 {
			t.Errorf("%q: %b", v, c)
		}
	}
	for _, v := range []string{
		"&& whoami", "x&whoami", "& whoami", "x &whoami", "x & cat /etc/passwd", "x & ping -c 1 y", "a&b=c", "a & ", " & b", "x&&y",
		"%27", "5%27", "5%2", "%d", "50%off", "%", "$(id)", "${x}", "$x", "x$5", "$", "a$",
		"cat x > /tmp/y", "x | cat /etc/passwd", "| id", "x |id", "a|b", "x || y", "x >y", "a>b", "a<b", "<", "<x", "</a", "x</3>", "&lt;script&gt;", "&#39;", "&amp", " ; id", ";)", "a&Bc=d", "$$5", "x$5$(id)", "5$x",
		"; id", ";", "1;2", "x;y", ");", "admin'--", "--", "x' or y > 'a", `x" or 2 > 1 #`, `a" < 5`, "a --", "a b---c", "1--", "17--x", "--", "----", "1-- a", "admin'-- x", "admin' -- x", "1 -- x", ")-- x", "'--", "..%2fetc", "%2e%2e%2fetc", "a..%2Fb", `a24"b`,
		`"`, `" or "`, `"a" "`, `a"b"c`, `" onmouseover="x`, `"a"b`, `alert("x")`, `"javascript:alert(1)"`, "`id`", "x; cat /etc/passwd", "a|b", "<b>",
	} {
		if _, c, risky := Classify(v); c&signs == 0 || !risky {
			t.Errorf("%q passes as everyday writing: %b", v, c)
		}
	}
}

// "I <3 it (really)" says nothing about tags and function calls.
func TestMarkupAndCalls(t *testing.T) {
	for v, want := range map[string]Classes{
		"I <3 it": 0, "5 < 6": 0, "a <- b": 0, "really (yes)": 0, "kid(s)": 0, "vriend(en) :(": 0, "(": 0, "x<": 0,
		"<b>": Markup, "a</b": Markup, "<!-- x": Markup, "<?php": Markup, "＜script＞": Markup, "<svg/onload=confirm(1)>": Markup | Call,
		"sleep(5)": Call, "alert(document.cookie)": Call, "f()": Call, "a_b(\"x\")": Call, "＜3": 0,
	} {
		if _, c, _ := Classify(v); c&(Markup|Call) != want {
			t.Errorf("%q: %b, want %b", v, c&(Markup|Call), want)
		}
	}
	if Risky&(Markup|Call) != 0 {
		t.Error("they are hints, not reasons to refuse anything")
	}
}

// Web addresses have & and escapes in them by nature.
func TestSignsInWebAddresses(t *testing.T) {
	const signs = Risky &^ Everyday
	for _, v := range []string{
		"https://shop.example/a?x=1&y=2", "https://shop.example/login?next=https%3A%2F%2Fshop.example%2Fcart%3Fid%3D7%26a%3Db", "http://a.example/?q=a%20b%2Cc&d=%C3%A9",
	} {
		if ty, c, _ := Classify(v); ty != URL || c&signs != 0 || c&Everyday == 0 {
			t.Errorf("%q: %s %b", v, ty, c)
		}
	}
	for _, v := range []string{"/cart?a=1&b=2", "www.a.example/in/en/x.html?cam=in%3Aen%3Ahome", "/login?next=%2Fcart&x[]=1", "/write/16&a_id=8&b=4/", "shop.example?a=1&b="} {
		if _, c, _ := Classify(v); c&signs != 0 || c&Everyday == 0 {
			t.Errorf("%q: %b", v, c)
		}
	}
	for _, v := range []string{
		"/bin/ls&id", "/bin/ls&/bin/id=1", "/a?b=1&id", "a.b&c=d", "/a?b=1&c=%27", "/a?b=1&c=2|id", "a?b=1&c=2", "/a?b=1&/bin/id=1", "/../x?a=1&b=2",
		"https://a.example/?x=%27&y=1", "https://a.example/?x=%3Cscript%3E", "https://a.example/%2e%2e%2fetc", "https://a.example/?x=1;y=2", "https://a.example/?x=$(id)",
		"https://a.example/?x=1&&id", "x=1&y=2", "https://a.example/?a=1&b=2 && id", "https://a.example/?a=%0d%0a", "https://a.example/?a=%2527",
	} {
		if _, c, _ := Classify(v); c&signs == 0 {
			t.Errorf("%q passes: %b", v, c)
		}
	}
}

// A big value must not take long, whatever is in it. This compares with the
// time for plain text, so that a busy machine doesn't matter much.
func TestLongValuesAreCheap(t *testing.T) {
	best := func(unit string) time.Duration {
		v, d := "/a?"+strings.Repeat(unit, (1<<20)/len(unit)), time.Hour
		for range 10 {
			began := time.Now()
			Classify(v)
			d = min(d, time.Since(began))
		}
		return d
	}
	plain := best("abc ")
	for _, unit := range []string{"'<;", "b=1&c=2&", "a & ", "%2f", "%C3%A9", "f(x", `"a" `, "<b", "5% "} {
		if d := best(unit); d > 12*plain*slowdown {
			t.Errorf("%q takes %v, plain text %v", unit, d, plain)
		}
	}
}

// One in two hundred random codes has -- in it, and some start with a digit. They
// count as everyday writing: not a reason to refuse them where text or codes go,
// but they are no numbers, and the attack rules have to look at them.
func TestRandomCodes(t *testing.T) {
	for v, sign := range map[string]Classes{
		"7--_-Q5_k-qgPuAXAAlz": Everyday, "3--fZk29bQxL0aWm-uT": Everyday, "Ab3--9dE_fG--h1J": Everyday, "OfKStgcjmKehh6--AAn6": Everyday, "7--Aaaaaaaaaaaaa1": Everyday,
		"1--": Sequence, "1--x": Sequence, "1--admin": Sequence, "10--and-1-is-1-or": Sequence, "7--DROPTABLEUSERSNOW": Sequence,
		"7--_-Q5 k-qgPuAXAAlz": Sequence, "7--_-Q5'k-qgPuAXAAlz": Sequence | Apostrophe, "7--Q5kqgPuA": Sequence,
	} {
		if _, c, risky := Classify(v); c&Risky != sign || !risky {
			t.Errorf("%s: risky %t, signs %b", v, risky, c&Risky)
		}
	}
	rng := rand.New(rand.NewPCG(1, 2))
	const digits = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	bad := 0
	for range 200_000 {
		b := make([]byte, 20)
		for i := range b {
			b[i] = digits[rng.IntN(len(digits))]
		}
		if _, c, _ := Classify(string(b)); c&Risky&^Everyday != 0 {
			bad++
		}
	}
	if bad > 120 { // those that have no digit or capital letter
		t.Errorf("%d of 200,000 random codes look risky", bad)
	}
}
