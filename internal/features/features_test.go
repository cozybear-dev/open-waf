package features

import (
	"encoding/json"
	"strings"
	"testing"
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
