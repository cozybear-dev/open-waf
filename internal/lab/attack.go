package lab

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"math/rand/v2"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strings"
	"sync"

	"openwaf/internal/backstop"
	"openwaf/internal/features"
	"openwaf/internal/policy"
	"openwaf/internal/request"
)

// Attack is something an attacker puts in a field.
type Attack struct{ Kind, Value string }

// ReadAttacks takes the attacks out of malicious.zip, without repeats, in a
// fixed order.
func ReadAttacks(file string) (map[string][]string, error) {
	z, err := zip.OpenReader(file)
	if err != nil {
		return nil, err
	}
	defer z.Close()
	out := map[string][]string{}
	for _, f := range z.File {
		if !strings.HasSuffix(f.Name, ".json") {
			continue
		}
		var in []Recorded
		if err := readJSON(f, &in); err != nil {
			return nil, err
		}
		kind := strings.TrimSuffix(path.Base(f.Name), ".json")
		for _, r := range in {
			_, q, _ := strings.Cut(r.URL, "?p=")
			if v, err := url.PathUnescape(q); err == nil && v != "" && !strings.Contains(v, "\x00") {
				out[kind] = append(out[kind], v)
			}
		}
		slices.Sort(out[kind])
		out[kind] = slices.Compact(out[kind])
	}
	return out, nil
}

// PickAttacks draws n attacks, as many of each kind as there are.
func PickAttacks(all map[string][]string, n int, rng *rand.Rand) (out []Attack) {
	kinds := make([]string, 0, len(all))
	for k := range all {
		kinds = append(kinds, k)
	}
	slices.Sort(kinds)
	for i := range n {
		k := kinds[i%len(kinds)]
		out = append(out, Attack{k, all[k][rng.IntN(len(all[k]))]})
	}
	return out
}

var attackRules = sync.OnceValue(func() *backstop.Backstop {
	b, err := backstop.New()
	if err != nil {
		panic(err)
	}
	return b
})

// classic reports whether the OWASP rules at their usual settings, which is
// what most firewalls come down to, would refuse a request.
func classic(method, host, target, contentType, body string) bool {
	r, err := http.NewRequest(method, "http://"+host+"/", strings.NewReader(body))
	if err != nil {
		return true
	}
	if r.URL, err = url.ParseRequestURI(target); err != nil {
		return true
	}
	r.RequestURI, r.Host, r.RemoteAddr = target, host, "192.0.2.1:1000"
	r.Header.Set("User-Agent", browsers[0])
	r.Header.Set("Accept", "*/*")
	if contentType != "" {
		r.Header.Set("Content-Type", contentType)
	}
	return attackRules().Check(r, request.Parse(r, 1<<20), "192.0.2.1", func(int) bool { return false }).Points >= 5
}

var shapes = features.New([]byte("lab"))

// fieldsOf lists what openwaf sees in a request, and under which page the
// policy files it.
func fieldsOf(pol *policy.Policy, method, target, contentType, body string) (page string, fields []request.Field) {
	r, err := http.NewRequest(method, "http://x/", strings.NewReader(body))
	if err != nil {
		return "", nil
	}
	if r.URL, err = url.ParseRequestURI(target); err != nil {
		return "", nil
	}
	if contentType != "" {
		r.Header.Set("Content-Type", contentType)
	}
	in := request.Parse(r, 1<<20)
	vals := make([]policy.Value, len(in.Fields))
	for i, f := range in.Fields {
		vals[i] = policy.Value{Loc: f.Loc, Name: f.Name, F: shapes.Extract(f.Name, f.Value), Loose: f.Loose}
	}
	page, _ = pol.Check(method, in.Route, vals, in.Ambiguities)
	return page, in.Fields
}

// inject puts value in a field of a request. ok is false if it can't.
func inject(target, contentType, body, loc, name, value string) (string, string, bool) {
	swap := func(raw string) (string, bool) {
		parts, done := strings.Split(raw, "&"), false
		for i, p := range parts {
			k, _, _ := strings.Cut(p, "=")
			if plain, err := url.QueryUnescape(k); err == nil && !done && request.KeyShape(plain) == name {
				parts[i], done = k+"="+url.QueryEscape(value), true
			}
		}
		return strings.Join(parts, "&"), done
	}
	switch loc {
	case "query":
		at, q, _ := strings.Cut(target, "?")
		q, ok := swap(q)
		return at + "?" + q, body, ok
	case "form":
		if !strings.HasPrefix(contentType, "application/x-www-form-urlencoded") {
			return target, body, false
		}
		b, ok := swap(body)
		return target, b, ok
	case "json":
		d := json.NewDecoder(bytes.NewReader([]byte(body)))
		d.UseNumber()
		var v any
		if d.Decode(&v) != nil {
			return target, body, false
		}
		v, ok := setJSON(v, "", name, value)
		b, err := json.Marshal(v)
		return target, string(b), ok && err == nil
	}
	return target, body, false
}

// setJSON replaces the first value found under a shaped name such as
// items[].id.
func setJSON(v any, at, name, value string) (any, bool) {
	switch x := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			to := request.KeyShape(k)
			if at != "" {
				to = at + "." + to
			}
			if n, ok := setJSON(x[k], to, name, value); ok {
				x[k] = n
				return x, true
			}
		}
	case []any:
		for i := range x {
			if n, ok := setJSON(x[i], at+"[]", name, value); ok {
				x[i] = n
				return x, true
			}
		}
	default:
		if at == name {
			return value, true
		}
	}
	return v, false
}
