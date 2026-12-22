package request

import (
	"net/url"
	"regexp"
	"strings"

	"openwaf/internal/features"
)

var (
	reDigits  = regexp.MustCompile(`^-?[0-9]+$`)
	reSegment = regexp.MustCompile(`^[A-Za-z_.~@][A-Za-z0-9._~-]{0,39}$`)
	reKey     = regexp.MustCompile(`^[A-Za-z_$][A-Za-z0-9_$.:-]{0,63}$`)
	reIndex   = regexp.MustCompile(`\[[0-9]+\]`)
	reBracket = regexp.MustCompile(`^([^\[\]]+)((?:\[[^\[\]]*\])+)$`)
	reInner   = regexp.MustCompile(`\[([^\[\]]*)\]`)
	reLongRun = regexp.MustCompile(`[A-Za-z]{21,}`)
	reExt     = regexp.MustCompile(`\.[a-z]{1,5}[0-9]?$`)
)

const (
	maxSegments = 24
	maxName     = 128 // a longer field name is data, not a name
	maxPath     = 200 // the joined names of nested JSON
)

// RouteShape replaces the variable parts of a path, so /orders/1841 becomes
// /orders/{int}. Text that could be personal never survives.
func RouteShape(path string) string {
	route, _ := shapeParts(strings.Split(strings.TrimPrefix(path, "/"), "/"))
	return route
}

// Route is RouteShape for the address of a request. An encoded slash is part
// of a value there, not the start of a new segment.
func Route(u *url.URL) string {
	route, _ := shapeParts(segments(u))
	return route
}

// Place is an address and the variable parts in it.
type Place struct {
	Route string
	Vars  []Field
}

// otherwise lists what else an address may mean to an app. Many ignore case,
// empty and dot segments, anything after a semicolon, or a file extension.
func otherwise(parts []string) []Place {
	var plain []string
	for _, s := range parts {
		s, _, _ = strings.Cut(s, ";")
		switch s = strings.ToLower(s); s {
		case "", ".":
		case "..":
			if len(plain) > 0 {
				plain = plain[:len(plain)-1]
			}
		default:
			plain = append(plain, s)
		}
	}
	place := func(segs []string) Place {
		route, vars := shapeParts(strings.Split(strings.Join(segs, "\x00"), "\x00"))
		return Place{route, vars}
	}
	out := []Place{place(plain)}
	if n := len(plain); n > 0 {
		if at := strings.LastIndexByte(plain[n-1], '.'); at > 0 && reFormat.MatchString(plain[n-1][at:]) {
			bare := append([]string{}, plain...)
			bare[n-1] = bare[n-1][:at]
			out = append(out, place(bare))
		}
	}
	return out
}

var reFormat = regexp.MustCompile(`^\.(json|xml|html?|php|aspx?|jsp|do|action|txt|csv|js)$`)

var brackets = strings.NewReplacer("[", ".", "]", "")

// Loosen reduces a field name to what the various ways of writing it have in
// common: q, Q, q[], q[0] and " q" are all q, and user[name] is user.name.
func Loosen(name string) string {
	if len(name) > maxName {
		return ""
	}
	name, _, _ = strings.Cut(name, "\x00")
	name = brackets.Replace(strings.ToLower(strings.TrimSpace(name)))
	var keep []string
	for part := range strings.SplitSeq(name, ".") {
		if part = strings.TrimSpace(part); part != "" && !reDigits.MatchString(part) {
			keep = append(keep, part)
		}
	}
	return strings.Join(keep, ".")
}

func segments(u *url.URL) []string {
	parts := strings.Split(strings.TrimPrefix(u.EscapedPath(), "/"), "/")
	for i, p := range parts {
		if s, err := url.PathUnescape(p); err == nil {
			parts[i] = s
		}
	}
	return parts
}

func shapeParts(parts []string) (string, []Field) {
	var vars []Field
	if len(parts) > maxSegments {
		parts = append(parts[:maxSegments:maxSegments], "{more}")
	}
	for i, p := range parts {
		s := shapeSegment(p)
		if s != p {
			vars = append(vars, Field{Loc: "path", Name: itoa(i), Value: p})
			parts[i] = s
		}
	}
	return "/" + strings.Join(parts, "/"), vars
}

func shapeSegment(s string) string {
	switch {
	case s == "" || s == "{more}":
		return s
	case reDigits.MatchString(s):
		return "{int}"
	case features.IsUUID(s):
		return "{uuid}"
	case features.IsToken(s):
		return "{token}"
	case !reSegment.MatchString(s) || s == "." || s == "..":
		return "{text}"
	case code(s):
		// Reset links, invites and the like. The ending of a file is kept.
		return "{token}" + reExt.FindString(s)
	}
	return s
}

// code reports whether a plain-looking word may be a secret or an identifier:
// anything with digits, apart from short ones such as v1, and long unbroken
// runs of letters.
func code(s string) bool {
	return (len(s) > 4 && strings.ContainsAny(s, "0123456789")) || reLongRun.MatchString(s)
}

// KeyShape does the same for field names, which can carry data when an app
// uses maps keyed by an ID or an email.
func KeyShape(name string) string {
	if len(name) > maxName {
		return "{text}"
	}
	name = reIndex.ReplaceAllString(name, "[]")
	if m := reBracket.FindStringSubmatch(name); m != nil {
		return shapeKey(m[1]) + reInner.ReplaceAllStringFunc(m[2], func(b string) string {
			if b == "[]" {
				return b
			}
			return "[" + shapeKey(b[1:len(b)-1]) + "]"
		})
	}
	return shapeKey(name)
}

func shapeKey(s string) string {
	switch {
	case reDigits.MatchString(s):
		return "{int}"
	case features.IsUUID(s):
		return "{uuid}"
	case features.IsToken(s):
		return "{token}"
	case reKey.MatchString(s):
		if len(s) > 24 && code(s) {
			return "{token}"
		}
		return s
	}
	return "{text}"
}
