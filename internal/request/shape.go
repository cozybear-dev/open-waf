package request

import (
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
	route, _ := shapePath(path)
	return route
}

func shapePath(path string) (string, []Field) {
	if path == "" {
		return "/", nil
	}
	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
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
