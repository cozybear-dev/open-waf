package config

import (
	"fmt"
	"strconv"
	"strings"
)

// loginFailure says how the app answers a sign-in that fails, for apps where
// that can't be told from the answer itself.
type loginFailure struct {
	status   int
	redirect string
}

func (f *loginFailure) parse(s string) error {
	*f = loginFailure{}
	for part := range strings.FieldsSeq(s) {
		k, v, _ := strings.Cut(part, "=")
		n, err := strconv.Atoi(v)
		switch {
		case k == "status" && err == nil && n >= 200 && n < 600:
			f.status = n
		case k == "redirect" && strings.HasPrefix(v, "/"):
			f.redirect = v
		default:
			return fmt.Errorf(`login_failure: %q should look like "status=200" or "redirect=/login", or both`, s)
		}
	}
	return nil
}

// LoginFailed reports whether an answer to a sign-in means that it failed. It
// returns false for known if the settings don't say.
func (c *Config) LoginFailed(status int, path string) (failed, known bool) {
	f := c.failure
	if f == (loginFailure{}) {
		return false, false
	}
	return (f.status == 0 || f.status == status) && (f.redirect == "" || f.redirect == path), true
}
