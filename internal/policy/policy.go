// Package policy holds the rules the proxy enforces. A policy never changes
// once loaded; a new one replaces it whole.
package policy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"regexp"
	"strings"
	"sync/atomic"
)

type Policy struct {
	Version     int         `json:"version"`
	Decoys      []string    `json:"decoys,omitempty"`       // paths nobody has a reason to open
	DecoyCookie string      `json:"decoy_cookie,omitempty"` // name of a cookie nobody has a reason to change
	Exclusions  []Exclusion `json:"exclusions,omitempty"`
}

// Exclusion switches off one backstop rule on one route.
type Exclusion struct {
	Rule  int    `json:"rule"`
	Route string `json:"route"`
}

func Default() *Policy {
	return &Policy{
		DecoyCookie: "acl_role",
		Decoys: []string{
			"/.env", "/.env.local", "/.env.production", "/.git/config", "/.aws/credentials", "/.ssh/id_rsa",
			"/.vscode/sftp.json", "/wp-login.php", "/wp-config.php.bak", "/phpmyadmin/index.php", "/actuator/env",
			"/backup.sql", "/dump.sql", "/config.php.bak", "/server-status",
		},
	}
}

func (p *Policy) Excluded(rule int, route string) bool {
	for _, e := range p.Exclusions {
		if e.Rule == rule && e.Route == route {
			return true
		}
	}
	return false
}

var (
	reDecoy  = regexp.MustCompile(`^/[A-Za-z0-9._~/-]{1,199}$`)
	reCookie = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
)

func (p *Policy) validate() error {
	if p.Version < 1 {
		return errors.New("version must be 1 or more")
	}
	if len(p.Decoys) > 200 {
		return errors.New("more than 200 decoys")
	}
	for _, d := range p.Decoys {
		if !reDecoy.MatchString(d) {
			return fmt.Errorf("decoy %q must be a plain path below /", d)
		}
	}
	if c := p.DecoyCookie; c != "" && (!reCookie.MatchString(c) || strings.HasPrefix(c, "__")) {
		return fmt.Errorf("decoy_cookie %q is not usable", c)
	}
	for _, e := range p.Exclusions {
		if e.Rule < 1 || !strings.HasPrefix(e.Route, "/") {
			return fmt.Errorf("exclusion of rule %d must name a rule and a route", e.Rule)
		}
	}
	return nil
}

// Store holds the policy in force.
type Store struct {
	path string
	cur  atomic.Pointer[Policy]
}

func NewStore(path string) *Store {
	s := &Store{path: path}
	s.cur.Store(Default())
	return s
}

func (s *Store) Current() *Policy { return s.cur.Load() }

// Reload reads the policy file. On any problem the policy in force stays.
func (s *Store) Reload() error {
	b, err := os.ReadFile(s.path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	p := &Policy{}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(p); err != nil {
		return fmt.Errorf("%s: %w", s.path, err)
	}
	if err := p.validate(); err != nil {
		return fmt.Errorf("%s: %w", s.path, err)
	}
	s.cur.Store(p)
	return nil
}
