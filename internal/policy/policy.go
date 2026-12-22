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
	NoTraps     []string    `json:"no_traps,omitempty"`     // what is off of Traps, and of the bait paths in the settings
	Exclusions  []Exclusion `json:"exclusions,omitempty"`

	Routes   map[string]*Route `json:"routes,omitempty"`   // "GET /orders/{int}"
	Collapse []string          `json:"collapse,omitempty"` // "/users/*": the names there are data, not pages

	Temporary []Pattern `json:"temporary,omitempty"`

	Items map[string]Items `json:"items,omitempty"` // by address in lower case, and Missing

	root     *node
	collapse Collapser

	// The same with addresses reduced to what most apps look at.
	loose         *node
	looseCollapse Collapser
}

// Traps are the kinds of bait that openwaf puts in pages and in robots.txt.
var Traps = []string{"comment", "link", "robots"}

// Items is how many different things behind an address, such as orders, a visitor
// can open in an hour.
type Items struct {
	Max  int            `json:"max"`
	Rev  int            `json:"rev,omitempty"`
	Mean float64        `json:"mean,omitempty"` // what an ordinary visitor opens
	Own  map[string]int `json:"own,omitempty"`  // regulars and addresses that need more
}

// Missing stands for all addresses that the app doesn't have, or keeps from the
// visitor.
const Missing = "missing"

// Other stands for pages that too few people use to know what is normal there.
const Other = "other"

// NoLimit is the Max of a page that must not fall under Other.
const NoLimit = 1 << 30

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

// Page gives an address in lower case the name it has in Items.
func (p *Policy) Page(shape string) string { return p.looseCollapse.Apply(shape) }

// Excluded reports whether an attack rule is switched off for an address.
func (p *Policy) Excluded(rule int, route string) bool {
	route = p.collapse.Apply(route)
	for _, e := range p.Exclusions {
		if e.Rule == rule && p.collapse.Apply(e.Route) == route {
			return true
		}
	}
	return false
}

var (
	reDecoy  = regexp.MustCompile(`^/[A-Za-z0-9._~/-]{1,199}$`)
	reCookie = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
)

// Rules lists every rule by name, such as "GET /search|query:page".
func (p *Policy) Rules() map[string]Rule {
	out := map[string]Rule{}
	for name, r := range p.Routes {
		for f, rule := range r.Fields {
			out[name+"|"+f] = *rule
		}
		if r.Params != nil {
			out[name+"|params"] = *r.Params
		}
		if r.Path != nil {
			out[name+"|path"] = *r.Path
		}
	}
	return out
}

// Valid checks a policy that was put together in memory and makes it ready.
func (p *Policy) Valid() error { return p.validate() }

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
	if len(p.Temporary) > maxPatterns {
		return fmt.Errorf("more than %d temporary rules", maxPatterns)
	}
	for i := range p.Temporary {
		if err := p.Temporary[i].validate(); err != nil {
			return err
		}
	}
	for at, l := range p.Items {
		if l.Max < 1 || (at != Missing && at != Other && !strings.HasPrefix(at, "/")) {
			return fmt.Errorf("the limit for %q is not usable", at)
		}
	}
	for _, e := range p.Exclusions {
		if e.Rule < 1 || !strings.HasPrefix(e.Route, "/") {
			return fmt.Errorf("exclusion of rule %d must name a rule and a route", e.Rule)
		}
	}
	return p.prepare()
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
