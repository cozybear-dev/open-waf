// Package breaker pauses a rule that suddenly refuses regular visitors, which
// is what a wrong rule looks like after the app has changed.
package breaker

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"sync"
	"time"
)

const (
	window     = 10 * time.Minute
	minClients = 3
	minNets    = 3
	minShare   = 5 // one in this many of the route's regulars
	rest       = 7 * 24 * time.Hour
	maxSeen    = 50_000 // clients remembered per route
)

// Items goes before the address in the name of a limit on how many things someone
// can open.
const Items = "items "

// Trip is one time a rule was paused, or would have been.
type Trip struct {
	Rule    string    `json:"rule"`
	Rev     int       `json:"rev"`
	At      time.Time `json:"at"`
	Clients int       `json:"clients"`
	Held    bool      `json:"held,omitempty"` // not paused again so soon; the operator should look
}

// File is what the proxy shares with the tuner.
type File struct {
	Trips   []Trip    `json:"trips"`
	Release time.Time `json:"release,omitzero"` // a new version of the app is settling in until then
}

func Read(path string) (File, error) {
	var f File
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return f, nil
	}
	if err != nil {
		return f, err
	}
	return f, json.Unmarshal(b, &f)
}

type refusal struct {
	client, net string
	at          time.Time
}

// Breaker watches refusals. Only established clients and harmless mismatches
// are reported to it, so attacks can't open it.
type Breaker struct {
	path string

	mu   sync.Mutex
	file File
	open map[string]bool
	seen map[string]map[string]time.Time // by route
	tidy map[string]time.Time            // when each was last tidied
	hits map[string][]refusal            // by rule and revision
}

func Load(path string) (*Breaker, error) {
	b := &Breaker{path: path, open: map[string]bool{}, seen: map[string]map[string]time.Time{}, tidy: map[string]time.Time{}, hits: map[string][]refusal{}}
	var err error
	b.file, err = Read(path)
	for _, t := range b.file.Trips {
		if !t.Held {
			b.open[key(t.Rule, t.Rev)] = true
		}
	}
	return b, err
}

func key(rule string, rev int) string { return fmt.Sprintf("%s#%d", rule, rev) }

// Seen notes that an established client used a route.
func (b *Breaker) Seen(route, client string, now time.Time) {
	b.mu.Lock()
	defer b.mu.Unlock()
	m := b.seen[route]
	if m == nil {
		m = map[string]time.Time{}
		b.seen[route] = m
	}
	if now.Sub(b.tidy[route]) > window {
		b.recent(route, now)
		b.tidy[route] = now
	}
	if len(m) < maxSeen {
		m[client] = now
	}
}

// recent forgets old visits and counts the rest.
func (b *Breaker) recent(route string, now time.Time) int {
	for c, at := range b.seen[route] {
		if now.Sub(at) > window {
			delete(b.seen[route], c)
		}
	}
	return len(b.seen[route])
}

// Refused notes that a rule refused an established client.
func (b *Breaker) Refused(rule string, rev int, route, client, net string, now time.Time) {
	b.mu.Lock()
	defer b.mu.Unlock()
	k := key(rule, rev)
	if b.open[k] {
		return
	}
	keep := b.hits[k][:0]
	for _, h := range b.hits[k] {
		if now.Sub(h.at) <= window && h.client != client {
			keep = append(keep, h)
		}
	}
	keep = append(keep, refusal{client, net, now})
	if len(keep) > 1000 {
		keep = keep[len(keep)-1000:]
	}
	b.hits[k] = keep
	nets := map[string]bool{}
	for _, h := range keep {
		nets[h.net] = true
	}
	if len(keep) < minClients || len(nets) < minNets || len(keep)*minShare < b.recent(route, now) {
		return
	}
	trip := Trip{Rule: rule, Rev: rev, At: now, Clients: len(keep)}
	said := false
	for _, t := range b.file.Trips {
		if t.Rule == rule && now.Sub(t.At) < rest {
			said = said || t.Held
			trip.Held = trip.Held || !t.Held
		}
	}
	if trip.Held && said {
		return
	}
	delete(b.hits, k)
	if trip.Held {
		slog.Error("a rule is refusing regular visitors again; it was paused less than a week ago, so please check it", "rule", rule, "visitors", len(keep))
	} else {
		b.open[k] = true
		slog.Warn("paused a rule that was refusing regular visitors", "rule", rule, "visitors", len(keep))
	}
	b.file.Trips = append(b.file.Trips, trip)
	if n := len(b.file.Trips); n > 500 {
		b.file.Trips = b.file.Trips[n-500:]
	}
	b.save()
}

// Open reports whether a revision of a rule is paused.
func (b *Breaker) Open(rule string, rev int) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.open) > 0 && b.open[key(rule, rev)]
}

// Release says that a new version of the app is settling in.
func (b *Breaker) Release(until time.Time) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.file.Release = until
	return b.save()
}

func (b *Breaker) Releasing(now time.Time) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return now.Before(b.file.Release)
}

func (b *Breaker) save() error {
	out, err := json.Marshal(b.file)
	if err == nil {
		err = os.WriteFile(b.path+".tmp", out, 0o600)
	}
	if err == nil {
		err = os.Rename(b.path+".tmp", b.path)
	}
	if err != nil {
		slog.Error("could not save the state of paused rules", "error", err)
	}
	return err
}
