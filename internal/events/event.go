package events

import (
	"crypto/rand"
	"encoding/base32"
	"encoding/binary"
	"regexp"
	"time"

	"openwaf/internal/features"
	"openwaf/internal/policy"
)

// Event is one request. It holds shapes and keyed hashes, never values.
type Event struct {
	T       time.Time `json:"t"`
	Ref     string    `json:"ref"`
	Client  string    `json:"client"`
	Addr    string    `json:"addr"`
	Net     string    `json:"net"`
	Est     bool      `json:"est,omitempty"`   // established
	Trusted bool      `json:"tr,omitempty"`    // from a trusted source
	Stage   int       `json:"stage,omitempty"` // when the request came in
	After   int       `json:"after,omitempty"` // and once it was judged
	Action  string    `json:"action"`          // pass, slow, strict, baseline, limit, block, decoy, error and a few more
	Reasons []string  `json:"reasons,omitempty"`
	Method  string    `json:"method"`
	Route   string    `json:"route"`
	CT      string    `json:"ct,omitempty"` // request content type
	Status  int       `json:"status"`
	MS      int64     `json:"ms"`
	Fields  []Field   `json:"fields,omitempty"`
	Amb     []string  `json:"amb,omitempty"`
	Rules   []int     `json:"rules,omitempty"` // backstop rules that matched
	Checked bool      `json:"ck,omitempty"`    // refused, but the attack rules did look at it
	Watched bool      `json:"w,omitempty"`     // passed on after all, since openwaf was only watching
	Points  int       `json:"points,omitempty"`
	Foreign bool      `json:"fr,omitempty"` // refused on a second opinion, but maybe sent by another website

	Items []Items `json:"it,omitempty"`

	Mis    []policy.Mismatch `json:"mis,omitempty"` // how it differed from the baseline
	Policy int               `json:"policy"`
}

// Items is how many different things a visitor had opened by then on a page, in
// about an hour.
type Items struct {
	Page string `json:"p"` // or policy.Missing, or policy.Other for all pages without a limit of their own
	N    int    `json:"n"`
	All  int    `json:"a,omitempty"` // with everyone else who is new at the address
}

// Refused reports whether the visitor was turned away for what they did, or
// would have been if openwaf weren't only watching.
func (e *Event) Refused() bool {
	switch e.Action {
	case "block", "slow", "baseline", "strict", "limit":
		return true
	}
	return false
}

type Field struct {
	Loc  string `json:"in"`
	Name string `json:"name"`
	Size int64  `json:"size,omitempty"` // of a file
	CT   string `json:"ct,omitempty"`   // of a file
	features.Features
}

var refCoding = base32.StdEncoding.WithPadding(base32.NoPadding)
var reRef = regexp.MustCompile(`^OW-[A-Z2-7]{16}$`)

// NewRef makes a reference a visitor can quote. It holds the time, so the
// event can be found without searching every file.
func NewRef(now time.Time) string {
	var b [10]byte
	var ts [8]byte
	binary.BigEndian.PutUint64(ts[:], uint64(now.Unix()))
	copy(b[:5], ts[3:])
	rand.Read(b[5:])
	return "OW-" + refCoding.EncodeToString(b[:])
}

func refTime(ref string) (time.Time, bool) {
	if !reRef.MatchString(ref) {
		return time.Time{}, false
	}
	b, err := refCoding.DecodeString(ref[3:])
	if err != nil {
		return time.Time{}, false
	}
	var ts [8]byte
	copy(ts[3:], b[:5])
	return time.Unix(int64(binary.BigEndian.Uint64(ts[:])), 0).UTC(), true
}
