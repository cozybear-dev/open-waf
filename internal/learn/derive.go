package learn

import (
	"openwaf/internal/features"
	"openwaf/internal/policy"
)

// Harmless is every group that attacks don't depend on. Rules always allow all
// of them: refusing the first visitor called Zoë would gain nothing.
var Harmless = policy.Groups(1<<uint(len(features.Names))-1) &^ policy.Groups(features.Risky)

// usual is the share of people, one in this many, that makes a sign usual.
const usual = 30

// many reports whether one-off visitors matter: once they are more than
// background noise. Where hardly anyone can be told to be real, that takes less.
func (e *Evidence) many(s *Support) bool {
	all := e.All.Clients()
	share := all / 10
	if e.Clean.Clients() < all/5 {
		share = all / 50
	}
	return s != nil && s.Clients() >= max(fewPeople, share) && s.Nets() >= minNetworks
}

// Seen returns the signs people use, for telling what is unusual in a field. It
// takes more than a handful on a busy site, or a few invented visitors could
// decide it.
func (e *Evidence) Seen() policy.Groups {
	seen, all := policy.Plain, e.All.Clients()
	for i := range features.Names {
		g := features.Classes(1) << i
		if s := e.Groups[g]; (s != nil && (s.Trusted || s.Some() && s.Clients()*usual >= all)) || e.many(e.OtherGroups[g]) {
			seen |= policy.Groups(g)
		}
	}
	return seen
}

// Derive returns the strictest rule that fits what real users send, or nil if
// too little is known. need is the number of people that makes a thing normal.
func Derive(e *Evidence, need int) *policy.Rule {
	if !e.All.Enough(need) {
		return nil
	}
	all, many := e.All.Clients(), e.many

	seen := e.Seen()
	words := e.Kinds[features.Word]
	text := e.Texts.Some() || (words != nil && words.Enough(need) && words.Clients()*3 >= all)
	if !text {
		if many(&e.OtherTexts) {
			return nil // could be scanners, could be customers; wait
		}
		r := &policy.Rule{Neg: e.Negative.Couple(), MaxLen: max(64, 2*e.Longest()), Seen: seen}
		numeric := true
		for _, t := range []features.Type{features.Bool, features.Int, features.Decimal, features.UUID, features.Date, features.Email, features.Token} {
			if s := e.Kinds[t]; s != nil && s.Couple() {
				r.Types = append(r.Types, t)
				numeric = numeric && (t == features.Bool || t == features.Int || t == features.Decimal)
			}
		}
		if len(r.Types) > 0 {
			if words != nil && words.Some() {
				r.Types, numeric = append(r.Types, features.Word), false
			}
			if numeric {
				r.MaxLen = e.Longest() + 2
			}
			return r
		}
		if words == nil || !words.Some() {
			return nil
		}
	}

	r := &policy.Rule{Allow: Harmless, MaxLen: max(64, 4*e.Longest()), Seen: seen}
	punctuation := 0
	for i := range features.Names {
		g := features.Classes(1) << i
		if g&features.Risky == 0 {
			continue
		}
		s := e.Groups[g]
		if s != nil && s.Some() && g != features.Apostrophe {
			punctuation++
			if g == features.Everyday && s.Clients()*4 >= all {
				punctuation++ // several signs in one, and not just the odd company name
			}
		}
		switch {
		case s != nil && s.Enough(need):
			r.Allow |= policy.Groups(g)
		case g&(features.Apostrophe|features.Everyday) != 0, s != nil && s.Some(), many(e.OtherGroups[g]):
			// O'Brien and Smith & Sons may turn up in any text, and as newcomers.
			r.Soft |= policy.Groups(g)
		}
	}
	// Prose uses every sign sooner or later, so judging it by characters would
	// refuse ordinary comments.
	sentences := e.Groups[features.Sentence]
	if sentences != nil && sentences.Some() && (punctuation >= 2 || e.Longest() >= 200) {
		return &policy.Rule{Free: true, MaxLen: max(1000, 4*e.Longest()), Seen: seen}
	}
	return r
}
