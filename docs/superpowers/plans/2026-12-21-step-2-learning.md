# Step 2: Learning Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [x]`) syntax for tracking.

**Goal:** openwaf learns how an app is normally used, enforces that in steps, and undoes its own mistakes, without an AI and without the operator.

**Architecture:** A second process, `openwaf tuner`, reads finished event files, boils them down to small digests, derives one rule per field and moves each rule through `learn`, `shadow`, `score` and `block`. It writes versioned policy files. The proxy checks requests against the policy in memory and has a circuit breaker for rules that turn out wrong.

**Tech Stack:** As step 1, plus `golang.org/x/net/html` for reading pages.

**Spec:** `docs/superpowers/specs/2026-12-21-open-waf-design.md`, sections "Stage 1" to "Client stages", "The gate" and "Releases".

## Global Constraints

Those of step 1, plus:

- Enough evidence: 2% of weekly active clients, at least 5 and at most 50, from at least 3 networks, over at least 12 hours. One network counts for at most 3 clients.
- Learning uses only events at least 24 hours old, answered 2xx or 3xx, from clients at stage 0 that never touched bait. A client flagged later loses everything it contributed.
- A risky change to a rule in `block` needs established clients in at least 100 networks making up at least 10% of the field's established clients. Otherwise it is held for the operator.
- `shadow` lasts 24 hours and 1,000 requests, or 7 days and then `score` only. `score` lasts 24 hours before `block`.
- Circuit breaker: within 10 minutes, at least 3 established clients from 3 networks, at least 20% of the established clients on that route, harmless mismatches only. Once a week per rule.
- A failed change isn't tried again for 14 days.

## Decisions this plan adds

- **No database.** Digests are files, one per 6 hours, rebuilt from events if lost. A client's contribution can be dropped at any time because digests keep clients apart. This replaces the SQLite database in the design.
- **No lists of allowed values yet.** A new country or colour is normal, and a rule on characters and length already stops attacks. The AI tuner can propose lists in step 3.
- **Closing ways around a rule:**
  - A parameter moved from the form to the query, or sent with another method, is held to the rule of its usual place.
  - An unreadable body (broken, compressed, too large) on a route with body rules counts as a risky mismatch, unless normal users send such bodies there.
  - A risky value where a number or ID belongs in the path, as in `/orders/1' or 1=1`, is matched to `/orders/{int}` and counts against it.
- **Unknown parameters only ever raise suspicion**, never block. Advertising links add new ones all the time, and mostly for first-time visitors.
- **Whose risky values count while learning:** established clients, trusted sources, and browsers that keep cookies and made at least 5 good requests. A one-off scanner request must not weaken a rule.
- **Trusted sources aren't blocked by the baseline.** They are there to demonstrate new behaviour.
- **Suspicion:** a risky mismatch adds 10 points in `block` and 5 in `score`, up to stage 4 and 3. A harmless one adds 2 and 1, up to stage 1 for established clients and 2 for others. A tolerated risky character adds 1, up to stage 1.
- `backstop.mode` gains `off`.
- **Learned rules only restrict risky characters.** *(Changed while building.)* Refusing the first visitor called Zoë would gain nothing, and first-time visitors can't open the circuit breaker.

## Review Focus

1. A login page visited mostly by first-time visitors, with names like O'Brien: not blocked after learning. → Task 7
2. The tuner stops, restarts half-way, or its files are deleted: the proxy carries on, and nothing is learned twice. → Tasks 3, 5
3. An app with thousands of page addresses (`/products/red-shoes`): rules and memory stay small. → Task 3
4. A new version of the app goes live: nobody is blocked for long, and nobody is treated as an attacker. → Tasks 6, 7
5. The operator needs to overrule it at once: rollback, pin and freeze work and stay in force. → Task 5

## Files

| File | Responsibility |
|---|---|
| `internal/policy/{rule,routes,policy}.go` | Rules, matching a request to its route, loading and validation |
| `internal/learn/{digest,window,derive}.go` | Events to digests, digests to evidence, evidence to rules |
| `internal/tuner/{state,step,replay,tuner}.go` | Rule life cycle, gate, history, commands |
| `internal/mapper/{crawl,openapi,mapper}.go` | What the app says about itself |
| `internal/proxy/{baseline,breaker}.go` | Enforcement and the circuit breaker |
| `internal/sim/` | Weeks of traffic, attackers, releases |
| `cmd/openwaf/` | `tuner`, `map`, `status`, `policy`, `freeze` |

---

### Task 1: Rules

**Produces:**
- `features.Classes` gains `Bracket` and `Sequence` (`../`, `--`, `/*`); `features.Risky` is the set of risky groups; `Features.Risky` equals `Classes&Risky != 0`
- `policy.Mode` (`learn shadow score block`), `policy.Rule{Mode, Rev, Types, Allow, Soft, Free, MaxLen, Neg}`, `(*Rule).Check(features.Features) Verdict`, `Verdict{Kind string; Risky, Soft bool}`; `Kind` is empty for a match, else `type characters length negative`

- [x] **Tests:** a number rule rejects `1 OR 1=1` as risky and `3.5` as harmless; a name rule (letters, space, dash) accepts `Zoë`, rejects `<b>` as risky and `A.` as harmless; a soft quote gives `Soft`; free text rejects only control characters and excess length; empty and secret values always pass; rules survive a round trip through JSON in readable form
- [x] Fail, implement, pass

### Task 2: Routes

**Produces:** `Policy.Routes map[string]*Route`, `Policy.Collapse []string`, `Route{Fields map[string]*Rule; Known, Flags, Types []string; Params, Path *Rule}`, `(*Policy).Canonical(shape string) string`, `(*Policy).Check(method, shape string, fields []Value, flags []string) (route string, []Mismatch)`, `Mismatch{Rule string; Rev int; Kind string; Risky, Soft bool; Mode Mode}`

- [x] **Tests:** the three ways around a rule above; `/orders/export` next to `/orders/{int}` is simply an unknown route; `/users/jane` under a collapsed `/users/*`; HEAD uses GET's rules; an unknown parameter follows `Params`; an unknown route yields nothing; invalid modes, rule counts above 20,000 and unknown types are refused on load
- [x] Fail, implement, pass

### Task 3: Digests and evidence

**Produces:** `learn.Open(dir, now) (*Store, error)`, `(*Store).Ingest(eventsDir string) (int, error)`, `(*Store).Window(from, to time.Time) *Window`, `learn.Derive(*Evidence, need int) *policy.Rule`

- [x] **Tests:** each segment is counted once, also after a crash between steps; a client that touches bait later disappears from the evidence; 3 clients per network; events under 24 hours old are ignored; 40 product pages collapse to one route; rules derived for quantity, ID, email, date, name, address and comment fields are what a person would expect; five clean clients with an apostrophe make it soft, enough make it allowed, one scanner changes nothing; 100,000 distinct addresses keep a digest under 20 MB
- [x] Fail, implement, pass

### Task 4: The proxy enforces

- [x] **Tests:** each mode does what the table in the design says; stages rise no further than the limits above; stage 3 refuses `score` mismatches but not `shadow`; the breaker opens for harmless mismatches of 3 established clients in 3 networks at 20%, not at 10%, not for risky ones, not twice in a week, and stays open across a restart; `explain` names the field and the reason
- [x] **Benchmark:** the check with 50 routes and 10 fields stays under 0.1 ms
- [x] Fail, implement, pass

### Task 5: The tuner

**Produces:** `tuner.New(cfg, now) (*Tuner, error)`, `(*Tuner).Step() error`, `(*Tuner).Run(ctx)`, `(*Tuner).Status() Status`; files `tuner/state.json`, `policy/history/<version>.json`

- [x] **Tests:** promotion only after the times and counts above; thin rules stop at `score`; replay refuses a rule that would hit 3 established clients; a breaker trip demotes, and within a day of promotion bans the same rule for 14 days; a harmless mistake is tried in `shadow` and then fixed, or restored if the app rejects those requests; a risky one is held, and `accept` applies it; rollback, pin and freeze hold through later steps and restarts
- [x] Fail, implement, pass

### Task 6: The map

**Produces:** `mapper.Map(ctx, Options) (*Result, error)`, `openwaf map [--release] [--host] [--header]`

- [x] **Tests:** crawls one site only, with GET only, skips logout and delete links, stops at 200 pages; finds forms, field types and API paths in scripts; reads OpenAPI 3 in JSON and YAML with `$ref`; declared types start in `shadow` without traffic; a release window stops unknown parameters from scoring for 24 hours
- [x] Fail, implement, pass

### Task 7: Weeks of traffic

- [x] Scenarios from the design's table: held-out normal traffic, attacks on constrained fields, attacks on free text (measured), poisoning from 60 addresses on a small and a large site, breaker abuse, a release, a wrong rule hitting 5% of users, a stopped tuner. Each runs in seconds.
- [x] Command line, compose service, README, live run against a real app
- [x] Full tests, race checks, fresh review, fixes

## Decisions made while building

Each line gives the decision, the reason, and what it costs if wrong.

- **A rule in doubt stays strict on risky values.** The circuit breaker and trials now only let harmless mismatches pass, instead of dropping the rule to `shadow`. The design said both. Cost: a risky change in a new version of the app waits for the operator.
- **An apostrophe never blocks in text fields.** O'Brien may be the first of that name to sign up. Cost: SQL injection that uses only apostrophes in such a field is left to the backstop.
- **A single word in a number field is a slip, not an attack.** `page=undefined` happens all the time. It is refused where the rule blocks, but hardly counts against the visitor. Cost: none known, as a word can't do harm there.
- **Unknown parameters are never risky.** They cost at most stage 1. This lowers the limit planned above. Cost: an attack through a parameter the app reads but nobody normally sends is left to the backstop.
- **Stage 1 still teaches.** Otherwise new parameters in a new version of the app could never be learned.
- **Evidence is counted in networks.** Nothing one address does can loosen, pause or merge rules, or raise the bar for others.
- **Clients refused for several kinds of attack lose their say**, as do those who touched bait.
- **A release window lasts 48 hours**, since learning takes more than 24.
- **Programs that change tokens are established by address.** Cost: anyone at that address who sends any token is treated as established too.

Two reviewers found 24 problems in the first version of this step, 11 of them critical. All were fixed, each with a test where one was possible. The fixes themselves were checked by tests and by breaking them on purpose, not by another review.
