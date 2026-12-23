# Step 4: Deeper Traps, Sign-in and Harvesting Limits — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Catch attackers whose every request looks normal: those who read a page's source, try stolen passwords, or page through other people's records.

**Architecture:** Traps are planted in the answer by the proxy and recognised without storing anything: each holds a keyed code for the address it was given to. Sign-ins and items are counted in the proxy's memory; what is normal comes from the tuner, in the policy, like every other rule.

**Tech Stack:** Go standard library, `golang.org/x/net/html` (already in use).

**Spec:** `docs/superpowers/specs/2026-12-21-open-waf-design.md`, sections Behaviour, Logins and Honeytokens.

## Global Constraints

Those of the earlier steps, plus:

- **Nothing changes in what visitors send to the app.** So no hidden field in the app's own forms, unlike the spec: taking it out again would mean rewriting bodies.
- **Regulars never get a changed page.** Traps go to visitors who aren't established, and only in whole pages a browser opens, never in parts that a script fetches.
- **Nobody can be framed.** A trap only counts for the address it was given to. A fake secret only counts where a link can't put it: a password field, `Authorization`, a header for keys. Requests from other websites never count.
- **Limits need evidence.** No item limit for a page before enough real visitors showed what is normal. Sign-in limits compare failures with successes, so an office behind one address doesn't trip them.
- **Whoever is limited is told to wait, not blocked**, until they keep going.
- Watch mode plants nothing and limits nobody, but logs what it would have limited.

## Traps

| Trap | Where | Who falls for it | Effect |
|---|---|---|---|
| Comment | After the doctype: `<!-- old staff pages: /backoffice-7c1e/9f3c… -->` | People and AI reading the source, scanners | Stage 4 |
| Hidden link | Before `</body>`, with `hidden`, `rel="nofollow"`, `aria-hidden`. Not in pages of frameworks that take over the whole document | Harvesters that follow every link | Stage 4 |
| `robots.txt` | A `Disallow` line for the same folder, if the app has a `robots.txt`. It keeps honest robots out | Whoever reads it to find secrets | Stage 4 |
| Fake secret | In bait files such as `/.env` that the app doesn't have: made-up settings with a password of our own format | Whoever tries it | Stage 5, also for whoever was given it |

The folder's name is fixed per installation and checked not to exist in the app, like other bait. Regulars keep their one mistake, and real search engines are checked as before.

## Sign-ins

A sign-in is a POST with one password in it, or Basic authentication. It **failed** if the app answers 400, 401, 403 or 422, shows a page again (200 with HTML), or redirects to the same page or one named after signing in or an error. `login_failure` overrules that.

| Sign | Measure |
|---|---|
| One address fails for 5 different accounts in an hour, and at least three times as many as succeed | 10 points for each further failure, up to a short block |
| 10 failures for one account from one address in an hour | One try a minute for that pair |
| 20 failures for one account by strangers from anywhere in an hour | One try a minute for strangers. Regulars don't notice |
| Many more sign-ins by strangers than normal, and mostly failing | Strangers share twice the normal rate until it stops. Regulars don't notice |

Normal is the median of the daily peaks per ten minutes, over two weeks.

## Harvesting

An **item** is what the variable part of an address stands for: `/orders/1841`, `/product?id=7`. Only answers with a page or data count, no images or scripts.

- The tuner learns how many different items real visitors open on a page in an hour. The limit is five times what 99% of them stay under, and at least 25. Those who regularly need more, such as a program of a partner, get a limit of their own.
- Over the limit, items not opened in that hour get "please wait" (429). Going on raises suspicion.
- Asking for many items that don't exist or are someone else's (401, 403, 404) has its own limit, learned in the same way.
- Without cookies it counts per address, minus what is normal for newcomers: those who come back with a cookie show that people are behind it.

## Files

- `internal/decoy/plant.go`, `secret.go`: traps, fake secrets; `internal/proxy/traps.go`: planting and recognising.
- `internal/limits/`: `logins.go`, `items.go`: counting, no knowledge of HTTP.
- `internal/proxy/limits.go`: what is a sign-in or an item, and what follows.
- `internal/learn`, `internal/tuner`, `internal/policy`: `Logins` and `Items`: what is normal.
- `internal/config`: `honeytokens.inject_html`, `honeytokens.fake_secrets`, `login_failure`, `limits`.
- `internal/lab`: attackers who stuff passwords, harvest and read the source, on the real apps.

## Review Focus

1. A page breaks because of a trap: scripts, frameworks, streaming, compression, caches. → Task 1
2. An office or a mobile network behind one address is limited. → Tasks 3 and 4
3. Someone gets another visitor blocked with a trap or secret of their own. → Tasks 1 and 2
4. A power user or partner's program is limited, and stays so. → Task 4
5. Memory or time that an attacker can use up through the counters. → Tasks 3 and 4

## Tasks

- [x] **1. Traps in pages** and `robots.txt`.
- [x] **2. Fake secrets.**
- [x] **3. Sign-ins**: counting, limits, what is normal.
- [x] **4. Items**: the same.
- [x] **5. Status, explain, settings, documentation.**
- [x] **6. Lab**: attackers for each, honest traffic again, results.
- [x] **7. Independent review, fixes, final run.**

## What changed along the way

- Pages that few people use share one limit. Without that, a harvester takes the road nobody else does.
- What is normal for sign-ins is learned in the proxy (`logins.json`), not by the tuner: it is one number per page.
- Four rounds of independent review found 58 defects, among them several that would have locked out a school or an office. Each has a test now. A fifth round, over the last fixes, found another twenty or so: see below. The main lessons: count people as well as requests at an address; never blame anyone on a page where nobody has got in yet; never let what another website can send count against a visitor; give everyone who opens bait in a browser one mistake; and never block an address for what one person there does, or many together.
- The fifth round found that several fixes had opened new holes. A made-up success on any other page switched off the sign-in limits, a harmless name and password in front hid the real ones, and one font for everyone made all limits ten times as wide. It also found that a form next to a compressed one went unseen. The fixes for that went too far the other way: a sixth round showed that an ordinary office could be blocked, because doubtful evidence counted as certain. So the rule is now that only what is certain gets anyone blocked, and doubt means taking turns. Two more rounds showed that a single visitor could teach openwaf what an answer means. Now that takes three networks. Three smaller rounds after that dealt with apps that answer in unusual ways, such as Moodle. What also helped was to ask of each exception who could pretend to be it.
- `login_failure` works as in the design. Apps that ask for the password again or send people back to the sign-in page don't need it.
- The lab refused two visitors of Juice Shop for `--` in a random session code. That mistake was older than this step. Long codes that mix capitals, small letters and digits no longer count as SQL.
- Test runs took all the memory of the machine they ran on. `scripts/go` and `scripts/lab` have limits now, and the lab does one app at a time.
