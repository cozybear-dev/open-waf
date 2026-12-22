# Step 3c: Watch Mode and Test Lab Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [x]`) syntax for tracking.

**Goal:** Find out how openwaf does on apps and traffic that weren't made for it, in a way anyone can repeat, and let owners try it on a real site without refusing anyone.

**Why:** Every figure so far comes from one small shop that was written along with openwaf.

**Architecture:** Watch mode makes the same decisions and writes the same log as protect mode, but passes the request on. The lab is a Go program that puts the real proxy and tuner in front of real apps in containers, on a clock it controls, plus a replay of recorded traffic of real websites. After learning, the same data folder goes into the real openwaf container, which then faces real attack tools.

**Tech Stack:** Go, Docker Compose. WordPress, MediaWiki, Gitea, Juice Shop and DVWA; sqlmap, nuclei and ZAP; the traffic of openappsec's WAF Comparison Project (Apache 2.0).

**Spec:** `docs/superpowers/specs/2026-12-21-open-waf-design.md`; the owner's "Go. I want you to run extensive simulations (reproducable)."

## Global Constraints

Those of the earlier steps, plus:

- **Repeatable:** images by digest, downloads by SHA-256, tools by version, fixed seeds. One command runs everything, one runs each part. Two runs give the same figures, or the report says how far they differ.
- **Nothing leaves the machine.** Apps, tools and openwaf share a Docker network without a way out (`internal: true`). Only `scripts/lab fetch` downloads.
- **Nothing on the host is touched:** no published ports, everything under one Compose project, at most 6 processors and 6 GB of memory.
- **What the lab finds is fixed in openwaf, never in the lab.** A visitor or target that does badly stays in, and in the report.
- Figures are reported as measured, bad ones included.

## Watch mode

`mode: protect` (default) or `mode: watch`.

- The log entry is the one protect mode would have written (action, status 403), with `watched: true`. So the tuner learns exactly the same in both modes, and what watch mode shows is what protect mode would do.
- The app gets the request as sent. It doesn't count as a good request, and the answer is passed on untouched.
- Applies to `block`, `slow`, `baseline`, `strict`, `busy` and `error`. A stalled upload can't be passed on, so `timeout` stays.
- `openwaf status` says it is only watching, and in both modes shows how many requests were refused in the last week, from how many visitors, and how many of those are regulars.

## Lab

| Part | What it does | What it measures |
|---|---|---|
| `traffic` | Takes recorded requests of real websites. Visitors repeat a random part of a site's requests for nine days; then others send the part held back | Ordinary requests refused; attacks refused, by kind of field |
| `apps` | Visitors read, search, sign in, comment, write and administrate in real apps for eleven days, on a clock that skips the waiting | The same, plus which field and why |
| `tools` | sqlmap, nuclei and ZAP attack the apps, directly and through openwaf | What each tool finds or steals, with and without |
| `seeds` | The shop of `internal/sim` with many different seeds | Whether earlier figures were luck |

- **Refused** means the answer carries an openwaf reference, so the app's own 403 doesn't count.
- **Visitors** in the apps behave like browsers: they load the page's files, follow its links and send its real forms, hidden fields included.
- **What they type** comes from elsewhere: names, addresses and phone numbers in 40 languages from Faker, prose from public domain books, and code from Go's own source.

## Files

- `internal/config`, `internal/proxy`, `internal/events`, `internal/learn`, `internal/tuner`, `cmd/openwaf`: watch mode and the count of refusals.
- `internal/sim/world.go`: a world in front of any app.
- `internal/lab/`: `person.go` (visitor), `page.go` (links and forms), `text.go` (what they type), `traffic.go`, one file per app, `attack.go`, `report.go`; tests next to them.
- `tools/lab/main.go`, `scripts/lab`, `lab/compose.yaml`, `lab/README.md`.
- `docs/test-results.md`: written by `lab report` from `lab/results/*.json`.

## Review Focus

1. Watch mode refuses someone after all, or changes an answer. → Task 1
2. Watch mode learns differently from protect mode, so its preview is wrong. → Task 1: same traffic through both, same rules
3. The lab counts the app's own refusals as openwaf's, or the other way round. → Task 2
4. The lab trains on what it tests with. → Task 3: held-back requests never occur in training
5. A figure can't be repeated. → Task 7: two runs compared

## Tasks

- [x] **1. Watch mode.** Tests: `TestWatchModeRefusesNobody` (bait, rule in force, too fast, decoy cookie: the app answers and gets the body whole), `TestWatchModeLogsWhatProtectWouldDo`, `sim.TestWatchModeLearnsTheSame` (rules equal after nine days), `TestStatusShowsRefusals`.
- [x] **2. World and visitor.** `sim.NewWorldFor(upstream, dataDir string, tweak func(*config.Config)) (*World, error)`; `lab.Person` with `Do(method, target, contentType string, body []byte, hdr ...string) *Answer`, `Answer.Refused() bool`; page parser tested on saved HTML.
- [x] **3. Traffic.** Reader for the zip files without unpacking them, seeded split, replay, attacks on learned fields.
- [x] **4. Apps.** One file each with `Setup`, `Visit`, `Targets`.
- [x] **5. Tools.** openwaf's own container with the trained data folder, against sqlmap, nuclei and ZAP.
- [x] **6. Seeds.** `OPENWAF_SEEDS=20 scripts/go test ./internal/sim -run TestManySeeds`.
- [x] **7. Look into every refusal, fix openwaf, run again, compare two runs, report.**

## Decisions made while building

- **Second opinions.** Not planned. The lab showed that on WordPress 494 of 600 attacks landed on fields whose rules weren't blocking yet, and all got through. Unusual for the field *and* known to the OWASP rules is now enough to refuse a request.
- **Which attack rules count** was measured on books and made-up people: seven rules misjudge 1 in 100 passages or names such as `Scan & Print` and are hardly ever needed, so they only count if what follows looks like a command. Three more count only with other evidence.
- **Everyday writing** is told from code: `Smith & Sons`, `"red shoes"`, half a quotation, dashes, `50% off`, `$80`, `;)`, `<3`, web addresses. By itself it never gets anyone refused anymore, but it does get a second opinion.
- **Plain words** pass where single words are usual, **whole numbers** where decimals are, and **negative numbers** where the field's name says nothing about an amount.
- **`<` and `(`** are looked at more closely: the start of a tag or a call is something else than `<3` or `(yes)`.
- **Fields without a rule** get second opinions too. sqlmap found the hole in Juice Shop's search through such a field: it is always empty, since the page searches in the browser.
- **Three independent reviews** found 12, 12 and 8 defects in this step, nearly all proven with a test. All are fixed, and their scenarios are tests now. The fixes of the third had no review of their own.
- **Small servers.** Tests with two processors showed that requests refused by a temporary rule often went unchecked there. Fixed.
- **The apps' data is in memory**, and Juice Shop takes two visitors at a time. Its database made everyone wait otherwise.
- **Not all 1,377 websites** are part of the standard run, since that takes most of a day. It draws 100, always the same.
