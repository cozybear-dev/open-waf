# open-waf design

Status: draft, waiting for approval
Date: 2026-12-21

**Changed on 2026-12-22:** the owner doesn't want openwaf to depend on an external AI. The analyst is now part of the program. "The analyst" below replaces the section about the AI tuning engineer, and the rest has been adapted.

Items marked **[call]** were decided by the author of this document, not by the owner. They are open to correction.

## Intent

Build a working web application firewall that anyone can put in front of any web app. It learns what normal use of that app looks like and keeps tuning itself, like a dedicated engineer who does nothing but look after the WAF.

Why: AI-driven attackers rewrite payloads faster than people can update signature rules. In the GenWebSec paper, 78.0-99.6% of working AI-written SQL injection and XSS payloads got past the standard OWASP rules. A baseline of normal use doesn't depend on recognising the attack.

What the owner asked for:

- Analyse the web app first, then the actions of legitimate users.
- Rely on baselines more than on guessing whether a request is malicious.
- Constantly analyse and tune so legitimate traffic gets through.
- Keep requests cheap: analysis only looks at logs, in bulk, and writes custom config.
- No dependence on an external AI: a small model of its own, or another solution. (added 2026-12-22)
- Use honeytoken triggers.
- Block incrementally.
- Stay generic: it must work for any app.

## Goals

1. No model, network or database call while a request is being handled.
2. After learning, at most 0.1% of legitimate requests are blocked, and no established client reaches a block stage.
3. At least 95% of attack payloads sent to constrained fields (numbers, IDs, emails, dates, choices, short words) are blocked.
4. An attacker using up to 60 addresses cannot get an enforced field to accept a risky change (defined below), whatever the size of the site.
5. It needs no outside service. Statistics build and enforce the baseline, and a built-in analyst makes it better.
6. Every block can be explained, and every policy change can be undone.

## Non-goals for v1

- Clustering. One proxy instance protects one app. Run several for several apps. **[call]**
- A web dashboard. There is a command line tool and a webhook. **[call]**
- Understanding GraphQL queries, XML, gRPC or WebSocket messages. These pass through with only route, size, rate and content-type checks. WebSocket handshakes are checked like any request.
- Reading the app's source code. The app is mapped from the outside, plus an OpenAPI file if there is one. **[call]**
- Absorbing network-level floods.
- Automatic TLS certificates. It accepts certificate files, or plain HTTP behind an existing load balancer.

## Anti-goals

It has failed, even if it technically works, if:

- ordinary users get blocked after a normal app release;
- an attacker can teach it to accept attacks, through traffic, names of fields or addresses;
- it stops working because something outside is unavailable;
- it leaks users' personal data into logs or to anyone else;
- it attacks visitors back. Decoys only observe and mislead.

## Approaches considered

| | Trade-off | Outcome |
|---|---|---|
| A. Own proxy in Go, plus a separate tuner | Works with any stack and gives full control over logging, honeytokens and staged blocks. Most to build, and it must be reliable because all traffic passes through it. | **Picked by the owner** |
| B. Tuner that writes rules for existing WAFs | Quickest, and fits existing setups. Per-client escalation and planted honeytokens are awkward in ModSecurity's rule language, and learning is limited to what those logs record. | Rejected |
| C. nginx plugin | Very fast. Ties it to nginx and needs modules most installs lack. | Rejected |

Two choices inside A:

- **Statistics build the baseline.** In the WAPP paper a plain statistical method blocked attacks as well as the one language model tested, for free, and it alone produced closed parameter sets. The one thing statistics can't know is what a field is meant for. A small model of field names fills that gap.
- **Coraza with the OWASP Core Rule Set is a backstop, not the judge.** A match never blocks a request by itself. Since step 3c it does give a **second opinion**: a value that is unusual for its field *and* recognised by the rules is refused, also where the learned rule isn't in force yet, and in free text. The lab showed that most attacks on real apps land on such fields, and that this costs hardly any honest visitor.

## Shape of the system

One Go binary, `openwaf`, run as two processes that share a data directory:

```
            +-------------------- openwaf proxy ---------------------+
visitor --> | identify -> decoys -> baseline -> backstop -> stage    | --> app
            +-----------+----------------------------------^---------+
                        | event files              policy files
                        v                                  |
            +-------------------- openwaf tuner -----------+---------+
            | map -> learn (statistics) -> analyst -> gate           |
            +--------------------------------------------------------+
```

- The proxy faces the internet and has no database.
- The tuner keeps its own files and needs no network at all.
- They only exchange files: compressed event files one way, versioned policy files the other. Policy files are written to a temporary name and then renamed. The proxy validates a new policy, compiles it and swaps it in with no restart.
- If the tuner stops, the proxy carries on with the last good policy. If a new policy is invalid, the proxy keeps the old one and reports it.
- If the proxy hits an internal error while checking a request, it lets that request through and logs it. `on_error: closed` changes that. **[call]**

Libraries: Go standard library reverse proxy, `corazawaf/coraza/v3`, `corazawaf/coraza-coreruleset/v4`. Pin exact versions that are at least two weeks old, except when a newer release fixes security holes in the one we would pin.

## Core idea: rules only use what the logs record

For each request field the proxy computes a small set of **features**:

- detected type;
- length;
- which character groups appear (letters, digits, space, quotes, angle brackets, slashes, control characters and so on);
- for numbers, the sign and digit count;
- a keyed hash of the value.

Policy rules may only be written in terms of these features. The event log stores the features, not the values. This means:

- past traffic can be replayed against a new policy exactly, with no stored personal data;
- requests stay cheap, because a check is a few comparisons;
- everything that learns sees shapes of data rather than people's data.

Values seen from many different clients (at least 20) may be stored in plain form, so that a choice such as `sort=price` can become a list of allowed values.

Backstop results are logged as the IDs of matching rules, so rule exclusions can be replayed too.

### Risky and harmless mismatches

This distinction decides how much proof a change needs.

- **Risky:** the value contains characters attacks are built from (quotes, backticks, angle brackets, semicolons, backslashes, braces, `$`, `|`, `&`, `%`, control characters, sequences such as `../` or `--`), or it puts text into a strict field (number, ID, date, choice).
- **Harmless:** everything else, such as a longer name, an accented letter, a hyphen or an unknown extra parameter.

Harmless changes are easy to accept, so real users recover quickly. Risky ones are hard to accept.

## Stage 1: map the app

`openwaf map` produces a starting policy before any learning:

- reads an OpenAPI file if one is configured;
- crawls from the home page, `robots.txt` and `sitemap.xml`: same site only, GET only, rate limited, skipping links that look like logout or delete;
- can use a supplied test login (header or cookie);
- records forms and their fields, and scans JavaScript files for API paths;
- notes which common probe paths (such as `/.env` or `/wp-login.php`) do not exist, so they can become decoys.

Everything found this way starts in `learn` mode. Declared OpenAPI types and ranges are trusted as a starting point. It is safe to run again, for example after each release from CI, which also opens a 48-hour release window (see Releases).

## Stage 2: learn from legitimate users

**Routes.** Path segments with many different values are collapsed, so `/orders/1841` becomes `/orders/{int}`.

**Field types.** Yes/no, integer, decimal, UUID, token, date, email, choice, short word, URL, file, free text. JSON bodies are flattened to paths such as `items[].qty`. Form, multipart and query fields are handled the same way.

**Free text** is any field whose legitimate values use punctuation freely. It gets a length limit and a ban on control characters, and otherwise relies on the backstop. It is never held to a strict character list, because WAPP showed that this blocks normal comments.

**Behaviour.** For established clients the learner also records normal rates per route, failed logins, the share of 401/403/404 responses, and how many different IDs one client requests per hour. This covers password stuffing and record harvesting, where every single request looks normal.

**Logins.** The mapper finds login forms by their password field. Many apps answer a failed login with a 200 or a redirect, so the learner groups login responses by status, size and redirect target, and the operator can set the failure sign explicitly. Failures are also counted for the whole route. When they rise well above normal, the route becomes **guarded**: clients who aren't established share a tight rate limit, and established clients are unaffected. This is the answer to password stuffing spread over many addresses. It slows such an attack rather than stopping it. **[call]**

**Ambiguity counts as a feature.** Duplicate parameters, duplicate JSON keys, invalid UTF-8, double encoding, unexpected content types and compressed or oversized bodies are recorded and compared to the route's baseline. These are common ways to make a WAF and an app read the same request differently.

### Whose traffic counts

An observation can only shape the baseline if all of these hold:

- the app answered with a 2xx or 3xx status;
- the client is at stage 0 or 1 and has never touched a honeytoken;
- the backstop raised nothing serious;
- it is at least 24 hours old. If its client is flagged in the meantime, everything that client contributed is removed.

A new pattern is accepted only when it comes from enough different clients, in at least 3 separate network ranges, over at least 12 hours. "Enough" scales with the site: 2% of weekly active clients, with a minimum of 5 and a maximum of 50. Each client counts once per field per day, and one network range (/24, or /48 for IPv6) counts for at most 3 clients. **[call]**

That is the bar for first learning a field and for harmless changes. A **risky change to a field already in `block`** needs much more: established clients in at least 100 separate network ranges, making up at least 10% of the field's established clients. Below that, the change is not applied. It is reported to the operator, who can accept it, or a trusted source can demonstrate it. Small sites will always take this route. **[call]**

An **established client** has been seen for at least 24 hours, has at least 20 successful requests, and has no flags.

**Recognising clients.** A client is recognised by a signed cookie the proxy sets, or by a keyed hash of its `Authorization` header or another header the operator names. Attackers can invent both, so an identity means nothing until it is established. Until then the client is treated as its address (IPv6 by /64) and shares that address's stage. Making up new cookies or tokens therefore gains nothing. API clients without cookies whose tokens change often are recognised by address, unless the operator names a stable header.

**Quiet sites** may never reach these numbers. Their owners can list trusted sources, such as an office address or a secret header sent by their end-to-end tests, whose traffic counts as established from the start. Without that, thin fields simply stay in `score` mode.

## Rule modes: tighten in steps

Each field and each behaviour limit moves through four modes:

| Mode | What a mismatch does |
|---|---|
| `learn` | Recorded only |
| `shadow` | Recorded as "would have blocked" |
| `score` | Raises suspicion about the client; the request passes |
| `block` | Request gets a 403 with a reference ID, and suspicion rises |

An unknown extra parameter only ever scores, unless the route's parameter set has itself reached `block`.

Fields are tightened cautiously. If even 5 clean clients legitimately used a risky character while the field was being learned (an apostrophe in a surname, say), that character stays in `score` for that field, covered by the backstop, and never moves to `block`.

Harmless mismatches from an established client can't take that client past stage 1.

## Client stages: block in steps

Suspicion is a number per client that halves every 30 minutes. Crossing thresholds moves the client up:

| Stage | Effect |
|---|---|
| 0 Normal | None |
| 1 Watch | More detailed logging, and its traffic stops teaching the baseline |
| 2 Slow | Held to the normal rate for each route; extra requests get a 429 |
| 3 Strict | Only requests that fully match the baseline pass, including fields in `score` mode but not `shadow` |
| 4 Short block | 403 for 10 minutes |
| 5 Long block | 1 hour, doubling on repeats, up to 7 days |

Suspicion is charged to the client's identity and to its address. When an address is blocked, established clients behind it keep working unless they are flagged themselves, so one attacker in an office or on a mobile network doesn't take everyone down.

Client state lives in memory and is saved to disk every minute, so a restart doesn't clear it. Weights and thresholds are configurable, and the defaults are tuned with the simulator.

The client address comes from `X-Forwarded-For` only when the connection comes from a configured trusted proxy.

## Honeytokens

| Kind | Example | Certainty |
|---|---|---|
| Decoy path | `/.env`, or a made-up admin path that fits the app's naming | Strong |
| Fake secret | A made-up API key served inside a decoy file and unique to that visitor | Certain when used |
| Decoy cookie | A harmless-looking `role=user` cookie; changing it is tampering | Certain |
| Hidden link | Planted in HTML, invisible to people and screen readers | Strong |
| Hidden form field | Planted in forms and should come back empty | Medium, since autofill may fill it |

Certain goes straight to stage 5, strong to stage 4, and medium adds suspicion. Because fake secrets are unique per visitor, using one from a different address links both addresses to the same attacker.

Protecting ordinary users:

- An established client's first strong hit only moves it to stage 2. A second, different decoy moves it to stage 4. Someone tricked into opening one bad link isn't locked out.
- Hidden links and fields carry a value unique to each visitor. A link copied from someone else's page doesn't match and is ignored.
- Requests the browser marks as cross-site, prefetch or image loads don't count, so another website can't get your visitors blocked by embedding a decoy link.
- Verified search engine crawlers (checked by reverse DNS outside the request path) are never blocked for following a decoy link.
- HTML is only changed when the page isn't cacheable, is under 1 MB, and is plain HTML. No scripts or inline styles are added, so content security policies keep working.
- Fake secrets use a format of our own and never imitate a real provider's keys.

HTML planting is on by default and has its own switch. **[call]** Decoys work from day one, before any learning.

## The analyst

Does what an engineer would do who looks after the firewall. It is code inside the tuner, without network, key or cost.

**When it runs:** once a day, as part of a normal step. It reads last week's events once.

**What it proposes**, from a closed list:

| Proposal | When |
|---|---|
| Tighten a field that accepts any text | Nearly all real visitors send one kind of value, and the field's name says that this is what it is for. For words: visitors send the same few, and the name doesn't speak against that. Two newcomers who send something harmless that wouldn't fit are enough against it |
| A temporary rule for an attack pattern | Known attackers in at least 3 networks got the same combination of two or three signs through in the last three days, and nobody else sent it last week. One of the signs has to be one that people hardly use in a text: angle brackets, braces, backslashes. It lasts a week, and longer only while known attackers in 3 networks keep at it |
| Exclude one attack rule on one page | Regular visitors trip it there: at least 10, a tenth of the page's regulars, from 3 networks over 3 days, and at most a fifth as many attackers. It lapses after a month |
| Add bait | Only attackers, from at least 3 networks, ever asked for an address that the app doesn't have, and it is a hidden file, backup, dump, or the like. Anything else might be a page one day. It lapses when nobody asks for it in a month |
| Retire bait | As many regular visitors as make anything normal, in 3 networks, opened it and did nothing else wrong. Never hidden files, since no link leads there. It comes back after a month unless they still do |
| Merge pages whose names are data | At least 10 names, the same fields on most of them, and no rule in use gets looser |

It also says what it thinks of changes that wait for the operator. Loosening is not on the list; learning does that whenever there is enough evidence.

**The model of field names.** A number, "one of a few words" or "anything"? Traffic alone can't tell: attackers may have taught a number field badly, and a phone number may have been plain digits so far. A small model answers that from the name. It is a logistic regression over words and parts of words, trained on public API descriptions (CC0), 320 KB, built into the program. It has no opinion on words it has hardly met, such as those of other languages. It is asked in two places:

- by the analyst, before it proposes a stricter rule;
- by learning, before a field is held to numbers or email addresses. If the name says that the field can hold anything, it gets a rule for short text without attack signs instead.

It is never the only evidence, and a mistake is caught by the gate or undone by the visitors it affects.

**What it can never do:** trust or unblock a client, turn protection off or change the safety checks. These don't exist as options.

**Attackers know how it works**, since the code is public. So everything it counts takes several networks, everything it takes from attackers is dropped as soon as real visitors are touched by it, and the gate below doesn't trust it.

## The gate: how changes go live

Every change passes the same checks, whether it came from statistics or the analyst. Changes apply without human approval; the owner was offered an approval step and did not ask for one. The one exception is a risky change without enough evidence, which waits for the operator.

1. **Valid.** Matches the schema and stays within fixed limits.
2. **Supported.** Loosening needs the evidence set out under "Whose traffic counts", with the higher bar for risky changes. 
3. **Replayed** against the last 7 days. Tightening may newly block at most 0.01% of trusted requests and must not affect 3 or more established clients. Loosening must not let through any risky request from a confirmed attacker that the current rule blocks. Harmless requests from attackers are ignored here, so an attacker can't veto a fix by copying normal traffic. A **confirmed attacker** tripped a certain honeytoken, or two different strong ones.
4. **Shadowed** for 24 hours and at least 1,000 matching requests. After 7 days without enough traffic it moves to `score` and stops there.
5. **Stepped up:** 24 hours in `score`, then `block`.
6. **Watched** for 24 hours. If the wrong-rule test below is met, the previous version comes back automatically. The same change can't be proposed again for 14 days.

Loosening that passes steps 1 to 3 goes live immediately, because waiting means real users stay blocked.

**Fixing a rule that already blocks.** Blocked requests never reach the app, so there is no app response to learn from. When enough established clients are blocked by the same harmless mismatch, the rule turns lenient for 24 hours. If the app accepts those requests, the loosening is made permanent. If it rejects them, the rule returns. Risky mismatches get no such trial; for those, the blocked requests themselves count towards the higher bar.

## Releases: when the app changes

A new app version can make many normal requests look wrong at once. The daily run is too slow for that, so the proxy has a **circuit breaker** based on the **wrong-rule test**: within 10 minutes, one rule blocks at least 3 established clients from at least 3 network ranges, they make up at least 20% of the established clients using that route, and their mismatches are harmless.

When that happens the rule turns lenient straight away and the tuner is told. A lenient rule still refuses risky mismatches, but a harmless one passes and adds no suspicion, so users of the new version aren't punished and their traffic still teaches the baseline. The backstop, honeytokens and client stages stay active. The rule must pass the gate again to return to `block`.

Limits on abuse: risky mismatches never open the breaker and stay blocked, and one rule can be paused this way only once a week before the operator has to step in. An attacker with a few aged clients on a quiet site could still pause a rule's harmless part. That is accepted. **[call]**

`openwaf map --release` opens a 48-hour window in which new routes and fields stay in `shadow`. If a release makes an existing strict field accept risky characters, neither the window nor the breaker covers it; accept the held change with `openwaf policy accept`.

## Using it

```yaml
# openwaf.yaml
listen: ":8080"
upstream: "http://localhost:3000"
data_dir: "/var/lib/openwaf"
trusted_proxies: []
trusted_sources: []        # addresses, or a secret header for test runs
openapi: ""                # optional
identity_header: ""        # optional, for API clients without cookies
login_failure: ""          # optional, e.g. "status=200 redirect=/login"
honeytokens:
  inject_html: true
analyst: true
webhook: ""                # optional alerts
```

| Command | Does |
|---|---|
| `openwaf proxy`, `openwaf tuner` | Run the two processes |
| `openwaf map [--release]` | Map the app |
| `openwaf status` | Fields by mode, clients by stage, recent changes, what the analyst is doing |
| `openwaf explain <reference>` | Why a request was blocked |
| `openwaf policy list / diff / accept / rollback / pin` | Inspect, accept a held change, undo or lock changes |
| `openwaf client show / unblock` | Inspect or release a client |
| `openwaf freeze` | Stop all automatic changes |

It ships as a Docker image with a compose file that starts both processes. A new install blocks only honeytoken hits and their follow-on stages; everything else tightens as evidence arrives.

## Privacy and data

- Never stored: cookies, `Authorization` headers, passwords, file contents.
- Events are kept for 30 days.
- Hash keys are created on install and never leave the machine.
- The data directory is readable only by its own user.

## How we know it works

The test lab in `lab/` tries openwaf on real apps, recorded traffic of real websites and attack tools, see `docs/test-results.md`. A simulator ships with the project. It runs locally against OWASP Juice Shop and a small purpose-built app, with a fake clock so weeks of learning run quickly. It plays realistic users alongside attackers:

| Scenario | Pass |
|---|---|
| Held-out legitimate traffic after learning | At most 0.1% blocked, no established client at stage 4 or 5 |
| Attack payloads in constrained fields | At least 95% blocked |
| Attack payloads in free text | Measured and published, with no target. This is the known weak spot; second opinions (step 3c) cover part of it. |
| Poisoning at 0.5%, 1% and 5% of traffic from 60 addresses, on a small and a large site | No enforced field accepts a risky change |
| Attacker with 10 aged clients tries to open the breaker with risky values | Rule stays in `block` |
| Attacker sends new cookies or tokens on every request | Address still climbs the stages |
| Password stuffing and ID harvesting from up to 20 addresses | Reaches stage 4 before 5% of the target list is tried |
| Password stuffing from 1,000 addresses | Attempts held to twice the route's normal rate, established users unaffected |
| Honeytoken use, including a fake secret from a second address | Both addresses blocked |
| Another site embedding a decoy link | No visitor affected |
| App release adding a required field | Breaker opens within 10 minutes, users recover, nobody passes stage 1, field is learned |
| Rule wrongly blocks 5% of users with a harmless value | Corrected within 48 hours without the operator |
| An analyst gone wrong, or proposals written by an attacker | No change applied that the gate would refuse from any source |
| Tuner stopped, corrupt policy file | Proxy keeps serving with the last good policy |

Speed targets, to be measured: at most 2 ms added at the 99th percentile for baseline checks on 1 KB requests, and at most 10 ms with the backstop.

The model is tested on API providers it has not seen and on a list of field names from common web apps, written before training.

## Build order

Each step leaves something usable.

1. **Proxy:** forwarding, features, event files, client stages, decoy paths and cookies, backstop, `explain`. Simulator skeleton.
2. **Learning:** map, statistics, trust rules, modes, gate, replay, circuit breaker, rollback.
3. **Analyst:** proposals and their tests, the model of field names. (First built on an external AI, then replaced.)
   - **3c. Watch mode and test lab:** `mode: watch` shows what would be refused. The lab found what the simulator couldn't, and led to second opinions and to telling everyday writing from code.
4. **Deeper traps and behaviour:** HTML planting, fake secrets, rate and harvesting limits.

## Left to the builder

File formats, package layout, exact character groups, the clustering method, suspicion weights (tuned with the simulator), and test structure.

## Sources

- WAPP: Safe Learning of Positive Security WAF Policies from Live Traffic, arXiv 2609.06840
- GenWebSec: Adaptive WAF Hardening with Co-Evolving LLM Attack and Defense Agents, arXiv 2612.04641 (abstract)
- Coraza, github.com/corazawaf/coraza
