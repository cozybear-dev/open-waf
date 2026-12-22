# Step 3: AI Tuner Implementation Plan

> **Replaced in part on 2026-12-22.** The external AI is gone; see [step 3b](2026-12-22-step-3b-local-analyst.md). The proposals and their tests described here are still in use.

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [x]`) syntax for tracking.

**Goal:** Once a day an AI reads a summary of what the firewall saw, looks things up, and proposes changes. Every proposal has to prove itself against real traffic before it counts.

**Architecture:** The tuner writes a report after every step. A third process, `openwaf analyst`, turns it into a brief, asks an AI for an answer in a fixed format, does the lookups it asks for, and hands its proposals to the tuner. The tuner tests them like its own ideas. The AI gets no tools, no files and no raw request data.

**Tech Stack:** As before, plus `anthropic-sdk-go/v2` for the API route. The subscription routes run a program the user already has.

**Spec:** `docs/superpowers/specs/2026-12-21-open-waf-design.md`, section "The AI tuning engineer".

## Global Constraints

Those of steps 1 and 2, plus:

- The gate assumes the AI has been hijacked. No proposal takes effect on the AI's word.
- The AI never sees a request's values, only their shape and how many visitors sent them.
- At most 15 lookups, 4 rounds and 20 proposals per run. One run a day, or sooner when something waits for the operator, but never twice within an hour.
- API spending stops at `monthly_budget_usd`.
- openwaf never reads, stores or passes on anyone's sign-in.

## Which AI

| `tuner.ai` | What it uses | Billing |
|---|---|---|
| `claude` | The Claude API | API key |
| `claude-code` | The `claude` program, as the user signed in to it | Subscription |
| `codex` | The `codex` program, as the user signed in to it | Subscription |
| `command` | Any program that reads a prompt and prints an answer | The program's |
| `off` | None | |

Subscriptions are meant for a person's own use. So the subscription routes are for someone running openwaf for their own site, with their own program and sign-in. Anyone offering openwaf as a service has to use the API. T3 Code runs the same programs, so what works there works here. Handing the work to a T3 thread is left out, because such a thread has a shell, and what it reads was partly written by attackers.

**How the programs are locked down.** They start in an empty folder, with a short list of environment variables and without the API keys that would switch them to paid use.

- `claude`: no built-in tools, no MCP servers, no settings, hooks, skills or saved session.
- `codex`: the user's configuration ignored, shell, web, apps, plugins and subagents off, read-only sandbox, no saved session. It keeps a patch tool that the sandbox refuses.

**Where it runs.** With Docker, the data is in a volume and the sign-in is on the host. `openwaf analyst --via "docker compose exec -T tuner openwaf"` runs on the host and talks to `openwaf desk` in the container over standard input and output. No port is opened.

## What the AI can propose, and how it is tested

| Proposal | Test before it counts |
|---|---|
| `tighten` a rule | Runs next to the current rule for a day and 1,000 requests, then against last week's traffic. If it would refuse a single real visitor, it is dropped, or held for the operator when few stand against many. Once in force, two real visitors who are refused bring the old rule back |
| `exclude` an attack rule on a page | At least 5 real visitors in 3 networks tripped it there, and five times as many as attackers did. At most 3 per page |
| `add_bait`, `retire_bait` | No real visitor ever asked for that address, not even through a broken link. At most 20 additions. An original path goes only if real visitors ask for it, and at least 5 of those remain |
| `temporary` rule for an attack pattern | Has at least one risky sign, fits what at least 3 suspect clients sent, and no real visitor last week. A day in `score`, then `block`, gone after at most 14 days, and dropped as soon as two real visitors match |
| `merge` the pages under a path | At least 10 names there, used by as many real visitors as make anything normal, and no rule in use gets looser or weaker |
| `advise` on something held | Shown to the operator, nothing more |
| `note` | Shown to the operator, without control characters |

Loosening is missing on purpose. Code does it whenever there is enough evidence, and nothing the AI says can lower that bar.

## Review Focus

1. A program that prints something else, hangs, is signed out or has run out of quota: the run ends, says why in plain words, and nothing breaks. → Task 3
2. The AI proposes something absurd, or an attacker speaks through it: no visitor notices. → Tasks 2, 4
3. The report of a huge site: the brief stays below its limit and says what was left out. → Task 3
4. The same bad idea every day: refused at once for 14 days. → Task 2
5. The analyst runs on the host while Docker is down: a clear message. → Task 3

## Tasks

### Task 1: Rules on trial, patterns and evidence

- [x] `policy.Rule.Next`, `policy.Pattern`, `(*Policy).Temporary(now, route, fields)`; exclusions follow merged pages
- [x] `learn`: which attack rules matched, for whom and in what kind of value; names per path; who fell for which bait

### Task 2: Proposals and report in the tuner

- [x] `tuner.Proposal`, `(*Tuner).Propose([]Proposal) []string`, `tuner.Report`, written to `tuner/report.json` after every step
- [x] Tests: each row of the table above, both ways, and that a hijacked AI can't refuse a visitor, accept an attack or change a held item

### Task 3: The analyst

- [x] `analyst.Desk` (local and `--via`), `analyst.Brief`, `analyst.Run`, the four providers, the books
- [x] Tests with stand-in programs and a stand-in API; every failure in Review Focus

### Task 4: Everything together

- [x] Commands `analyst`, `brief`, `desk`; compose service for the API route; README
- [x] Simulated weeks with a scripted AI, a careless one and a hostile one
- [x] A real run with `claude` and with `codex` on simulated data
- [x] Full tests, race checks, fresh review, fixes, commit

## Decisions made while building

Each line gives the decision, the reason, and what it costs if wrong.

- **The AI gets no tools, not even read-only ones.** The plan started from a tool protocol. A written brief and a written answer work with every program and leave nothing to hijack. Cost: at most four rounds of questions.
- **No raw samples of attacks.** The design allowed masked ones from confirmed attackers. Shapes turned out to be enough in real runs. Cost: the AI can't name the exact attack.
- **One real visitor is enough to stop an idea of the AI**, while code tolerates a few in one network. Cost: some good ideas wait for the operator.
- **`@` is written out as (at) in every prompt**, since Claude Code replaces `@path` with the content of that file. Its setting against that is on as well.
- **A run is entered in the books before it starts.** If that fails, it doesn't take place. Cost: a failed run counts as one.
- **Merges found by code follow the same rule as those the AI asks for:** none may loosen a rule in use. This also closes a gap left by step 2.

A reviewer found 14 problems in the first version of this step, 2 of them critical. All were fixed, each with a test, and the tests were checked by breaking the safeguards on purpose. The fixes had no second review.

**Tried for real:** Codex, through a subscription, against a tuner in a locked-down container. In 25 seconds it found all the traps in a sample site. Claude Code answered a small locked-down test the same way, but the sign-in on the machine then ran out, so a full run with it is still to be done. The API route has only been tested against a stand-in.
