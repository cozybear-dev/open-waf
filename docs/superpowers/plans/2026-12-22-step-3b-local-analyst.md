# Step 3b: Built-in Analyst Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [x]`) syntax for tracking.

**Goal:** Replace the external AI of step 3 by something that is part of openwaf: no network, no key, no cost, no other program.

**Why:** The owner wants openwaf not to depend on an external AI. That also removes a way in for attackers, who could write text for the AI to read.

**Architecture:** The analyst is code inside the tuner. Once a day it looks at the same evidence as before and files proposals with the same gate, which tests them against real traffic. The gate doesn't change: it never trusted the AI, and it doesn't trust this either.

**Tech Stack:** Go standard library only. The Anthropic SDK goes.

**Spec:** `docs/superpowers/specs/2026-12-21-open-waf-design.md`, section "The analyst".

## What the AI did, and what does it now

| Job | Now |
|---|---|
| Knowing what a field should hold: `limit` a number, `first_name` anything | A small model that reads the field's name |
| Knowing whether a field has a fixed set of values, such as a sort order | Counting: do visitors keep sending new values, or always the same few? Values are only known by their hash |
| Spotting an attack going round | Combinations of signs that several suspects sent and no real visitor did |
| Switching off attack rules that misjudge a page | The counts the gate asks for anyway |
| Inventing bait | Not inventing: taking over hidden files, backups and the like that only attackers ask for |
| Seeing that pages are one kind | They have many names and the same fields |
| Advice on what is waiting for the operator | What the model says about the field, and how many visitors in how many networks |

## The model

- **Input:** the name of a field, split into words, with the name it is nested under. **Output:** a probability for each kind: yes/no, whole number, decimal number, date, ID, email address, web address, one of a few words, or anything.
- **Form:** multinomial logistic regression over hashed words and parts of words, with weights of one byte. No library, a few microseconds per name, 320 KB in the program.
- **Training data:** the OpenAPI Directory of APIs.guru, CC0, commit `f04b8d0bcd39c52e1cf3ad7a5fe744709832ae49`. About 4,000 API descriptions in which each field has a name and a declared type.
- **Labels:** the declared type, format, list of values and example. Text without any of these is "anything".
- **Balance:** each provider counts once for a name and kind, so that Azure's 1,800 descriptions don't drown the rest.
- **Tests:** on providers it hasn't seen, and on a list of field names from common web apps, written before training. What counts is how often it is right when it is sure, compared with a plain table of last words.

A wrong guess is harmless: the stricter rule first runs next to the old one, and one real visitor against it is enough to drop it.

## Global Constraints

Those of steps 1 and 2, plus:

- Nothing the analyst says takes effect without the gate.
- It runs inside the tuner, at most once a day, and reads last week's events at most once per run.
- At most 20 proposals per run, the most useful first.
- Same evidence, same proposals: no randomness, no clock other than the tuner's.
- `openwaf` has no code left that talks to an AI service or starts another program.

## Review Focus

1. The model is wrong about a name with confidence: no visitor is refused more than once. → Task 3
2. Attackers steer what is counted, such as values, addresses and hits: nothing opens, and no real visitor ends up in a trap. → Tasks 3, 4
3. A site with thousands of fields: the daily look stays cheap. → Task 3
4. A site that used the AI before: its state file still loads, and old settings give a clear message. → Task 5

### Task 1: Training data

**Files:** `tools/names/extract.go`, `tools/names/main.go`

- [x] Read the archive as a stream, without unpacking it. Parse each description, and write one line per provider, parent, name and kind.
- [x] Run it without network, on a read-only mount.

### Task 2: The model

**Files:** `internal/names/names.go`, `internal/names/model.bin`, `internal/names/names_test.go`, `internal/names/testdata/web.tsv`, `tools/names/train.go`

**Interface:** `names.Guess(field string) names.Odds`, a probability for each kind, empty without an opinion; `Odds.Holds(kind)` for how likely a field is meant for what visitors send.

- [x] Write the list of web field names first.
- [x] Split names, hash parts, multiply, normalise. The trainer uses the same code for splitting.
- [x] Train, measure against the table of last words, pick the threshold on training providers only.
- [x] Embed, and test that the measured quality holds.

### Task 3: Stricter rules

**Files:** `internal/tuner/analyst.go`, tests

- [x] A field where the model is sure and nearly all visitors agree: propose that kind.
- [x] A field whose visitors send single words from a closed set: propose single words.
- [x] Never where real visitors would be refused in number, where the operator has decided, or where it failed lately.

### Task 4: Attack patterns, false alarms, bait, merging, advice

- [x] Each from evidence the gate accepts, with a reason in plain words that has the numbers in it.
- [x] Bait that real visitors start to ask for is retired.

### Task 5: Take out the external AI

- [x] Remove `internal/analyst`, the commands `analyst`, `brief` and `desk`, the settings under `tuner:`, the `analyst` service and the SDK.
- [x] Old settings: say what to remove.
- [x] README, design, example, compose file.

### Task 6: Prove it

- [x] Simulated weeks: the shop, the poisoned field, the attack on the comments, and proposals gone wild.
- [x] A live run in Docker.
- [x] Fresh review, fixes, and breaking each safeguard on purpose to see a test fail.

## Decisions made while building

Each line gives the decision, the reason, and what it costs if wrong.

- **The model answers a narrower question than planned.** Not "what does this field hold?" but "visitors nearly all send numbers; is that what it is for?" That doubles the number of fields it can help with. Cost: without traffic it says nothing.
- **The model also protects visitors.** A field whose name says that it can hold anything is no longer held to digits because everyone typed digits so far. This wasn't planned; a test showed that someone at house number 12a was refused for good. Cost: fields such as postal codes accept short text without attack signs.
- **A regular who keeps sending a harmless single word is heard after half a day.** It took five people before.
- **No opinion on unknown words.** Without that, the model took Dutch and German names for numbers. Cost: it helps less with apps in other languages.
- **Only loot becomes bait:** hidden files, backups, dumps, keys. Attackers could otherwise have made a trap of `/contact`.
- **Newcomers count against a change, not only regulars.** Cost: attackers can pose as newcomers and so prevent a stricter or temporary rule. They can't open anything that way.
- **A temporary rule needs a sign that people hardly use in a text.** SQL injection written with quotes and dashes only is left to the attack rules. Cost: less protection for free text.
- **What the analyst brings about lapses after a month** unless its reason is still there: attack rules that are off, bait added or taken away.
- **An equals sign counts as a sign of code** in fields for words and numbers. `1 or 1=1` has no other.
- **Attack requests that got through no longer make their sender look real.** This closes a gap left by step 2.

**Reviews.** A first reviewer found 13 problems, a second one 8 in the fixes. All were fixed, each with a test, and about 40 safeguards were broken on purpose to see that a test notices. The last fixes had no third review.

**How good the model is** is in [tools/names](../../../tools/names/README.md). In short: somewhat better than a table of last words overall, and clearly better where a mistake would refuse real people.

**Tried for real:** the container, without network, on the data of a simulated site under attack. Not yet on a real site.
