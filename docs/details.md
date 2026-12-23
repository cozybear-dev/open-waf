# open-waf in detail

To set it up, start with the [README](../README.md). This page is for looking things up.

[Commands](#commands) · [How it learns](#how-it-learns) · [Honeytokens](#honeytokens) · [Limits on what looks normal](#limits-on-what-looks-normal) · [How it treats visitors](#how-it-treats-visitors) · [The analyst](#the-analyst) · [What it stores](#what-it-stores) · [Docker and visitors' addresses](#docker-and-visitors-addresses) · [How well it works](#how-well-it-works) · [Speed](#speed) · [Limits](#limits) · [What is built](#what-is-built) · [Development](#development)

## Commands

In Docker, put `docker compose exec openwaf` in front of each, or use the short `ow` from the [README](../README.md).

| Command | Does |
|---|---|
| `openwaf proxy` | Runs the firewall |
| `openwaf tuner` | Runs the part that learns |
| `openwaf map [--release]` | Looks at your app: pages, forms, scripts and an OpenAPI file if you have one. It only sends GET requests and skips links that look as if they do something, such as delete or approve. `--host` sets the public hostname, `--header` adds a header such as a test login. Use a login with few rights, since apps can have links it doesn't recognise |
| `openwaf status` | Overview: rules, visitors, recent changes, what the analyst is trying, and what is waiting for you |
| `openwaf explain <reference>` | Shows why a request was refused |
| `openwaf client show`, `client unblock <id>` | Lists visitors under suspicion, and releases one |
| `openwaf policy list`, `log`, `diff <version>` | Shows the rules, and what changed and why |
| `openwaf policy accept <id>`, `dismiss <id>` | Decides on a change that is waiting for you |
| `openwaf policy undo <P...>` | Ends a change the analyst brought about |
| `openwaf policy rollback <version>` | Goes back; the tuner leaves those rules alone for two weeks |
| `openwaf policy pin <rule>`, `unpin <rule>` | Keeps one rule as it is |
| `openwaf freeze`, `unfreeze` | Stops or allows all automatic changes |
| `openwaf check` | Checks the configuration and policy |

All settings are described in [openwaf.example.yaml](../openwaf.example.yaml).

## How it learns

For every input of every page the tuner works out what real visitors send: whole numbers, dates, email addresses, IDs, short text or free text. A rule then goes through three steps, at least a day each:

| Step | What happens to a request that doesn't fit |
|---|---|
| `shadow` | It is only noted |
| `score` | It passes, and raises suspicion about the visitor |
| `block` | It is refused, with a reference the visitor can quote |

**Expect about four days** from the first visitors to the first blocking rules, on pages with a thousand or more requests a day. Quieter pages take longer and may stop at `score`. To speed that up, let your own tests show what is normal: list their address or a secret header under `trusted_sources`. Trusted sources aren't blocked by learned rules, so keep the list short.

**It is easy on new but harmless things and strict on risky ones.** In text, rules never object to letters, accents or ordinary punctuation. By themselves, an apostrophe and other signs the way people write them never get anyone refused: `O'Brien`, `Smith & Sons`, `"red shoes"`, `50% off`, `$80`, `<3`, `;)`, a dash, or a web address with `&` in it. What they refuse is what attacks are made of, such as angle brackets and semicolons, in places where your visitors don't use them. Fields for numbers, dates and IDs are held to exactly that. A negative number is refused where nobody sent one before and the name of the field suggests an amount, such as `quantity` or `price`. Parameters it doesn't know, such as those added by adverts, never get anyone refused.

**It repairs itself.** If a rule suddenly refuses several regular visitors for something harmless, it lets such requests pass within minutes, and is adjusted once your app has shown that it accepts them. What could be an attack is still refused meanwhile. Risky changes to a rule that already blocks need regular visitors from 100 different networks. With fewer, they wait for you in `openwaf status`. A single regular who keeps sending something that can do no harm at all, such as `12a` as a house number, is accepted after half a day.

**In watch mode** (`mode: watch`) all of this goes on in the same way, only nobody is refused. openwaf makes the same decisions, learns the same and writes the same log, so `openwaf status` shows what protecting would have refused. The number of requests runs a bit high: someone who would have been stopped goes on browsing, and each further page counts. When you switch to `protect`, everyone starts with a clean slate. The bait cookie is set in watch mode too, and uploads that stall are still cut off.

**After you release a new version** of your app, run `openwaf map --release`. New parameters then don't count against anyone for two days.

## Honeytokens

The [README](../README.md#honeytokens) says what they are and how to set them. This is how they work.

- **Bait paths.** Built in are `/.env`, `/.env.local`, `/.env.production`, `/.git/config`, `/.aws/credentials`, `/.ssh/id_rsa`, `/.vscode/sftp.json`, `/wp-login.php`, `/wp-config.php.bak`, `/phpmyadmin/index.php`, `/actuator/env`, `/backup.sql`, `/dump.sql`, `/config.php.bak` and `/server-status`. The analyst adds others that only attackers ask for, and `honeytokens.paths` adds yours. A path only counts when your app's own answer shows that the page isn't there. An app that gives the same page for every address doesn't show that, so openwaf warns in the log if you add paths of your own there.
- **Made-up files.** For `.env` files, `/.git/config`, `.json`, `.sql` and `.php.bak` files, the visitor gets a made-up file instead of your app's "not found". Other bait paths, and your own unless they end like that, just answer what your app answers. The password is worked out from the address that asked, so nothing has to be stored to recognise it.
- **Where a made-up password counts.** In a password field of a form or in JSON, in `Authorization`, and in headers such as `X-Api-Key`. Not in a link, an ordinary text field or anything another website sent, so nobody can get someone else blocked with it. It is recognised for as long as the key in `data_dir` stays the same. Whoever it was given to is only blocked with it on the same day, and once, since the address may be someone else's later.
- **Traps in pages.** They go into whole HTML pages for visitors who aren't regulars yet, and for programs. Each visitor gets their own address, which works for that visitor only, today and tomorrow. So passing one on does no harm. The link is inside a `<template>`, which browsers don't show. Pages that shared caches may keep, pages marked `no-transform`, downloads and pieces of pages stay as they are, and in pages of frameworks such as Next.js and Nuxt only the comment is added. A page with traps is marked as private to that visitor and loses its `ETag`.
- **`robots.txt`** gets the line only if your app has that file, in each group of rules. Search engines then stay away from the traps.
- **The cookie** turns itself off if your app uses the same name.
- **Not blocked:** search engines (checked by DNS), trusted sources, and visitors who were sent there by another website, by a link or an image. On sites without HTTPS browsers say less about where a request came from, so a determined site could still manage it there.
- **One mistake with a bait path** is forgiven for regular visitors, and for everyone who opens it in a browser: someone may have posted a link to it. The traps in pages are made for one visitor, so those count at once.
- **Bait that catches the wrong people** is taken away for a month by the analyst: when regular visitors keep walking into it or, for traps in pages, newcomers from three networks who do nothing else wrong. `openwaf status` shows it, and `openwaf policy undo <P...>` brings the bait back.
- **In watch mode** nothing is added to pages or `robots.txt` and no files are made up. Bait paths and the cookie are only logged.

## Limits on what looks normal

Someone who tries stolen passwords, or opens order after order, sends nothing odd. It only shows when you count. Whoever goes over a limit is told to wait (429, with a reference). `limits: false` switches this off.

**Sign-ins.** openwaf recognises them by the password in the request, or by Basic authentication. It tells from the answer whether it worked: an error status, a redirect back to the sign-in page, or a page that asks for a password again mean that it didn't. If an app sends people somewhere else, that can mean either. openwaf learns which, from people in at least three networks, so that one attacker can't teach it. Until then, and with apps that never show it, it leaves the matter open. `login_failure` settles it. A page only counts once someone has signed in there, and twice unless its address says what it is, such as `/login`. Otherwise it may be a page for signing up, or for adding users.

| What it notices | What follows |
|---|---|
| Someone fails for 5 different accounts within an hour, and more than three times as often as they get in | Suspicion: 10 points for each further failure, so a block after about 11 tries. Where ten or more people have come back with a cookie, such as at a school, they take turns instead: six tries a minute |
| The same, but it isn't certain: the app doesn't show whether they got in, or more of them seem to get in than there are people | They take turns: six tries a minute. An address may try twenty accounts first, and two more for each person who came back with a cookie |
| Someone tries 10 different passwords for one account within an hour | One try a minute for them, for that account |
| Strangers fail 20 times for one account within an hour | Strangers take turns for that account: six a minute for those who haven't failed for it, and one for the rest |
| On one page, far more sign-ins by strangers fail than normal | Strangers take turns: those who have hardly failed go first, the others share twice the normal rate |

- **Only what is certain gets anyone blocked.** Every sign that people at an address do get in counts in their favour. An office where one in three mistypes doesn't notice anything.
- **An account has one password.** So if the app doesn't show whether it was right, two different ones may have been, and any others count as wrong.
- **Regular visitors** aren't held up by what strangers do, and neither is someone who uses the same password as earlier that day at the same place. When someone at their address keeps failing with a stock of old cookies, only those who failed twice themselves that day have to take turns.
- **What one person does** is held against that person alone, if their cookie is a day old and they have used your site. Newcomers count together with their address.
- **Getting in somewhere else** makes up for nothing. Most pages don't look at a name and a password, so it only counts on the page where it happened. For Basic authentication the address must have asked for a password before.
- **The account** is whatever the form's own fields say it is. openwaf learns those from people who get in, so an attacker can't hide it among made-up ones.
- **Normal** is what the busiest ten minutes of a day look like, over two weeks. Until three days have passed, it takes more than 20 failures in ten minutes. There also have to be twice as many failures as successes.
- **The same wrong password again** isn't guessing, so a program with an old password is left alone.
- **If nobody can sign in any more**, the app may be broken. As long as nobody has got in since the last five failures of an address, it isn't blocked if it has been in good use for a day, or if someone there may have signed in earlier that day. Neither is one where no more accounts fail than there are people. They take turns.
- **What openwaf can't read**, such as a large upload to a page where people also sign in, isn't taken for a sign-in. It counts as a failed sign-in only if the app answers that way. If there is a name and password in the part it could read, the unread part may hold another pair, so the same pair again counts as well.
- **From a network of 1,000 addresses**, each gets about two tries a day before it has to queue, and each range of addresses (a /24, or a /48 with IPv6) about ten.

**Opening everything.** For each address with a variable part, such as `/orders/1841` or `/product?id=7`, openwaf learns how many different ones visitors open in their busiest hour. The limit is five times what all but the heaviest few do, and at least 25. It needs three days of evidence from at least 5 networks, a day old, so it starts at about day 5. Pages that too few people use for that share one limit, or attackers would take the road that nobody else does.

- **Over the limit** only new ones are refused. What someone opened within the last half hour stays available. A page that asks for forty things at once counts as one offence, and so does reloading it.
- **Whoever goes on** for about two minutes is blocked if they have a cookie or a token, and nobody else at that address is. Without either it may be many people, so an address is only blocked after ten times the limit, and never when ten or more people there have come back with a cookie.
- **Regular visitors** get four times as much, and going over that never gets them blocked. Whoever still needs more on two days gets twice what they used. The same goes for a program with a token, and for an address with several regular visitors behind it.
- **At one address** everyone new counts together, and so do all regulars, because cookies cost an attacker nothing. Each person who comes back with their cookie makes room for more, so schools, offices and mobile networks fit in.
- **Addresses that don't exist** or that someone isn't allowed to see (401, 403, 404) have a limit of their own, at least 20. That stops programs that guess addresses: over the limit they don't get to see whether something is there, on the page where they were guessing. Other pages, and what they opened before, stay available. Regular visitors get ten times as far, so that a partner's program survives a moment in which your app is down. Missing pictures, styles and scripts don't count, until there are ten times as many. Even then the ones that do exist still come through.
- **A new version of your app** may open much more on every page. After `openwaf map --release` nobody is held up for two days. Without that, everyone gets ten times the room when a fifth of the regulars go over a limit within ten minutes, and it is learned anew.
- **Another website** can make its visitors' browsers ask for anything. What it sends that way is counted apart, and doesn't get anyone blocked. Only a link that someone clicked counts as their own, not a frame or a page that moves on by itself. A website that your app lets in by name (CORS), such as your own on another domain, doesn't count as another. Signing in from there never gets an address blocked, since browsers don't send openwaf's cookie along and it can't count people. If a page of your app lets in every website that way, openwaf can't tell yours from the rest, so there is ten times the room on that page and still nobody is blamed. Signing in from another domain works too: with many wrong passwords from one address, people there take turns, six tries a minute.
- **Links that differ for everyone**, such as one from an advert or an email, don't use up the room of others at the same address. Whoever is asked to wait gets a cookie, and from then on counts as a person of their own.
- **Search engines** are left alone, once DNS has confirmed who they are. While DNS doesn't answer they are believed, for five minutes.
- `openwaf policy list` shows the limits and who has more room. A limit that you change in the policy file (`policy/current.json` in `data_dir`, then restart) stays as you set it, whether or not you raise the version in the file.

## How it treats visitors

Suspicion builds up per visitor and halves every 30 minutes.

| Stage | Effect |
|---|---|
| 0 Normal | None |
| 1 Watch | Recorded |
| 2 Slow | At most 60 requests a minute |
| 3 Strict | Anything that doesn't fit the learned rules, matches an attack rule or is oddly formed is refused |
| 4 Short block | 10 minutes |
| 5 Long block | 1 hour, doubling each time, up to 7 days |

- **[Honeytokens](#honeytokens)** lead to a short block, and changing the cookie or using a made-up password to a long one.
- **Regular visitors**, known for a day with 20 or more successful requests, keep working even when someone else at their address is blocked.

**The second opinion.** The OWASP attack rules know most known attacks, but on their own they misjudge honest visitors now and then. So openwaf asks them only about values that are unusual for their field: values that don't fit the learned rule, or that hold signs nobody uses there. If both agree, the request is refused. That also works for rules that aren't blocking yet, from `score` on, and in free text.

- **Only rules that proved reliable count.** Seven attack rules take "; find", "time (as" or "Scan & Print" for a command, and only count if what follows looks like one. Three others only count if there is more against the value. [Test results](test-results.md) shows how that was measured.
- **It mends itself.** If it refuses regular visitors in three networks, or a crowd of newcomers, openwaf does without it for that field for a month. If it is only one or two regulars, `openwaf status` asks you. Accepting switches it off for that field for good.
- **Fields without a rule** get second opinions too: those that few people use, and those that are always empty. openwaf then only knows which signs people use there.
- **Where people paste code** all the time, such as in a developers' forum, openwaf doesn't ask, since everything looks like an attack there.

The attack rules also run on every other request. By default their matches are just recorded. With `backstop: { mode: score }` they raise suspicion too, up to stage 3. They never refuse anything on their own. `off` saves the processor time, and does away with second opinions.

## The analyst

Once a day the tuner goes over the week as an engineer would, and proposes changes:

| It notices | And proposes |
|---|---|
| A field accepts any text, but is meant for a number, a date, or one of a few words | A stricter rule |
| Attackers in several networks send the same kind of thing, and it gets through | A temporary rule against it, for as long as the attack goes on |
| An attack rule keeps misjudging what regular visitors do on a page | Not counting it there for a month |
| Only attackers ever ask for a hidden file, backup or dump that your app doesn't have | Using it as bait |
| Visitors who do nothing else wrong keep walking into a piece of bait | Taking it away for a month |
| A path has many pages that all work the same, such as `/brand/acme` | Treating them as one |

It also gives its opinion on changes that are waiting for you.

**It runs inside openwaf.** There is no AI service, no key, no cost and no other program, and the tuner has no network at all. Most of it is counting. For the one thing that takes knowledge, what a field is *for*, openwaf contains a small model of 320 KB. It learned from the public descriptions of about 4,100 APIs how fields are named, and judges a name in about 2 microseconds. [tools/names](../tools/names/README.md) shows how it was made and how good it is.

**The model works in both directions.** It knows that `limit` is a number, so when a few attackers send it text for weeks until that looks normal, you get asked about it. It also knows that a phone number or postal code can hold more than the digits everyone happened to type so far, so the first visitor to type `+31 6` isn't refused.

**Nothing it proposes takes effect by itself.** A stricter rule first runs next to the current one for at least a day, then has to fit last week's traffic. If it would refuse even one real visitor, or a few newcomers, it is dropped or left to you. If that happens later on, the old rule comes back by itself. An attack rule is only switched off for a page where at least a tenth of the regulars trip it, for days, and hardly any attackers. Bait can't be an address anyone but attackers has asked for.

**You stay in charge.** `openwaf status` shows what it is trying, what it brought about and what it leaves to you. `openwaf policy undo <P...>` ends any of its changes except merged pages, for which there is `rollback`, and `analyst: false` switches it off.

## What it stores

Everything stays in `data_dir`, readable only by openwaf's own user.

- **Stored:** the shape of each value (its type, length and kinds of characters), a keyed hash of it, the route, status and timing. Visitors and addresses are stored as keyed hashes too. Kept for 30 days, or until they reach `events_max_mb`.
- **Never stored:** the values themselves, cookies, `Authorization` headers, file contents or addresses. Fields that look like passwords or tokens are recorded only as "secret".
- **Worth knowing:** plain words in paths and field names are kept as text, so `/users/jane` is stored as it is. Anything with digits or symbols, such as `/users/1841`, `/users/jane@example.com` or the code in a password-reset link, is not.

Nothing is sent anywhere, with one exception: a DNS lookup when a visitor who claims to be a search engine opens bait or goes over a limit.

## Docker and visitors' addresses

openwaf has to see visitors' real addresses, or it takes them all for one visitor. It logs a warning when visitors arrive through Docker's gateway. That is normal for requests from the machine itself.

- **Docker Desktop** hides the addresses, so use it only for trying things out.
- **IPv6:** the compose file listens on IPv4 only, because Docker's default network would make all IPv6 visitors look like one. To serve IPv6, give the network IPv6 (`enable_ipv6: true`, simplest on Docker 27 or newer) and publish the port as `8080:8080`.

## How well it works

[Test results](test-results.md) has the figures, and [lab/README.md](../lab/README.md) says how to repeat them: five real apps, recorded traffic of 100 real websites, and sqlmap, nuclei and ZAP.

Our own simulation plays special situations with a small shop. Run it with `scripts/go test ./internal/sim -v`.

| | Result |
|---|---|
| 60 attackers trying to teach it to accept their values, against rules in force | Failed |
| The same from the first day, from two networks | Failed |
| 200 new visitors arriving by an advert through one shared address | None refused |
| A site under attack for twelve days, with the analyst at work | 0 of 63,276 ordinary requests refused |
| The analyst replaced by one that proposes 20 random changes a day, for ten days | 0 of 38,078 ordinary requests refused |
| New version of the shop with longer product numbers | 3 of 120 regulars refused, once each, before the rule was paused |

**Your site is different.** The recorded traffic comes from few people, and our visitors follow a script. So start with `mode: watch`, and look at who would have been refused.

## Speed

Delay on a 12-core machine at 200 requests a second, in front of an app that answers instantly:

| | Without openwaf | With openwaf |
|---|---|---|
| Page view, 99th percentile | 0.7 ms | 1.1 ms |
| 1 KB comment, 99th percentile | 0.5 ms | 5.4 ms |
| 1 KB comment with something unusual in it, which gets a second opinion, median | 0.2 ms | 8 ms |

These vary by a millisecond or two between runs. Flat out, it handled about 12,000 page views or 1,200 comments of 1 KB a second. The OWASP rules are most of that cost, at about 5 ms of processor time per KB of free text, so very long text is checked in part and marked as such. Measure it yourself with `OPENWAF_LOAD=1 scripts/go test ./internal/proxy -run TestLoad -v`.

## Limits

- One proxy protects one app, on one machine. For a site with 100,000 visitors a day, give the tuner about 1 GB of memory.
- GraphQL, XML and WebSocket messages pass through with only basic checks. gRPC works only if your app serves it over TLS.
- An attacker who is there from the very first day, with visitors in several networks, can keep a field from being locked down, because their values then look normal. What a rule in force accepts isn't affected, but what counts as unusual for a second opinion can be: it follows what about 3% of a field's visitors do.
- Attackers with regular visitors in three networks can have the second opinion switched off for a field, for a month at a time. In free text little else stops them there.
- A second opinion covers about 4 KB of unusual text per request. Of anything longer openwaf looks at random parts, so an attack hidden in a lot of odd text gets through now and then. Doing so raises suspicion.
- At most 256 MB of request bodies are held for checking at once, 16 MB for any one address. Beyond that, forms with rules get a "try again" answer, and other bodies pass unchecked.
- Someone who knows how openwaf works can fake the browser header that marks a request as coming from another site, and so open bait paths unnoticed.
- The [limits](#limits-on-what-looks-normal) hold up attackers from many addresses, but don't stop them entirely. While an account is under attack from many places, its owner may have to wait on a device that openwaf doesn't know. And 25 or more things an hour can still be opened from each address, or about 1,200 by someone who keeps a hundred new cookies there, and more with cookies that are a day old. In the same way, an attacker who keeps ten cookies at an address gets six tries at a password a minute there instead of a block.
- Limits count what is opened with GET. Going through records with POST, as GraphQL does, isn't noticed.
- An app that answers wrong passwords with a page that has no password field, or with status 200 in JSON, needs `login_failure`. With JSON even that only helps if the status or the redirect differs.
- Attackers with well-behaved visitors in several networks (three on a small site, up to fifty on a busy one) can raise a limit on what is opened. It at most doubles every three days. With three visitors who have been regulars for a day, and who are a fifth of all on that page, they can have it made ten times as wide.
- Of what someone sends, openwaf reads the first megabyte (`max_inspect_bytes`). On a page where rules are in force, anything longer is refused, unless your visitors send that much there normally. If people upload large files only now and then, choose a higher number.
- Compressed request bodies are read if they are gzip or deflate. If there is also something in them that isn't compressed, for apps that ignore the compression, that is read too. Bodies with another compression, in a character set such as UTF-16, or in parts that some apps read differently from others, can't be checked. Where rules are in force they are refused, unless your visitors normally send them.
- Some apps have one address for signing in and for other things, such as WordPress. openwaf goes by the fields that say which of those is meant. Someone who studies an app may still find a request that seems to be a sign-in that worked, whatever the password is. With that they can get around the limits on sign-ins, one extra request for each guess. The same goes for Basic authentication, if your app also accepts a session of their own at that address.
- If openwaf doesn't recognise the field that names the account (it knows English and the common words in a few other languages), it can't see that one password is tried on many accounts. Many passwords from one address are still noticed.
- Guessing goes unnoticed at a spelling of the sign-in address that nobody has signed in with yet, such as `/index.php/login` in some apps.
- Anyone who claims to come from another website gets six tries at a password a minute, instead of a block, if they do as if someone clicked there or if your app lets that website in (CORS). The same goes for apps that don't show whether a password was right, and for sites where nobody else signs in at that time.
- Attackers with addresses in three networks can teach openwaf that a page of your app means success where it doesn't, if your app can be made to send people there after a wrong password. That lifts the limits on sign-ins until openwaf restarts. `login_failure` prevents it.
- Sites with visitors from fewer than 5 networks get no limits on what is opened.
- The model of field names knows English and little else. About other names it has no opinion, and then openwaf goes by the traffic alone. It has blind spots too: it takes `house_number` for a whole number.
- Fields such as phone numbers and postal codes accept any short text without attack signs. An attack that needs no such signs gets through there, and it is up to your app to handle it.
- Attackers with ten or more visitors in several networks who behave well for days can have up to three attack rules switched off on a quiet page, and some of the visible bait taken away, for a month at a time. Learned rules and hidden bait such as `/.env` stay.
- Attackers with visitors in three networks who look around first can have the hidden link or comment taken away, for a month at a time.
- Someone who knows openwaf can recognise its traps, and leave them alone.
- `webhook` is accepted in the configuration but does nothing yet.

## What is built

| Step | What it adds | State |
|---|---|---|
| 1. Proxy | Forwarding, bait, staged blocking, privacy-safe logs | Working |
| 2. Learning | Maps the app, learns normal use, enforces it, undoes its own mistakes | Working |
| 3. Analyst | Looks over the results once a day and proposes changes, which are tested before they count | Working |
| 4. Deeper traps | Traps in pages, made-up passwords, bait of your own, limits on password guessing and data harvesting | Working |

The full design is in [superpowers/specs](superpowers/specs/2026-12-21-open-waf-design.md).

## Development

Go runs in Docker, so nothing else needs installing.

```sh
scripts/go test ./...
scripts/go test -race ./...
```
