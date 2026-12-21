<img src="assets/icon.svg" width="64" height="64" alt="">

# open-waf

A web application firewall that learns how your app is normally used, instead of guessing which requests look malicious. It runs as a proxy in front of any web app.

**Status: early.** Step 1 of 4 is built. It catches people who touch bait, blocks them in stages, and records what the next steps will learn from. **It does not yet stop a well-aimed attack on its first request.** That needs the learned baseline, which is step 2.

| Step | What it adds | State |
|---|---|---|
| 1. Proxy | Forwarding, bait, staged blocking, privacy-safe logs | Working |
| 2. Learning | Maps the app, learns normal use, enforces it, undoes its own mistakes | Next |
| 3. AI tuner | Reads logs in bulk and writes tested policy changes | Planned |
| 4. Deeper traps | Bait links in pages, fake secrets, limits on password stuffing and data harvesting | Planned |

The full design is in [docs/superpowers/specs](docs/superpowers/specs/2026-12-21-open-waf-design.md).

## Try it

```sh
cp openwaf.example.yaml openwaf.yaml   # set "upstream" to your app
docker compose up -d
```

Your app is now at http://localhost:8080 through the firewall. If openwaf sits behind a load balancer, list its address under `trusted_proxies`, or all visitors will look like one.

**Docker:** openwaf has to see visitors' real addresses. Docker Desktop hides them, so use it only for trying things out. On Linux the compose file listens on IPv4 only, because Docker's default network would make all IPv6 visitors look like one. To serve IPv6, give the network IPv6 (`enable_ipv6: true`, simplest on Docker 27 or newer) and publish the port as `8080:8080`. openwaf logs a warning when visitors arrive through Docker's gateway.

To see it work, open `/.env` and then any page. You'll be blocked for 10 minutes, or until you release yourself:

```sh
docker compose exec openwaf openwaf client show
docker compose exec openwaf openwaf client unblock <id>
```

## How it treats visitors

Suspicion builds up per visitor and halves every 30 minutes.

| Stage | Effect |
|---|---|
| 0 Normal | None |
| 1 Watch | Recorded |
| 2 Slow | At most 60 requests a minute |
| 3 Strict | Requests that match an attack rule or are oddly formed are refused |
| 4 Short block | 10 minutes |
| 5 Long block | 1 hour, doubling each time, up to 7 days |

- **Bait paths**, such as `/.env` or `/wp-login.php`, lead to a short block, but only when your app's own answer shows the page isn't there. Real pages never count, and neither do search engines.
- **A bait cookie** that only a tamperer would change leads to a long block. It turns itself off if your app uses the same name.
- **Established visitors**, known for a day with 20 or more successful requests, keep working even when someone else at their address is blocked. They also get one mistake with bait before a block.
- **Other websites can't trip bait for your visitors** by embedding a link or image. On sites without HTTPS browsers say less about where a request came from, so a determined site could still manage it there.

The OWASP attack rules also run on every request, but only as a second opinion. By default matches are just recorded. With `backstop: { mode: score }` they raise suspicion too, up to stage 3. They never block anyone outright.

## Commands

| Command | Does |
|---|---|
| `openwaf proxy` | Runs the firewall |
| `openwaf check` | Checks the configuration and policy |
| `openwaf explain <reference>` | Shows why a request was refused, using the reference on the block page |
| `openwaf client show` | Lists visitors under suspicion |
| `openwaf client unblock <id>` | Releases a visitor and the address they use |

All settings are described in [openwaf.example.yaml](openwaf.example.yaml).

## What it stores

Everything stays in `data_dir`, readable only by openwaf's own user.

- **Stored:** the shape of each value (its type, length and kinds of characters), a keyed hash of it, the route, status and timing. Visitors and addresses are stored as keyed hashes too. Kept for 30 days, or until they reach `events_max_mb`.
- **Never stored:** the values themselves, cookies, `Authorization` headers, file contents or addresses. Fields that look like passwords or tokens are recorded only as "secret".
- **Worth knowing:** plain words in paths and field names are kept as text, so `/users/jane` is stored as it is. Anything with digits or symbols, such as `/users/1841`, `/users/jane@example.com` or the code in a password-reset link, is not.

Nothing is sent anywhere in this version, apart from a DNS lookup when a visitor claiming to be a search engine opens bait.

## Speed

Delay on a 12-core machine at 200 requests a second, in front of an app that answers instantly:

| | Without openwaf | With openwaf |
|---|---|---|
| Page view, 99th percentile | 0.7 ms | 1.1 ms |
| 1 KB comment, 99th percentile | 0.5 ms | 5.4 ms |

These vary by a millisecond or two between runs. Flat out, it handled about 12,000 page views or 1,200 comments of 1 KB a second. The OWASP rules are most of that cost, at about 5 ms of processor time per KB of free text, so very long text is checked in part and marked as such. Measure it yourself with `OPENWAF_LOAD=1 scripts/go test ./internal/proxy -run TestLoad -v`.

## Limits

- One proxy protects one app, on one machine.
- GraphQL, XML and WebSocket messages pass through with only basic checks. gRPC works only if your app serves it over TLS.
- At most 256 MB of request bodies are held for checking at once. Beyond that, bodies pass unchecked and are marked as such.
- Someone who knows how openwaf works can fake the browser header that marks a request as coming from another site, and so open bait paths unnoticed.
- `openapi`, `login_failure`, `trusted_sources`, `webhook`, `tuner` and `honeytokens.inject_html` are accepted in the configuration but do nothing yet.

## Development

Go runs in Docker, so nothing else needs installing.

```sh
scripts/go test ./...
scripts/go test -race ./...
```
