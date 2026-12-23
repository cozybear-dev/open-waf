<img src="assets/icon.svg" width="64" height="64" alt="">

# open-waf

A firewall for your web app that learns what your visitors normally do, and refuses what doesn't fit. You don't write any rules.

**This is an early version.** It has been [tested](docs/test-results.md) on five real apps, on recorded traffic of 100 websites and against real attack tools, but not yet on a busy real site.

[How it works](#how-it-works) · [Honeytokens](#honeytokens) · [Set it up](#set-it-up) · [Settings](#settings) · [Day to day](#day-to-day) · [If something is wrong](#if-something-is-wrong) · [What it can't do](#what-it-cant-do)

## How it works

openwaf sits between your visitors and your app:

```
visitors ───► proxy ───► your app
              │   ▲
         logs │   │ rules
              ▼   │
              tuner
```

The **proxy** passes requests on and refuses the ones that break a rule. The **tuner** reads the logs every hour and writes the rules.

Say your shop has a page `/products?page=2`:

| When | What happens |
|---|---|
| Day 1 | Everyone gets through. openwaf notes that real visitors only ever send short whole numbers as `page`. |
| Day 2 | It makes a rule of that, and tries it out without refusing anyone. |
| Day 3 | Breaking the rule now makes a visitor suspect, but they still get through. |
| After about 4 days | `page=1 UNION SELECT password…` is refused. Nobody had to tell openwaf what an attack looks like. |

This happens for every field on every page. Quiet pages take longer.

Four more things are at work:

- **Honeytokens, from the first minute.** openwaf puts out bait that no visitor has a reason to touch. Whoever takes it is blocked.
- **A second opinion.** If something is unusual but might be fine, openwaf also asks a well-known set of attack rules (from OWASP). It only refuses if both agree. This works from about day 3, in comments too.
- **Limits.** Trying one stolen password after another, or opening every order in your shop, looks normal request by request. So openwaf counts too: failed sign-ins from the first day, and from about day 5 how many different things someone opens. Whoever goes far beyond what your visitors do is asked to wait, and blocked if they go on. Regular visitors get four times the room.
- **Repairs.** If a rule suddenly refuses several of your regular visitors for something harmless, openwaf eases that rule within minutes.

## Honeytokens

A honeytoken is something that exists only to be found by the wrong people. openwaf puts out five kinds by itself:

| Bait | What an attacker sees | Who falls for it |
|---|---|---|
| **Files your app doesn't have** | `/.env`, `/.git/config`, `/backup.sql` and 12 more | Scanners, which try those on every site |
| **Made-up passwords** | `/.env` seems to exist, and has a password in it. It is different for everyone who looks, and doesn't work anywhere | Whoever tries that password on your app |
| **A hidden comment and link in your pages** | `<!-- moved: /backoffice-7c1e/… -->` in the source | People and AI agents who read the source, and robots that follow every link |
| **A line in your `robots.txt`** | `Disallow: /backoffice-7c1e/` | Whoever reads it to find what you'd rather hide |
| **A cookie** | `acl_role=user` | Whoever changes it, to `admin` for example |

**What happens to them.** They are blocked for 10 minutes. The second time it's an hour, and that doubles up to a week. Changing the cookie or using a made-up password means an hour at once. For a password, that goes for whoever uses it *and* for whoever it was given to that day, even if that is another computer.

Someone who opens a bait file in a browser gets one free mistake, since anyone can be tricked into clicking a link. The second one blocks them. Programs get no free mistake.

**Your visitors don't notice.** Nothing shows on the page, and regular visitors and search engines don't get the hidden comment and link. If your app does have a page at one of the addresses, that isn't bait. Following a link from someone else's website doesn't count. If a piece of bait does catch ordinary people, openwaf takes it away for a month.

**Add your own.** Choose addresses that sound worth stealing and that your app doesn't have:

```yaml
honeytokens:
  paths: ["/old-admin", "/payroll/export.csv"]
```

If your app shows the same page for every address, as many apps that are built in the browser do, openwaf can't check that it doesn't have them. Then choose with extra care.

**Switch off what you don't want**, in the same place:

```yaml
honeytokens:
  fake_secrets: false   # no made-up passwords
  inject_html: false    # nothing in your pages and robots.txt
  cookie: false         # no bait cookie
```

**See who took what.** `ow client show` (you make that `ow` command in [step 3](#3-see-it-work)) lists who is blocked now and which bait they took. `ow status` counts them over the last month, and is updated every hour.

If you have your site scanned for security, the report may say that your `/.env` is public. That is the made-up one. Put the scanner's address in `trusted_sources` and it gets no bait.

## Set it up

You need a Linux server with Docker and Docker Compose. On Windows or Mac you can only try it out.

### 1. Get it, and tell it where your app is

```sh
git clone https://github.com/cozybear-dev/open-waf.git
cd open-waf
cp openwaf.example.yaml openwaf.yaml
```

Then open `openwaf.yaml` and set `upstream` to the address of your app. It's the only setting you have to fill in.

| Your app runs | `upstream` | Also needed |
|---|---|---|
| On this machine, without Docker | `"http://host.docker.internal:3000"` | Let your app listen on `172.17.0.1`, Docker's own address. On `127.0.0.1` openwaf can't reach it. |
| In a container on this machine | `"http://web:3000"`, with the name of its service | The extra file below |
| On another machine | `"http://10.0.0.5:3000"` | Nothing |

Use your app's own port instead of 3000.

**Only for an app in a container:** save this as `compose.override.yaml`, next to `compose.yaml`. Replace `myapp_default` with your app's network, which `docker network ls` shows.

```yaml
services:
  openwaf:
    networks: [default, app]
networks:
  app:
    external: true
    name: myapp_default
```

### 2. Start it

```sh
docker compose up -d
```

Open `http://localhost:8080`, or port 8080 of your server. You should see your app.

### 3. See it work

Make a short command first, since you'll use it more often:

```sh
alias ow='docker compose exec openwaf openwaf'
```

Now open `/.env` on port 8080. You get a made-up password file. Then open `/backup.sql`, and after that any other page: you're blocked. Let yourself back in with:

```sh
ow client show            # shows your id
ow client unblock <id>
```

Optional: `ow map` looks through your app's pages and forms, which gives openwaf a head start.

### 4. Send your visitors through it

openwaf learns from your visitors, so they have to come in through it.

**If nginx or something similar on this machine handles your domain and HTTPS**, keep it and put openwaf behind it:

1. In `openwaf.yaml`, trust what nginx says about who the visitor is. These are Docker's internal addresses:
   ```yaml
   trusted_proxies: ["172.16.0.0/12", "192.168.0.0/16"]
   ```
   Don't skip this. Without it all your visitors look like one, and one attacker gets everyone blocked.
2. In `compose.yaml`, let only this machine reach openwaf: change `0.0.0.0:8080:8080` to `127.0.0.1:8080:8080`.
3. Run `docker compose up -d`, then `docker compose restart`.
4. Have nginx pass requests to openwaf instead of your app, and reload nginx:
   ```nginx
   proxy_pass http://127.0.0.1:8080;
   proxy_set_header Host $host;
   proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
   proxy_set_header X-Forwarded-Proto $scheme;
   ```

**If a load balancer on another machine does that**, point it at port 8080 and put its address in `trusted_proxies`.

**If your app does its own HTTPS**, the simplest is to put nginx or Caddy in front, as above.

**Rather look before you leap?** Set `mode: watch` in `openwaf.yaml`. openwaf then learns as usual but refuses nobody, and `ow status` shows what it would have refused, and how many of those were regular visitors. That is updated every hour. When you're happy with that, change it to `mode: protect`.

**Then close the direct way to your app**, so that nobody can go around openwaf. Its own port shouldn't be reachable from the internet.

That's all. The rest goes by itself.

## Settings

They are in `openwaf.yaml`. Only `upstream` is required. After a change, run `docker compose restart`.

| Setting | What it does | If you leave it out |
|---|---|---|
| `upstream` | The address of your app | |
| `mode` | `protect` refuses what doesn't fit, `watch` only shows what it would refuse | `protect` |
| `trusted_proxies` | The addresses of nginx or a load balancer in front of openwaf | None |
| `honeytokens` | Which bait to put out, see [Honeytokens](#honeytokens) | All of it |
| `trusted_sources` | Your own tests, and programs of partners: what they do counts as normal at once, and they are never asked to wait | None |
| `limits` | Limits password guessing, and going through everything you have | On |
| `login_failure` | How your app answers a wrong password. Only needed if it says so on a page without a password field, for example `"status=200"` | openwaf works it out |
| `analyst` | Goes over the results once a day and improves the rules, for example with a temporary one against an attack under way | On |
| `backstop` | How much the OWASP attack rules count: `off`, `shadow` for second opinions only, or `score` to raise suspicion as well | `shadow` |
| `on_error` | What to do with a request if a check itself fails: let it through (`open`) or refuse it (`closed`) | `open` |
| `identity_header` | A header that tells apart programs that use your API without cookies | None |
| `openapi` | A file that describes your API, which `ow map` can use | None |
| `tls` | A certificate, if openwaf should do HTTPS itself | No HTTPS |
| `events_max_mb` | Disk space for the logs | 2048 |
| `max_inspect_bytes` | How much of what someone sends is looked at, in bytes. Anything longer is refused on pages where that isn't normal | 1048576 (1 MB) |
| `listen` | The port inside the container. To use another port on your server, change `ports` in `compose.yaml` instead | `":8080"` |
| `data_dir` | Where openwaf keeps what it has learned, inside the container | `/var/lib/openwaf` |

For `openapi` and `tls`, openwaf has to be able to read your files. Add them to `volumes` in `compose.yaml`, below the line with `openwaf.yaml`, for example `- ./cert.pem:/etc/openwaf/cert.pem:ro`. Then run `docker compose up -d`.

[openwaf.example.yaml](openwaf.example.yaml) shows how to write each of them.

## Day to day

Usually there is nothing to do. `ow status` shows how far it is: in the first days, rules move from "on trial" to "blocking".

| When | Do this |
|---|---|
| `ow status` says "Waiting for you" | openwaf isn't sure whether something is normal, or keeps refusing a regular visitor. Decide with `ow policy accept <id>` or `ow policy dismiss <id>`. |
| A visitor says they were refused | Ask for the reference on their screen. `ow explain <reference>` shows why. If they were blocked, `ow client unblock <id>` lets them back in. |
| You release a new version of your app | `ow map --release` |
| A partner's program is asked to wait | It opens more than anyone else. Put its address in `trusted_sources`. A regular visitor for whom it's normal gets more room after two days. |
| `ow status` shows refused regulars | They may have been refused by mistake. `ow policy log` shows which rules changed and why. openwaf repairs most of this itself. |
| You changed `openwaf.yaml` | `docker compose restart` |

## If something is wrong

| You see | Cause |
|---|---|
| Error 502 | openwaf can't reach your app. Check `upstream`, and that your app doesn't only listen on `127.0.0.1`. A firewall on the machine, such as ufw, can also be in the way. |
| Everyone is blocked at once | openwaf takes all visitors for one. Set `trusted_proxies`, see step 4. |
| "Arrive through the container's gateway" in the logs | The same, unless it's only you, testing from the server itself. |

`docker compose logs` shows the logs. To take openwaf out, point nginx or your load balancer back at your app.

## What it can't do

- **Stop everything.** Most attacks are refused, also in comments, but not all. Your app still has to handle what people type safely.
- **Very patient attackers.** Someone with thousands of addresses who tries a few passwords a minute, or opens a handful of orders from each, stays below the limits. They get much less than they would without openwaf, but not nothing. For accounts that matter, also ask for a second factor.
- **More than one app:** run one openwaf for each.

openwaf needs no outside service. Of what visitors type it stores only the shape, such as "a number of 3 digits", and a scrambled fingerprint.

[More detail](docs/details.md): all commands, how it learns, what it stores, test results and limits.

## Licence

[Apache 2.0](LICENSE). You may use, change and share openwaf, also in commercial products, as long as you keep the licence and the copyright notices with it. There is no warranty.

Copyright 2026 cozybear-dev
