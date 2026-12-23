# The test lab

Tries openwaf on apps and traffic that weren't made for it. Anyone can repeat it, and gets the same figures. The latest are in [docs/test-results.md](../docs/test-results.md).

You need Docker, about 12 GB of disk space, and patience: everything together takes a few hours.

```sh
scripts/lab all
```

Or one part at a time:

| Command | Does |
|---|---|
| `scripts/lab traffic -sites 100 -out /lab/results/latest/traffic` | Recorded traffic of 100 real websites, drawn at random but always the same ones. Without `-sites` it takes all 1,377 |
| `scripts/lab up`, then `scripts/lab apps -out /lab/results/latest/apps` | Real apps, with visitors who use them for twelve days |
| `scripts/lab tools` | Attack tools against those apps, with and without openwaf. Run `apps` first, since openwaf has to have learned something |
| `scripts/lab seeds 40` | Our own small shop, 40 times with other visitors |
| `scripts/lab report` | The results as Markdown |
| `scripts/lab down` | Removes the apps |

All five apps at once take several GB of memory. For one at a time: `scripts/lab up gitea`, `scripts/lab apps -only gitea -out /lab/results/latest/apps`, `scripts/lab tools all gitea` and `scripts/lab down`. `scripts/lab all` works that way.

Results and downloads go to `~/.cache/openwaf-lab`, which the lab calls `/lab`. Without `-out`, `traffic` and `apps` only show their results, and `report` can't use them. If the traffic part is stopped, it goes on with the next site later. Remove `results/latest` to start over.

## What happens

**Time.** openwaf's proxy and tuner are the real ones, but on a clock that the lab controls. Twelve days pass in minutes.

**Recorded traffic.** openappsec recorded what browsers sent to hundreds of real websites, for [comparing firewalls](https://github.com/openappsec/waf-comparison-project) (Apache 2.0). The lab takes each website that got at least 100 different requests and holds back 30% of those. Sixty regular visitors and some newcomers repeat the rest for nine days. Then they start sending the ones held back, which openwaf has never seen. Only the requests were recorded, so a stand-in answers "fine" to everything.

**Real apps.** WordPress, MediaWiki, Gitea, Juice Shop and DVWA. Visitors behave like browsers: they load a page's files, follow its links, and fill in its real forms, hidden fields included. They read, search, sign in, comment, write articles, paste code into issues and fill baskets. What they type comes from elsewhere: names and addresses in dozens of languages from [Faker](https://github.com/joke2k/faker), prose from public domain books of [Project Gutenberg](https://www.gutenberg.org), and code from Go's own library.

**Attacks.** 37,000 of them come with the recorded traffic. They are put into fields that people really used, each by a visitor openwaf has never seen, so that only its rules can stop them. Then come attackers who keep trying from one address.

**Tools.** sqlmap, nuclei and ZAP attack the apps, first directly and then through openwaf's own container, which has what it learned from the visitors. sqlmap also gets a second try with disguised attacks and a new address for every request. `OPENWAF_LAB_TARGET=juice-shop scripts/lab tools nuclei` repeats one tool on one target.

**Refused** always means refused by openwaf, not by the app: the answer carries openwaf's reference.

## What it doesn't show

- The websites' traffic was recorded by a few people. Here some sixty visitors repeat it, so there is less variety than in real life.
- The visitors of the apps follow a script. Real people do stranger things.
- nuclei knocks Juice Shop over now and then, so its result there says little.
- The attack collection is public, and mostly of the kind that the OWASP rules were written for. That flatters those rules, and attackers write new ones.

## Safety

The apps and tools share a Docker network without a way out, and no port is open on your machine. The tools only know the lab's own addresses. Everything has a limit on processors and memory, and other containers go first; `OPENWAF_LAB_CPUS=8` allows more.

Images are pinned by digest, downloads by checksum and tools by version. `lab/make-data.py` made the texts and shows how.
