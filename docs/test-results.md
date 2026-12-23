# Test results

Written by `scripts/lab report` with version 6838543 for the recorded websites, the single texts and Juice Shop, 98d5857 for the other apps and the attack tools, and b462cac for our own shop. [lab/README.md](../lab/README.md) says how it is measured, how to repeat it, and what it doesn't show.

## Recorded traffic of 100 real websites

Visitors repeat 70% of what browsers sent to each website for nine days. Then they send the other 30%, which openwaf has never seen. The last column is what the OWASP rules would do on their own at their usual settings, which many firewalls rely on.

| Ordinary requests | Refused by openwaf | Would be refused by the OWASP rules |
|---|---|---|
| While learning | 0 of 2,016,000 | |
| Afterwards, like those seen before | 0 of 13,640 | |
| Afterwards, never seen before | 1 of 12,453 (0.008%) | 748 of 12,453 (6%) |
| Websites where nothing was refused | 99 of 100 | 57 of 100 |

| Attacks on fields with this rule, each by someone new | Refused by openwaf | Would be refused by the OWASP rules |
|---|---|---|
| Numbers, IDs, single words | 9,511 of 9,514 (99.97%) | 8,972 of 9,514 (94%) |
| Short text | 5,278 of 5,402 (98%) | 5,094 of 5,402 (94%) |
| Free text | 1,168 of 1,995 (59%) | 1,849 of 1,995 (93%) |
| Not blocking yet | 7,380 of 8,274 (89%) | 7,762 of 8,274 (94%) |
| No rule | 765 of 1,506 (51%) | 1,398 of 1,506 (93%) |
| All together | 24,102 of 26,691 (90%) | 25,075 of 26,691 (94%) |

## Real apps

Nine days of learning and three of measuring, with regulars and newcomers who read, search, sign in, write, paste code and shop.

| App | Requests | Refused while learning | Refused afterwards | Visitors who met a refusal |
|---|---|---|---|---|
| DVWA | 33,867 | 0 of 25,689 | 0 of 8,178 | 0 of 200 |
| Gitea | 46,607 | 0 of 35,813 | 0 of 10,794 | 0 of 200 |
| Juice Shop | 62,851 | 0 of 47,777 | 0 of 15,074 | 0 of 200 |
| MediaWiki | 26,223 | 0 of 19,922 | 2 of 6,301 (0.032%) | 2 of 200 |
| WordPress | 28,423 | 0 of 22,792 | 0 of 5,631 | 0 of 200 |

| Attacks on fields with this rule, each by someone new | Refused by openwaf | Would be refused by the OWASP rules |
|---|---|---|
| Numbers, IDs, single words | 1,140 of 1,140 (100%) | 1,097 of 1,140 (96%) |
| Short text | 546 of 554 (99%) | 530 of 554 (96%) |
| Free text | 85 of 89 (96%) | 86 of 89 (97%) |
| Not blocking yet | 968 of 1,047 (92%) | 1,010 of 1,047 (96%) |
| No rule | 104 of 170 (61%) | 165 of 170 (97%) |
| All together | 2,843 of 3,000 (95%) | 2,888 of 3,000 (96%) |

**Attackers who keep trying from one address:** 100 of 100 were blocked altogether, half of them within 8 requests. Of 200 attacks each, half of them got nothing past openwaf.

## Attackers who send nothing odd

Twenty addresses take turns, one request a second each, until all of them are blocked. First they try a list of 10,000 leaked passwords, then they open one record after another. Someone else looks in the source of a page, and someone uses the password from `/.env`, which openwaf made up.

| App | Passwords tried | Records opened | Followed the comment in the page | Used the made-up password |
|---|---|---|---|---|
| DVWA | 76 | 500 (users, by number) | blocked | blocked, and so was whoever fetched it |
| Gitea | 77 | 413 (issues through the API, by number) | gets none* | blocked, and so was whoever fetched it |
| Juice Shop | 140 | 500 (other people's baskets, by number) | blocked | blocked, and so was whoever fetched it |
| MediaWiki | 76 | 520 (old versions of pages, by number) | blocked | blocked, and so was whoever fetched it |
| WordPress | 86 | 290 (posts through the API, by number) | blocked | blocked, and so was whoever fetched it |

\* The app forbids changes to its pages (`no-transform`), and openwaf respects that.

## Attack tools

Each tool attacks an app directly, and then through openwaf's own container with what it learned from the visitors above.

| Tool | Target | Without openwaf | With openwaf |
|---|---|---|---|
| nuclei | DVWA | **dvwa-default-login, dvwa-setup**, and 0 remarks | nothing serious, 0 remarks |
| nuclei | Gitea | **gitea-public-signup**, and 2 remarks | nothing serious, 0 remarks |
| nuclei | MediaWiki | nothing serious, 0 remarks | nothing serious, 0 remarks |
| nuclei | WordPress | **CVE-2026-63030, CVE-2026-64638, CVE-2026-93485**, and 0 remarks | nothing serious, 0 remarks |
| nuclei | Juice Shop | nothing serious, 1 remarks | nothing serious, 0 remarks |
| sqlmap | DVWA, user ID | found the hole, stole 5 records | found nothing |
| sqlmap | DVWA, user ID; disguised, new address each time | found the hole, stole 5 records | found nothing |
| sqlmap | Juice Shop, search | found the hole, stole nothing, out of time | found nothing |
| sqlmap | Juice Shop, search; disguised, new address each time | found the hole, stole nothing | found nothing |
| sqlmap | Juice Shop, login | found the hole, stole 3 records | found nothing |
| sqlmap | Juice Shop, login; disguised, new address each time | found the hole, stole 3 records | found nothing |
| zap | DVWA | **External Redirect, SQL Injection**, and 28 remarks | nothing serious, 11 remarks |
| zap | WordPress | **Apache HTTP Server Version with Known Vulnerabilities, PHP Version with Known Vulnerabilities**, and 20 remarks | **Apache HTTP Server Version with Known Vulnerabilities, PHP Version with Known Vulnerabilities**, and 11 remarks |
| zap | Juice Shop | **SQL Injection**, and 5 remarks | nothing serious, 7 remarks |

The remarks that remain are about the app itself, such as missing headers. A firewall doesn't change those, nor the version numbers that an app mentions.

## Single texts

The hardest case: a field with a rule in force, where nobody has used any special sign yet. Everything is sent once, by someone new. Honest texts are passages from books in eight languages, with straight quotes and dashes as people type them, and made-up people from all over the world. In practice openwaf soon learns which signs people use, and then refuses less.

| Honest text | Refused as a comment | Refused in a short field | Would be refused by the OWASP rules |
|---|---|---|---|
| Comments | 13 of 4,000 (0.33%) | 49 of 1,930 (3%) | 92 of 4,000 (2%) |
| Names with &, and links | 1 of 10,000 (0.01%) | 138 of 9,977 (1%) | 39 of 10,000 (0.39%) |
| Names, addresses, phone numbers | 1 of 18,375 (0.0054%) | 1 of 18,375 (0.0054%) | 40 of 18,375 (0.22%) |
| Passages from books | 4 of 4,710 (0.085%) | 50 of 2,698 (2%) | 77 of 4,710 (2%) |
| Titles and searches | 2 of 4,000 (0.05%) | 24 of 4,000 (0.6%) | 8 of 4,000 (0.2%) |

| Attacks | Refused as a comment | Refused in a short field | Would be refused by the OWASP rules |
|---|---|---|---|
| Commands | 939 of 1,000 (94%) | 989 of 996 (99%) | 963 of 1,000 (96%) |
| Log4Shell | 110 of 110 (100%) | 107 of 107 (100%) | 110 of 110 (100%) |
| Shellshock | 23 of 23 (100%) | 23 of 23 (100%) | 23 of 23 (100%) |
| SQL injection | 359 of 444 (81%) | 376 of 437 (86%) | 380 of 444 (86%) |
| Paths to other files | 977 of 1,000 (98%) | 977 of 997 (98%) | 788 of 1,000 (79%) |
| Scripts in pages (XSS) | 999 of 1,000 (99.90%) | 999 of 999 (100%) | 999 of 1,000 (99.90%) |
| XML tricks (XXE) | 17 of 17 (100%) | 14 of 14 (100%) | 17 of 17 (100%) |

OWASP rules that matched honest text, and what they are needed for. openwaf counts 932230, 932235, 932250, 932260, 932340, 932370 and 932380 only if what follows looks like a command, and 932125, 941100 and 942100 only if there is more against a value.

| Rule | Honest texts | Attacks | Attacks no other rule matched |
|---|---|---|---|
| 942100 | 82 | 428 | 59 |
| 932235 | 67 | 700 | 7 |
| 932230 | 62 | 42 | 0 |
| 932250 | 62 | 47 | 3 |
| 932380 | 31 | 41 | 5 |
| 930120 | 10 | 795 | 251 |
| 932340 | 8 | 0 | 0 |
| 932125 | 7 | 37 | 0 |
| 941100 | 7 | 970 | 4 |
| 932370 | 2 | 9 | 0 |
| 932260 | 1 | 9 | 1 |

## Our own shop, 40 times over

Different visitors and numbers of visitors each time. Refused after learning: 0 of 300,886 ordinary requests, and 5,920 of 6,000 (99%) attacks on fields for numbers, IDs and email addresses. In 40 of 40 runs nobody was refused at any time.

