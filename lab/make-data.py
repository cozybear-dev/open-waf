"""Makes internal/lab/data: what the lab's visitors type.

People come from Faker, prose from Project Gutenberg (public domain). Run it with
`scripts/lab make-data`. The result is in the repository, so this is only needed
to change it.
"""
import gzip, hashlib, io, random, re, sys, urllib.request
from faker import Faker
from faker.config import AVAILABLE_LOCALES

OUT = sys.argv[1]
FIELDS = ["locale", "first", "last", "email", "phone", "street", "postcode", "city", "company", "job", "user", "birth", "site", "password"]
BOOKS = {  # number at gutenberg.org: language
    11: "en", 1342: "en", 4650: "fr", 22367: "de", 2000: "es", 11024: "nl", 7205: "de", 23962: "zh", 46671: "it", 55752: "pt",
}


def write(name, text):
    raw = text.encode()
    with open(f"{OUT}/{name}", "wb") as f:
        with gzip.GzipFile("", "wb", 9, f, mtime=0) as z:
            z.write(raw)
    print(name, len(raw), "bytes", hashlib.sha256(raw).hexdigest()[:16])


def people():
    rows = ["\t".join(FIELDS)]
    for loc in sorted(AVAILABLE_LOCALES):
        f = Faker(loc)
        f.seed_instance(int(hashlib.sha256(loc.encode()).hexdigest()[:8], 16))
        for _ in range(25):
            def get(*names):
                for n in names:
                    try:
                        return " ".join(str(getattr(f, n)()).split())
                    except AttributeError:
                        pass
                return ""
            rows.append("\t".join([loc, get("first_name"), get("last_name"), get("email"), get("phone_number"), get("street_address", "address"),
                                   get("postcode", "zipcode", "postalcode"), get("city"), get("company"), get("job"), get("user_name"),
                                   str(f.date_of_birth(minimum_age=16, maximum_age=90)), get("url"), f.password(length=random.Random(len(rows)).choice([8, 12, 16]))]))
    write("people.tsv.gz", "\n".join(rows) + "\n")


def prose():
    out = []
    for n, lang in BOOKS.items():
        with urllib.request.urlopen(f"https://www.gutenberg.org/cache/epub/{n}/pg{n}.txt", timeout=60) as r:
            t = r.read().decode("utf-8-sig").replace("\r", "")
        t = re.split(r"\*\*\* ?START OF TH[^\n]*\n", t)[1]
        t = re.split(r"\*\*\* ?END OF TH", t)[0]
        paras = [" ".join(p.split()) for p in re.split(r"\n\s*\n", t)]
        paras = [p for p in paras if 40 <= len(p) <= 900 and "gutenberg" not in p.lower()]
        paras = paras[20:][:260]  # past the title pages
        print(n, lang, len(paras))
        out += [f"{lang}\t{p}" for p in paras]
    write("prose.tsv.gz", "\n".join(out) + "\n")


people()
prose()
