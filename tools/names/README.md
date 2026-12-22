# The model of field names

openwaf has to know that `limit` is for a number, `sort` for one of a few words and `first_name` for anything. This folder makes the small model that knows. It ends up in `internal/names/model.bin` (320 KB) and is built into the program. Nothing is downloaded when openwaf runs or is built.

**Where it learned that:** the [OpenAPI Directory](https://github.com/APIs-guru/openapi-directory) of APIs.guru, about 4,100 descriptions of public APIs by 690 providers. In those, every field has a name and a declared type. The collection is in the public domain (CC0).

**What it is:** multinomial logistic regression on the words of a name, pieces of three to five letters, and the name it is nested under. Every provider counts alike up to a limit, so that the largest don't drown the rest. Fields that are declared as text without a word more count for a quarter, since many of them do hold something definite.

It also keeps a list of the 4,200 words that at least three providers use. If the last word of a name isn't among them, it has no opinion. Without that, it would call the Dutch `toevoeging` a whole number.

## Make it again

```sh
mkdir -p bin/names-data
curl -L -o bin/names-data/specs.tar.gz https://codeload.github.com/APIs-guru/openapi-directory/tar.gz/f04b8d0bcd39c52e1cf3ad7a5fe744709832ae49
# sha256 7a0bdff93afc94d373c7e596d24739cc8aff7d93c4e8b75a82e9c0cf7e0606a1

scripts/go run ./tools/names extract bin/names-data/specs.tar.gz bin/names-data/labels.tsv.gz
scripts/go run ./tools/names train bin/names-data/labels.tsv.gz internal/names/model.bin
scripts/go run ./tools/names test bin/names-data/labels.tsv.gz internal/names/model.bin internal/names/testdata/web.tsv
```

That takes under a minute and gives the same file each time.

## How good it is

Measured on 143 providers that were set apart, next to a plain table that knows the last word of each name:

| | Model | Table |
|---|---|---|
| When it is 70% sure, it is right | 91% | 87% |
| When it is 90% sure, it is right | 95% | 94% |
| Fields with a definite type that it names at 70% | 36% | 27% |

openwaf never goes by the name alone. It sees that nearly all visitors send numbers, and asks the model whether the field is *for* numbers or could be anything. For numbers the bar is 0.6:

| | Model | Table |
|---|---|---|
| Fields with a definite type, recognised | 67% | 66% |
| Fields for anything, taken for something definite | 5.4% | 6.7% |
| Field names from common web apps (136), recognised | 103 | 98 |

So overall it is only somewhat better than the table. What makes it worth having is where it is better. The table takes `phone_number`, `invoice_number` and `serial_number` for whole numbers, and those are the fields in which a rule for numbers refuses real people. The model doesn't.

For dates, IDs and email addresses the bar is 0.3, since hardly any other field gets nothing but those. For "one of a few words" it is 0.5, or 0.15 if at least 100 visitors hardly ever send a new word.

It is also asked the other way round: visitors have only sent digits so far, can the field hold more? Below 0.2 openwaf leaves room for other text. That is right for 49% of text fields and wrong for 3.6% of number fields.

A mistake costs little: whatever follows from it first has to prove itself against real traffic.

Settings were chosen on another 10% of the providers. The list of known words was added after the results above had been seen once, because of the names in other languages. The list of web names was written before the first training and not used for tuning.
