package lab

import (
	"bytes"
	"compress/gzip"
	_ "embed"
	"io"
	"math/rand/v2"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
)

// Human is a made-up person, with the kind of data people fill in.
type Human struct {
	Locale, First, Last, Email, Phone, Street, Postcode, City, Company, Job, User, Birth, Site, Password string
}

func (h Human) Name() string { return strings.TrimSpace(h.First + " " + h.Last) }

//go:embed data/people.tsv.gz
var peopleGz []byte

//go:embed data/prose.tsv.gz
var proseGz []byte

func lines(gz []byte) []string {
	z, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		panic(err)
	}
	b, err := io.ReadAll(z)
	if err != nil {
		panic(err)
	}
	return strings.Split(strings.TrimSpace(string(b)), "\n")
}

// Humans returns everyone, in a fixed order that mixes the countries.
var Humans = sync.OnceValue(func() (out []Human) {
	for _, l := range lines(peopleGz)[1:] {
		f := strings.Split(l, "\t")
		out = append(out, Human{f[0], f[1], f[2], f[3], f[4], f[5], f[6], f[7], f[8], f[9], f[10], f[11], f[12], f[13]})
	}
	rand.New(rand.NewPCG(1, 1)).Shuffle(len(out), func(i, j int) { out[i], out[j] = out[j], out[i] })
	return out
})

var paragraphs = sync.OnceValue(func() (out []string) {
	for _, l := range lines(proseGz) {
		_, p, _ := strings.Cut(l, "\t")
		out = append(out, p)
	}
	return out
})

// Keyboards have straight quotes and hyphens; books don't.
var typed = strings.NewReplacer("“", `"`, "”", `"`, "‘", "'", "’", "'", "—", "--", "_", "")

// Prose is a piece of a book, as someone would type it.
func Prose(rng *rand.Rand) string {
	p := paragraphs()[rng.IntN(len(paragraphs()))]
	if rng.IntN(3) > 0 {
		p = typed.Replace(p)
	}
	return p
}

// Phrase is a few words, such as someone searches for or uses as a title.
func Phrase(rng *rand.Rand, most int) string {
	w := strings.Fields(Prose(rng))
	n := min(len(w), 1+rng.IntN(most))
	at := rng.IntN(len(w) - n + 1)
	s := []rune(strings.Join(w[at:at+n], " "))
	return string(s[:min(len(s), 80)])
}

// sources are files of Go's own library, which comes with the compiler. They
// have SQL, HTML, scripts and shell commands in them, like the code that people
// paste into issues and wikis.
var sources = sync.OnceValue(func() (out []string) {
	for _, dir := range []string{"html/template", "database/sql", "net/http", "net/http/cgi", "os/exec", "encoding/json", "path/filepath", "regexp", "text/template", "cmd/go/internal/work"} {
		files, _ := filepath.Glob(filepath.Join(runtime.GOROOT(), "src", dir, "*.go"))
		slices.Sort(files)
		for _, f := range files {
			if b, err := os.ReadFile(f); err == nil {
				out = append(out, string(b))
			}
		}
	}
	if len(out) == 0 {
		panic("the lab needs Go's own source, which is in the golang image")
	}
	return out
})

// Code is a piece of a real program.
func Code(rng *rand.Rand) string {
	l := strings.Split(sources()[rng.IntN(len(sources()))], "\n")
	n := min(len(l), 3+rng.IntN(25))
	at := rng.IntN(len(l) - n + 1)
	return strings.Join(l[at:at+n], "\n")
}

// Remark is what people leave under an article or in an issue: some prose, and
// now and then a link, a smiley, a list or a bit of code.
func Remark(rng *rand.Rand, technical bool) string {
	parts := []string{Prose(rng)}
	switch n := rng.IntN(10); {
	case technical && n < 5:
		parts = append(parts, "```go\n"+Code(rng)+"\n```", Phrase(rng, 12))
	case n == 5:
		parts = append(parts, "See "+Humans()[rng.IntN(len(Humans()))].Site+"?id=12&lang=en#top :-)")
	case n == 6:
		parts = append(parts, "- "+Phrase(rng, 6)+"\n- "+Phrase(rng, 6)+"\n\n10/10 <3")
	case n == 7:
		parts = append(parts, "> "+Phrase(rng, 14)+"\n\n"+Prose(rng))
	}
	return strings.Join(parts, "\n\n")
}
