// Package names tells from the name of a field what it should hold: "limit" a
// whole number, "first_name" anything. It is a small model that was trained on
// public descriptions of APIs, and it is part of the program. See tools/names.
package names

import (
	_ "embed"
	"encoding/binary"
	"fmt"
	"math"
	"strings"
	"unicode"
)

// What a field can hold.
const (
	Any     = "any" // text that can't be predicted
	Bool    = "bool"
	Int     = "int"
	Decimal = "decimal"
	Date    = "date"
	UUID    = "uuid"
	Email   = "email"
	URL     = "url"
	Choice  = "choice" // one of a few words
)

// Kinds are the answers of the model, in the order of its weights.
var Kinds = []string{Any, Bool, Int, Decimal, Date, UUID, Email, URL, Choice}

// Odds is how likely each kind is. It is empty when the model knows too little
// to say, such as for a word in a language it has hardly seen.
type Odds map[string]float64

// Best returns the likeliest kind.
func (o Odds) Best() (kind string, p float64) {
	for _, k := range Kinds {
		if o[k] > p {
			kind, p = k, o[k]
		}
	}
	return
}

// Holds answers the question that is left once visitors nearly all send one
// kind of value: is that what the field is for, or could it be anything and has
// just not come up yet? It returns how likely the first is.
func (o Odds) Holds(kind string) float64 {
	p := o[kind]
	switch kind {
	case Int, Decimal: // whoever says number may mean whole number, and the other way round
		p = o[Int] + o[Decimal]
	}
	if p+o[Any] == 0 {
		return 0
	}
	return p / (p + o[Any])
}

// Model is a table of weights: for each part a name can have, how much it
// speaks for each kind.
type Model struct {
	Bits    int // the table has 1<<Bits rows
	Scale   float32
	Weights []int8 // by row, then by kind
	Known   []byte // a bit for each word it has met often enough, by hash
}

const knownBytes = 1 << 15

// Knows reports whether it has met a word. About one unknown word in sixty
// slips through, which is good enough.
func (m *Model) Knows(word string) bool {
	h := hash('w', word) >> 14
	return m.Known[h/8]&(1<<(h%8)) != 0
}

// Learn makes a word known.
func (m *Model) Learn(word string) {
	if m.Known == nil {
		m.Known = make([]byte, knownBytes)
	}
	h := hash('w', word) >> 14
	m.Known[h/8] |= 1 << (h % 8)
}

//go:embed model.bin
var builtIn []byte

var model = func() *Model {
	m, err := Read(builtIn)
	if err != nil {
		panic(err) // the program was built wrong
	}
	return m
}()

// Guess judges a field by its name, such as "sort" or "items[].price".
func Guess(field string) Odds { return model.Guess(field) }

func (m *Model) Guess(field string) Odds {
	_, name := nested(field)
	words := Words(name)
	if len(words) == 0 || !m.Knows(words[len(words)-1]) {
		return nil
	}
	return m.Odds(field)
}

// Odds is a guess about any name, whether or not the model knows its words.
func (m *Model) Odds(field string) Odds {
	var sum [16]float64
	for _, h := range Parts(field) {
		row := int(h>>(32-m.Bits)) * len(Kinds)
		for k := range Kinds {
			sum[k] += float64(m.Weights[row+k])
		}
	}
	total, top := 0.0, math.Inf(-1)
	for k := range Kinds {
		sum[k] *= float64(m.Scale)
		top = max(top, sum[k])
	}
	for k := range Kinds {
		sum[k] = math.Exp(sum[k] - top)
		total += sum[k]
	}
	out := Odds{}
	for k, name := range Kinds {
		out[name] = sum[k] / total
	}
	return out
}

const magic = "own2"

// Read takes a model from its file.
func Read(b []byte) (*Model, error) {
	if len(b) < 12 || string(b[:4]) != magic || int(b[5]) != len(Kinds) || b[4] < 1 || b[4] > 24 {
		return nil, fmt.Errorf("not a model of field names")
	}
	m := &Model{Bits: int(b[4]), Scale: math.Float32frombits(binary.LittleEndian.Uint32(b[8:]))}
	if b = b[12:]; len(b) != len(Kinds)<<m.Bits+knownBytes {
		return nil, fmt.Errorf("the model of field names is cut off")
	}
	b, m.Known = b[:len(b)-knownBytes], b[len(b)-knownBytes:]
	m.Weights = make([]int8, len(b))
	for i, x := range b {
		m.Weights[i] = int8(x)
	}
	return m, nil
}

// Write is the reverse of Read.
func (m *Model) Write() []byte {
	b := append([]byte(magic), byte(m.Bits), byte(len(Kinds)), 0, 0)
	b = binary.LittleEndian.AppendUint32(b, math.Float32bits(m.Scale))
	for _, w := range m.Weights {
		b = append(b, byte(w))
	}
	return append(b, m.Known...)
}

const longest = 120 // of a name; the rest hardly matters

// Words splits a name into lower-case words: "billingAddress_line2" has
// billing, address, line and 2.
func Words(name string) (out []string) {
	var cur []rune
	flush := func() {
		if len(cur) > 0 {
			out = append(out, strings.ToLower(string(cur)))
			cur = cur[:0]
		}
	}
	rs := []rune(name)
	for i, r := range rs[:min(len(rs), longest)] {
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) {
			flush()
			continue
		}
		if i > 0 && len(cur) > 0 {
			last := rs[i-1]
			switch {
			case unicode.IsDigit(r) != unicode.IsDigit(last),
				unicode.IsUpper(r) && unicode.IsLower(last),
				// The last capital of "URLPath" starts a word.
				unicode.IsUpper(r) && unicode.IsUpper(last) && i+1 < len(rs) && unicode.IsLower(rs[i+1]):
				flush()
			}
		}
		cur = append(cur, r)
	}
	flush()
	return out
}

func hash(kind byte, s string) uint32 {
	h := uint32(2166136261) // FNV-1a
	h = (h ^ uint32(kind)) * 16777619
	for i := range len(s) {
		h = (h ^ uint32(s[i])) * 16777619
	}
	// The upper bits choose the row, so stir them well.
	h ^= h >> 16
	h *= 0x85ebca6b
	h ^= h >> 13
	h *= 0xc2b2ae35
	return h ^ h>>16
}

// nested splits "items[].price" and "user[email]" into the name and what it is
// under.
func nested(field string) (above, name string) {
	name = strings.TrimRight(strings.ReplaceAll(field, "[]", ""), ".")
	if i := strings.LastIndexAny(name, ".["); i >= 0 {
		return name[:i], strings.TrimRight(name[i+1:], "]")
	}
	return "", name
}

// Parts returns what the model looks at in a name, hashed: its words, where
// they stand, pieces of them, and the name it is nested under.
func Parts(field string) (out []uint32) {
	add := func(kind byte, s string) { out = append(out, hash(kind, s)) }
	above, at := nested(field)
	words := Words(at)
	add('*', "")
	if len(words) == 0 {
		return out
	}
	whole := strings.Join(words, "")
	add('n', whole)
	add('l', words[len(words)-1])
	add('f', words[0])
	add('#', string(rune('0'+min(len(words), 5))))
	for i, w := range words {
		add('w', w)
		if i > 0 {
			add('2', words[i-1]+" "+w)
		}
	}
	marked := "^" + whole + "$"
	for n := 3; n <= 5; n++ {
		for i := 0; i+n <= len(marked); i++ {
			add('g', marked[i:i+n])
		}
	}
	if up := Words(above); len(up) > 0 {
		add('p', up[len(up)-1])
		add('q', up[len(up)-1]+" "+words[len(words)-1])
	}
	return out
}
