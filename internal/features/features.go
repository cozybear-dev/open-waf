// Package features turns a request value into a small description of its shape.
// Policy rules are written against these descriptions, and they are all the
// event log keeps, so past traffic can be replayed without storing the values.
package features

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

type Type string

const (
	Empty   Type = "empty"
	Bool    Type = "bool"
	Int     Type = "int"
	Decimal Type = "decimal"
	UUID    Type = "uuid"
	Date    Type = "date"
	Email   Type = "email"
	URL     Type = "url"
	Token   Type = "token"
	Word    Type = "word"
	Text    Type = "text"
	Secret  Type = "secret"
)

// Classes is a set of character groups.
type Classes uint64

const (
	Lower Classes = 1 << iota
	Upper
	Digit
	Space
	Newline
	Letter // letters outside ASCII
	Dot
	Dash
	Underscore
	Sentence // , ! ?
	Quote    // " `
	Angle    // < >
	Paren
	Brace // { }
	Slash
	Backslash
	Semicolon
	Colon
	Equals
	Pipe // | &
	Dollar
	Percent
	Hash
	At
	Plus // + * ~ ^
	Control
	Other
	Bracket  // [ ]
	Sequence // ../ -- /*
	Apostrophe
	Everyday // " & | % $ ; -- < > the way people write them: "red shoes", Smith & Sons, 50% off, $80, <3
	Markup   // < where a tag starts, unlike in <3
	Call     // ( after a name, unlike in "kid(s)"
)

// Risky holds the groups attacks are usually built from.
const Risky = Apostrophe | Everyday | Quote | Angle | Brace | Backslash | Semicolon | Pipe | Dollar | Percent | Control | Sequence

// Names of the groups, in the order of their bits.
var Names = []string{"lower", "upper", "digit", "space", "newline", "letter", "dot", "dash", "underscore", "sentence",
	"quote", "angle", "paren", "brace", "slash", "backslash", "semicolon", "colon", "equals", "pipe", "dollar", "percent",
	"hash", "at", "plus", "control", "other", "bracket", "sequence", "apostrophe", "everyday", "markup", "call"}

// Types lists every kind of value.
var Types = []Type{Empty, Bool, Int, Decimal, UUID, Date, Email, URL, Token, Word, Text, Secret}

type Features struct {
	Type    Type    `json:"t"`
	Len     int     `json:"l,omitempty"`
	Classes Classes `json:"c,omitempty"`
	Digits  int     `json:"d,omitempty"`
	Neg     bool    `json:"n,omitempty"`
	Hash    string  `json:"h,omitempty"`
	Risky   bool    `json:"r,omitempty"`
}

type Extractor struct{ key []byte }

func New(key []byte) *Extractor { return &Extractor{key: key} }

func (e *Extractor) Extract(name, value string) Features {
	if secretName(name) {
		return Features{Type: Secret}
	}
	if value == "" {
		return Features{Type: Empty}
	}
	f := Features{Len: utf8.RuneCountInString(value), Hash: e.hash(name, value)}
	f.Type, f.Classes, f.Risky = Classify(value)
	if f.Type == Int || f.Type == Decimal {
		v := strings.TrimSpace(value)
		f.Neg = v[0] == '-'
		for i := 0; i < len(v) && strings.IndexByte(".eE", v[i]) < 0; i++ {
			if v[i] != '-' {
				f.Digits++
			}
		}
	}
	return f
}

func (e *Extractor) hash(name, value string) string {
	m := hmac.New(sha256.New, e.key)
	m.Write([]byte(name))
	m.Write([]byte{0})
	m.Write([]byte(value))
	return hex.EncodeToString(m.Sum(nil)[:8])
}

// Classify describes a value without naming or hashing it.
func Classify(value string) (Type, Classes, bool) {
	if value == "" {
		return Empty, 0, false
	}
	c := classify(value)
	isRisky := c&Risky != 0
	return detect(strings.TrimSpace(value), isRisky), c, isRisky
}

// RiskyByte reports whether an ASCII byte belongs to a risky group. Bytes
// outside ASCII count too, since some fold to risky characters.
func RiskyByte(b byte) bool {
	switch b {
	case '\'', '"', '`', '<', '>', '\\', ';', '|', '&', '$', '%', '{', '}', 0x7F:
		return true
	case '\t', '\n', '\r':
		return false
	}
	return b < 0x20 || b == 0xEF // full-width forms start with EF
}

// hidden returns the group of the character behind an escape such as %20, and
// the length of the escape, if that character is harmless. Names that were
// encoded twice are full of them. Anything an attack could use, letters
// included, has no reason to be hidden.
func hidden(s string) (Classes, int) {
	var b [utf8.UTFMax]byte
	n := 0
	for i := 0; i+2 < len(s) && s[i] == '%' && n < len(b); i += 3 {
		hi, lo := unhex(s[i+1]), unhex(s[i+2])
		if hi > 15 || lo > 15 {
			break
		}
		b[n] = hi<<4 | lo
		if n++; n == 1 && b[0] < 0x80 {
			break
		}
	}
	if n == 0 {
		return 0, 0
	}
	switch b[0] {
	case ' ':
		return Space, 3
	case ',', '!':
		return Sentence, 3
	}
	r, size := utf8.DecodeRune(b[:n])
	switch {
	case r <= 0x7F, r == utf8.RuneError, !unicode.IsGraphic(r) && r != 0x200D: // that joins emoji
	case r >= 0xFF01 && r <= 0xFF5E: // often folded to ASCII behind the WAF
		if strings.ContainsRune("，．：？！（）～", r) {
			return Other, 3 * size
		}
	case unicode.IsLetter(r) || unicode.IsMark(r) || unicode.IsNumber(r):
		return Letter, 3 * size
	default:
		return Other, 3 * size
	}
	return 0, 0
}

// called reports whether the parenthesis at i follows a name directly, as in
// sleep(5). In kid(s) it only holds an ending.
func called(s string, i int) bool {
	if i == 0 || !(s[i-1] == '_' || s[i-1] >= '0' && s[i-1] <= '9' || s[i-1]|0x20 >= 'a' && s[i-1]|0x20 <= 'z') {
		return false
	}
	n := i + 1
	for n < len(s) && n <= i+3 && s[n]|0x20 >= 'a' && s[n]|0x20 <= 'z' {
		n++
	}
	return n == i+1 || n >= len(s) || s[n] != ')'
}

func unhex(c byte) byte {
	switch {
	case c >= '0' && c <= '9':
		return c - '0'
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10
	}
	return 0xFF
}

// maxBrief is up to where a value is looked at closely for everyday writing. That
// takes longer, and in anything longer it makes no difference.
const maxBrief = 8 << 10

const maxEntity = 10 // the length of &eacute; and the like

// everyday reports whether the sign at i is written the way people do. Quotes
// and dashes are judged together, by quoted and dashed.
func everyday(s string, i int) bool {
	before, _ := utf8.DecodeLastRuneInString(s[:i])
	after, _ := utf8.DecodeRuneInString(s[i+1:])
	word := func(r rune) bool { return r != utf8.RuneError && (unicode.IsLetter(r) || unicode.IsNumber(r)) }
	switch s[i] {
	case '<':
		return strings.ContainsRune("3=- ", after) && i+1 < len(s) || strings.HasPrefix(s[i:], "</3") && (i+3 == len(s) || !word(rune(s[i+3])) && s[i+3] != '>')
	case '>':
		return (i == 0 || strings.ContainsRune(" -=\n", before)) && (i+1 == len(s) || strings.ContainsRune(" =", after))
	case '&', '|':
		if before == ' ' && after == ' ' && i >= 2 {
			first, _ := utf8.DecodeLastRuneInString(s[:i-1])
			second, _ := utf8.DecodeRuneInString(s[i+2:])
			return (word(first) || first > 0x7F && first != utf8.RuneError || strings.ContainsRune(".,)!?\"'_", first)) &&
				(word(second) || second > 0x7F && second != utf8.RuneError || strings.ContainsRune("(\"'_", second))
		}
		return s[i] == '&' && unicode.IsLetter(before) && after >= 'A' && after <= 'Z' // AT&T
	case ';':
		if before == ' ' && i >= 2 { // French puts a space before it
			before, _ = utf8.DecodeLastRuneInString(s[:i-1])
		}
		return (word(before) || strings.ContainsRune(".!?-\"", before)) && before != utf8.RuneError && (i+1 == len(s) || strings.ContainsRune(" \r\n)", after) || strings.HasPrefix(s[i:], ";-)"))
	case '%':
		return before >= '0' && before <= '9' && (i+1 == len(s) || strings.ContainsRune(" ,.!?):;-", after))
	case '$':
		if after >= '0' && after <= '9' {
			return i == 0 || strings.ContainsRune(" (-", before) || (before >= 'A' && before <= 'Z')
		}
		return before >= '0' && before <= '9' && (i+1 == len(s) || strings.ContainsRune(" ,.!?)", after))
	}
	return false
}

// randomCode reports whether a value with these characters is as long and mixed
// as only chance makes it. What such a code has in it most likely means nothing,
// but SQL ignores all that comes after --, so an attacker can make it look so.
func randomCode(s string, c Classes) bool {
	const mixed = Lower | Upper | Digit
	return c&mixed == mixed && reLongCode.MatchString(s)
}

// dashed reports whether every -- is a dash between words or before speech. At
// the end or after a quote, SQL would take it for the start of a comment.
func dashed(s string) bool {
	for i := 0; ; {
		n := strings.Index(s[i:], "--")
		if n < 0 {
			return true
		}
		i += n
		first := strings.TrimSuffix(s[:i], " ")
		before, _ := utf8.DecodeLastRuneInString(first)
		i += 2
		after, _ := utf8.DecodeRuneInString(strings.TrimPrefix(s[i:], " "))
		if (first != "" && !unicode.IsLetter(before) && !strings.ContainsRune(".,:!?\"”»\n", before)) || !(unicode.IsLetter(after) || strings.HasPrefix(s[i:], ",") || strings.HasPrefix(s[i:], "\"")) {
			return false
		}
	}
}

// quoted reports whether every double quote is where people put them: before a
// word or after one, or after a number, for inches.
func quoted(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] != '"' {
			continue
		}
		before, _ := utf8.DecodeLastRuneInString(s[:i])
		after, _ := utf8.DecodeRuneInString(s[i+1:])
		word := func(r rune) bool { return r != utf8.RuneError && (unicode.IsLetter(r) || unicode.IsNumber(r)) }
		opens := (i == 0 || strings.ContainsRune(" (\n-", before)) && word(after)
		closes := (word(before) || strings.ContainsRune(".,!?%)-", before)) && (i+1 == len(s) || strings.ContainsRune(" .,!?):;-\r\n", after))
		inside := before > 0x7F && after > 0x7F && word(before) && word(after) // as in Hebrew
		if !opens && !closes && !inside {
			return false
		}
	}
	return true
}

var (
	rePlace     = regexp.MustCompile("^(https?://|/|[A-Za-z0-9-]+(\\.[A-Za-z0-9-]+)+[/?])[^\\s<>\"'`{}|\\\\^]*$")
	reParameter = regexp.MustCompile(`^[\w.%\[\]-]+=`)
)

// passedOn reports whether a value goes on with an escape for something that web
// addresses consist of, as when one is passed on in another.
func passedOn(s string) bool {
	return len(s) >= 3 && strings.Contains(" 3A 2F 3F 3D 26 23 2B 40 5B 5D ", " "+strings.ToUpper(s[1:3])+" ")
}

// webAddress reports whether a value is a web address in which every & separates
// two parameters and every escape stands for something addresses consist of, as
// when one is passed on in another.
func webAddress(s string) bool {
	s = strings.TrimSpace(s)
	if !rePlace.MatchString(s) {
		return false
	}
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '&':
			if !reParameter.MatchString(s[i+1 : min(len(s), i+300)]) {
				return false
			}
		case '%':
			if _, n := hidden(s[i:]); n > 0 {
				i += n - 1
			} else if !passedOn(s[i:]) {
				return false
			}
		}
	}
	return true
}

// Signs of code rather than writing: a path or an option after a command, and a
// call such as alert("x").
var (
	reCommand  = regexp.MustCompile(` /[A-Za-z]| -[A-Za-z]| --[A-Za-z]`)
	reCode     = regexp.MustCompile(`^([0-9]*[A-Za-z_]|--?[A-Za-z0-9_])[\w:./-]*$`) // random codes have -- in them now and then
	reLongCode = regexp.MustCompile(`^[A-Za-z0-9_-]{16,}$`)
	reToken    = regexp.MustCompile(`\S*[/?]\S*[&%]\S*`)
	reEntity   = regexp.MustCompile(`^&(amp|nbsp|euro|copy|reg|deg|[A-Za-z]{1,2}(acute|grave|circ|uml|cedil|tilde|ring|slash|lig));`)
	reCall     = regexp.MustCompile(`[A-Za-z0-9_]\(`)
)

// single holds the group of every ASCII character, written as in code.
var single = sync.OnceValue(func() (t [128]Classes) {
	for i := range t {
		t[i] = classify("a" + string(rune(i)) + "a")
	}
	return t
})

// Where calls fn with the place of every sign of the given groups, roughly: where
// a tag or a call is wanted, it reports every < or (.
func Where(s string, want Classes, fn func(at int)) {
	if want&Markup != 0 {
		want |= Angle
	}
	if want&Call != 0 {
		want |= Paren
	}
	if want&Everyday != 0 {
		want |= Quote | Pipe | Dollar | Percent | Semicolon | Angle
	}
	t := single()
	for i, r := range s {
		if r >= 0xFF01 && r <= 0xFF5E {
			r -= 0xFEE0
		}
		if r < 128 && t[r]&want != 0 || (r == utf8.RuneError && want&Control != 0) {
			fn(i)
		}
	}
	if want&(Sequence|Everyday) != 0 {
		for _, q := range []string{"../", "--", "/*"} {
			for i := strings.Index(s, q); i >= 0 && i < len(s); {
				fn(i)
				n := strings.Index(s[i+1:], q)
				if n < 0 {
					break
				}
				i += 1 + n
			}
		}
	}
}

func classify(s string) (c Classes) {
	next := 0
	brief := len(s) <= maxBrief
	dots := strings.Contains(s, "..") // then a hidden slash is no part of an ordinary address
	joins := false                    // it has a sign that could join two commands
	compares := false                 // or one that could compare two values
	equals := strings.Contains(s, "=")
	var places [][]int // web addresses in it
	if brief && strings.ContainsAny(s, "&%") {
		for _, at := range reToken.FindAllStringIndex(s, -1) {
			if webAddress(s[at[0]:at[1]]) {
				places = append(places, at)
			}
		}
	}
	inPlace := func(i int) bool {
		for len(places) > 0 && i >= places[0][1] {
			places = places[1:]
		}
		return len(places) > 0 && i >= places[0][0]
	}
	asWritten := func(i int, risky Classes) Classes {
		if brief && risky&(Pipe|Percent) != 0 && inPlace(i) {
			return Everyday
		}
		if brief && everyday(s, i) && !(equals && s[i] == '&' && i > 0 && s[i-1] != ' ') { // a&B=c is no name
			joins = joins || strings.IndexByte("&|;>", s[i]) >= 0
			compares = compares || (s[i] == '<' || s[i] == '>') && i > 0 && i+1 < len(s) && s[i-1] == ' ' && (s[i+1] == ' ' || s[i+1] == '=')
			return Everyday
		}
		return risky
	}
	for i, r := range s {
		if i < next {
			continue
		}
		if r == '&' && brief && strings.IndexByte(s[i:min(i+maxEntity, len(s))], ';') > 0 {
			if n := len(reEntity.FindString(s[i:min(i+maxEntity, len(s))])); n > 0 {
				c, next = c|Everyday, i+n
				continue
			}
		}
		if r == '%' && brief {
			if g, n := hidden(s[i:]); n > 0 {
				c, next = c|g, i+n
				continue
			}
			if passedOn(s[i:]) && !dots {
				c, next = c|Everyday, i+3
				continue
			}
		}
		// Full-width forms are often folded to ASCII behind the WAF.
		if r >= 0xFF01 && r <= 0xFF5E {
			r -= 0xFEE0
		}
		switch {
		case r >= 'a' && r <= 'z':
			c |= Lower
		case r >= 'A' && r <= 'Z':
			c |= Upper
		case r >= '0' && r <= '9':
			c |= Digit
		case r == ' ', r == '\t':
			c |= Space
		case r == '\n', r == '\r':
			c |= Newline
		case r < 0x20, r == 0x7F, r == utf8.RuneError:
			c |= Control
		case r > 0x7F && (unicode.IsLetter(r) || unicode.IsMark(r) || unicode.IsNumber(r)):
			c |= Letter
		default:
			switch r {
			case '.':
				c |= Dot
			case '-':
				c |= Dash
			case '_':
				c |= Underscore
			case ',', '!', '?':
				c |= Sentence
			case '\'':
				c |= Apostrophe
			case '"', '`':
				c |= Quote // but see below
			case '<', '>':
				c |= asWritten(i, Angle)
				if after := strings.TrimLeft(s[i:min(i+4, len(s))], "<＜"); r == '<' && after != "" && (after[0] == '/' || after[0] == '!' || after[0] == '?' || after[0]|0x20 >= 'a' && after[0]|0x20 <= 'z') {
					c |= Markup
				}
			case '(', ')':
				c |= Paren
				if s[i] == '(' && called(s, i) {
					c |= Call
				}
			case '{', '}':
				c |= Brace
			case '[', ']':
				c |= Bracket
			case '/':
				c |= Slash
			case '\\':
				c |= Backslash
			case ';':
				c |= asWritten(i, Semicolon)
			case ':':
				c |= Colon
			case '=':
				c |= Equals
			case '|':
				c |= asWritten(i, Pipe)
			case '&':
				c |= asWritten(i, Pipe)
			case '$':
				c |= asWritten(i, Dollar)
			case '%':
				c |= asWritten(i, Percent)
			case '#':
				c |= Hash
			case '@':
				c |= At
			case '+', '*', '~', '^':
				c |= Plus
			default:
				c |= Other
			}
		}
	}
	switch {
	case strings.Contains(s, "../") || strings.Contains(s, "/*"):
		c |= Sequence
	case !strings.Contains(s, "--"):
	case randomCode(s, c), brief && (dashed(s) || reCode.MatchString(s)):
		c |= Everyday
	default:
		c |= Sequence
	}
	if !brief {
		return c
	}
	if c&Quote != 0 && !strings.ContainsAny(s, "`＂｀") && quoted(s) && !reCall.MatchString(s) {
		c = c&^Quote | Everyday
	}
	if compares && strings.ContainsAny(s, `'"#`) { // x' or y > 'a
		c |= Angle
	}
	if joins && reCommand.MatchString(s) {
		c |= Pipe
	}
	return c
}

var (
	reInt     = regexp.MustCompile(`^-?[0-9]{1,40}$`)
	reDecimal = regexp.MustCompile(`^-?[0-9]{1,40}(\.[0-9]{1,40})?([eE][+-]?[0-9]{1,4})?$`)
	reUUID    = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	reDate    = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}([T ][0-9]{2}:[0-9]{2}(:[0-9]{2}(\.[0-9]{1,9})?)?(Z|[+-][0-9]{2}:?[0-9]{2})?)?$`)
	reEmail   = regexp.MustCompile(`^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,190}\.[A-Za-z]{2,24}$`)
	reURL     = regexp.MustCompile("^https?://[^\\s<>\"'`{}|\\\\^]+$")
	reHex     = regexp.MustCompile(`^([0-9a-f]{16,}|[0-9A-F]{16,})$`)
	reB64     = regexp.MustCompile(`^[A-Za-z0-9_+/=.-]{20,}$`)
	reWord    = regexp.MustCompile(`^[\p{L}\p{M}\p{N}_.-]{1,64}$`)
)

func detect(v string, isRisky bool) Type {
	switch v {
	case "true", "false", "on", "off":
		return Bool
	}
	switch {
	case reInt.MatchString(v):
		return Int
	case reDecimal.MatchString(v):
		return Decimal
	case reUUID.MatchString(v):
		return UUID
	case reDate.MatchString(v) && validDay(v[:10]):
		return Date
	case reEmail.MatchString(v):
		return Email
	case reURL.MatchString(v):
		return URL
	case IsToken(v):
		return Token
	case !isRisky && reWord.MatchString(v):
		return Word
	}
	return Text
}

func validDay(s string) bool { _, err := time.Parse("2006-01-02", s); return err == nil }

// IsUUID and IsToken recognise machine-made identifiers.
func IsUUID(v string) bool { return reUUID.MatchString(v) }

func IsToken(v string) bool {
	if strings.Contains(v, "..") || strings.HasPrefix(v, "/") {
		return false // a path
	}
	if reHex.MatchString(v) {
		return strings.ContainsAny(v, "0123456789")
	}
	if !reB64.MatchString(v) {
		return false
	}
	const mixed = Lower | Upper | Digit
	return classify(v)&mixed == mixed
}

var secretWords = map[string]bool{
	"pass": true, "password": true, "passwd": true, "pwd": true, "passphrase": true, "passcode": true,
	"secret": true, "token": true, "apikey": true, "otp": true, "pin": true, "cvv": true, "cvc": true,
	"ssn": true, "iban": true, "card": true, "cardnumber": true, "creditcard": true, "credential": true,
	"credentials": true, "session": true, "sessionid": true, "csrf": true, "auth": true, "authorization": true,
}

// secretName reports whether a field's name suggests its value should never be
// described, not even by length.
func secretName(name string) bool {
	low := strings.ToLower(name)
	for _, s := range []string{"password", "passwd", "secret", "apikey"} {
		if strings.Contains(low, s) {
			return true
		}
	}
	words := splitName(name)
	for i, w := range words {
		if secretWords[w] || (i > 0 && secretWords[words[i-1]+w]) {
			return true
		}
	}
	return false
}

// SecretName reports whether a name is that of a password, key or the like.
func SecretName(name string) bool { return secretName(name) }

// splitName breaks user[newPassword], new_password and newPassword into words.
func splitName(name string) []string {
	var words []string
	var cur strings.Builder
	flush := func() {
		if cur.Len() > 0 {
			words = append(words, strings.ToLower(cur.String()))
			cur.Reset()
		}
	}
	prevLower := false
	for _, r := range name {
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) {
			flush()
			prevLower = false
			continue
		}
		if unicode.IsUpper(r) && prevLower {
			flush()
		}
		cur.WriteRune(r)
		prevLower = !unicode.IsUpper(r)
	}
	flush()
	return words
}
