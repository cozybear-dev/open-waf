// Package request reads the parts of a request the WAF looks at, without
// changing what the app receives.
package request

import (
	"bufio"
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	maxFields = 512 // in the address, and as many in the body
	maxDepth  = 64

	maxTokens = 20_000 // in a JSON body
)

// Field is one value from a request. It lives only in memory.
type Field struct {
	Loc   string // path, query, form, json, file or filename
	Name  string // shaped, see KeyShape
	Value string // for a file, its content type
	Size  int64  // for a file
	Loose string // the name without the ways to write it differently, see Loosen
	Bare  bool   // a file of which the part doesn't say what is in it, so that to some apps it isn't one
}

type Parsed struct {
	Route       string
	Fields      []Field
	Ambiguities []string // things an app and a WAF could read differently
	Prefix      []byte   // the inspected start of the body, as it was sent
	Body        []byte   // the same, unpacked if it was compressed
	OddNames    []string // field names whose text the shape hides
	Err         error    // why the body couldn't be read, if it couldn't
	Others      []Place  // what else the address may mean to the app

	inAddress, inBody int
	formData          bool // parts have names
}

func itoa(i int) string { return strconv.Itoa(i) }

func (p *Parsed) flag(s string) {
	if !slices.Contains(p.Ambiguities, s) {
		p.Ambiguities = append(p.Ambiguities, s)
	}
}

// named shapes a field name, keeping the original aside when it is unusual, as
// attacks can hide in names too.
func (p *Parsed) named(raw string) string {
	s := KeyShape(raw)
	if strings.Contains(s, "{text}") && len(p.OddNames) < 32 {
		p.OddNames = append(p.OddNames, raw)
	}
	return s
}

func (p *Parsed) add(f Field) bool {
	n := &p.inBody
	if f.Loc == "path" || f.Loc == "query" { // or what is in one could hide the other
		n = &p.inAddress
	}
	if *n++; *n > maxFields {
		p.flag("too_many_fields")
		return false
	}
	p.Fields = append(p.Fields, f)
	return true
}

// Parse reads at most limit bytes of the body and puts them back, so r.Body
// still yields every original byte. With limit 0 it leaves the body alone.
func Parse(r *http.Request, limit int64) *Parsed {
	p := &Parsed{}
	var vars []Field
	parts := segments(r.URL)
	p.Others = otherwise(parts)
	p.Route, vars = shapeParts(parts)
	for _, f := range vars {
		p.add(f)
		p.checkText(f.Value)
	}
	p.pairs(r.URL.RawQuery, "query", "bad_query")
	p.body(r, limit)
	return p
}

var reEscape = regexp.MustCompile(`%[0-9A-Fa-f]{2}`)

func (p *Parsed) checkText(v string) {
	if !utf8.ValidString(v) {
		p.flag("bad_utf8")
	}
	if strings.Contains(v, "%") && reEscape.MatchString(v) {
		p.flag("double_encoded")
	}
}

func (p *Parsed) pairs(raw, loc, bad string) {
	seen := map[string]bool{}
	for raw != "" {
		var kv string
		kv, raw, _ = strings.Cut(raw, "&")
		if kv == "" {
			continue
		}
		k, v, _ := strings.Cut(kv, "=")
		key, err1 := url.QueryUnescape(k)
		val, err2 := url.QueryUnescape(v)
		if err1 != nil || err2 != nil {
			p.flag(bad)
			if err1 != nil {
				key = k
			}
			if err2 != nil {
				val = v
			}
		} else {
			p.checkText(key)
			p.checkText(val)
		}
		if seen[key] && !strings.HasSuffix(key, "[]") {
			p.flag("dup_param")
		}
		seen[key] = true
		if !p.add(Field{Loc: loc, Name: p.named(key), Value: val, Loose: Loosen(key)}) {
			return
		}
	}
}

type replayBody struct {
	io.Reader
	io.Closer
}

func (p *Parsed) body(r *http.Request, limit int64) {
	if r.Body == nil || r.Body == http.NoBody || r.ContentLength == 0 {
		return
	}
	if limit <= 0 {
		p.flag("unread_body")
		return
	}
	if len(r.Header.Values("Content-Type")) > 1 {
		p.flag("dup_type")
	}
	ct, boundary := bodyType(r.Header.Get("Content-Type"))
	isJSON, isForm, isMulti := ct == "json", ct == "form", ct == "multipart"
	if ct == "other" && r.ContentLength < 0 {
		// A stream of a type we don't read. Waiting for it could hang the
		// request, because the app may answer before the client finishes.
		p.flag("unread_stream")
		return
	}

	orig := r.Body
	buf, err := io.ReadAll(io.LimitReader(orig, limit+1))
	rest := io.Reader(orig)
	if err != nil {
		p.Err = err
		rest = errReader{err}
	}
	r.Body = replayBody{io.MultiReader(bytes.NewReader(buf), rest), orig}

	cut := int64(len(buf)) > limit
	if cut {
		p.flag("oversize")
		buf = buf[:limit]
	}
	p.Prefix, p.Body = buf, buf
	if len(buf) == 0 {
		return
	}
	if isMulti && (len(reBoundaries.FindAllString(r.Header.Get("Content-Type"), 2)) != 1 && boundary != "" || loosestBoundary(r.Header.Get("Content-Type")) != boundary) {
		p.flag("bad_multipart")
	}
	if r.Header.Get("X-Up-Devcap-Post-Charset") != "" { // old versions of ASP.NET go by this
		p.flag("encoded_body")
	}
	p.formData = strings.HasPrefix(strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type"))), "multipart/form-data")
	if m := reCharset.FindStringSubmatch(r.Header.Get("Content-Type")); m != nil && !likeASCII(m[1]) {
		p.flag("encoded_body") // an attack may look like nothing we know
	}
	if enc := strings.ToLower(strings.Join(r.Header.Values("Content-Encoding"), ",")); enc != "" && enc != "identity" {
		plain, whole := unpack(enc, buf, limit)
		var loose, after []byte
		if whole && int64(len(plain)) <= limit {
			loose, after = loosely(enc, buf, limit)
		}
		if isForm || isMulti || ct == "" {
			defer p.asSent(buf, loose, boundary)
		}
		if len(bytes.Trim(after, "\x00 \r\n")) > 0 {
			p.flag("encoded_body")
		}
		switch {
		case plain == nil: // read it as it is, as an app does that ignores the header
			p.flag("encoded_body")
		case int64(len(plain)) > limit:
			p.flag("oversize")
			buf, cut = plain[:limit], true
		default:
			if !whole && !cut {
				p.flag("encoded_body")
			}
			buf, cut = plain, cut || !whole
		}
		p.Body = buf
	}
	switch {
	case isJSON:
		p.json(buf, cut)
	case isForm:
		if cut {
			// The last pair may be incomplete.
			if i := bytes.LastIndexByte(buf, '&'); i >= 0 {
				buf = buf[:i]
			}
		}
		p.pairs(string(buf), "form", "bad_form")
	case isMulti:
		p.multipart(buf, boundary, cut)
	default:
		t := bytes.TrimLeft(buf, " \t\r\n\ufeff")
		switch {
		case len(t) > 0 && (t[0] == '{' || t[0] == '['):
			// Some apps read JSON whatever it is called.
			p.flag("type_mismatch")
			p.json(t, cut)
		case ct == "" && len(t) > 0 && t[0] != '<':
			p.pairs(string(buf), "form", "bad_form") // the usual guess
		default:
			p.flag("unparsed_body")
		}
	}
}

// asSent looks for a form in a compressed body that hasn't been unpacked, which is
// what an app reads that ignores the Content-Encoding header. Someone may have
// put one there: in loose, which are the parts that aren't compressed, or made up
// of compressed data, in which hardly anything looks like it by chance.
func (p *Parsed) asSent(b, loose []byte, boundary string) {
	raw := &Parsed{}
	if boundary == "" {
		var text []string
		for kv := range strings.SplitSeq(string(b), "&") {
			k, v, _ := strings.Cut(kv, "=")
			n := readable(v) // compressed data may follow, which a comment sign hides from SQL
			if k != "" && readable(k) == len(k) && (n >= 12 || n == len(v) && n >= 8) {
				text = append(text, k+"="+v[:n])
			}
		}
		for kv := range strings.SplitSeq(string(loose), "&") {
			if k, v, ok := strings.Cut(kv, "="); ok && k != "" {
				text = append(text, k+"="+v[:readable(v)])
			}
		}
		raw.pairs(strings.Join(text, "&"), "form", "bad_form")
	} else if i := bytes.Index(b, []byte("--"+boundary)); i >= 0 {
		raw.multipart(b[i:], boundary, true)
	}
	for _, f := range raw.Fields {
		if slices.ContainsFunc(p.Fields, func(x Field) bool { // data that can't be compressed is stored as it is, in pieces
			return x == f || f.Loc == "file" && x.Loc == "file" && x.Name == f.Name && x.Value == f.Value
		}) {
			continue
		}
		p.flag("encoded_body")
		if !p.add(f) {
			return
		}
	}
}

// loosely finds what isn't compressed in a compressed body: the names and remarks
// in it, and what comes after it.
func loosely(enc string, b []byte, limit int64) (all, after []byte) {
	from := bytes.NewReader(b)
	in := bufio.NewReader(from)
	rest := func() []byte { return b[len(b)-from.Len()-in.Buffered():] }
	var z io.Reader
	switch enc {
	case "gzip", "x-gzip":
		gz, err := gzip.NewReader(in)
		for left := limit + 1; err == nil && left > 0; {
			gz.Multistream(false)
			for _, s := range []string{gz.Name, gz.Comment, string(gz.Extra)} {
				if s != "" {
					all = append(append(all, '&'), s...)
				}
			}
			n, bad := io.Copy(io.Discard, io.LimitReader(gz, left))
			if left -= n; bad != nil {
				return all, nil
			}
			after = rest()
			err = gz.Reset(in)
		}
		if n := bytes.IndexByte(after, '&'); n >= 0 {
			all = append(append(all, '&'), after...)
		}
		return all, after
	case "deflate":
		var err error
		if z, err = zlib.NewReader(in); err != nil {
			from.Reset(b)
			in.Reset(from)
			z = flate.NewReader(in)
		}
		if _, err := io.Copy(io.Discard, io.LimitReader(z, limit+1)); err != nil {
			return nil, nil
		}
		return rest(), rest()
	}
	return nil, nil
}

// readable is how much of the start of a text could have been typed.
func readable(s string) int {
	for i, r := range s {
		if _, n := utf8.DecodeRuneInString(s[i:]); (r == utf8.RuneError && n == 1) || (r < ' ' && r != '\t' && r != '\r' && r != '\n') {
			return i
		}
	}
	return len(s)
}

// unpack reads a compressed body as many apps do without being asked. It stops
// just after the limit, whatever the body would grow to. whole is false if the
// body is damaged or cut short.
func unpack(enc string, b []byte, limit int64) (out []byte, whole bool) {
	in := bufio.NewReader(bytes.NewReader(b))
	var z io.Reader
	switch enc {
	case "gzip", "x-gzip":
		gz, err := gzip.NewReader(in)
		if err != nil {
			return nil, false
		}
		// There may be several in a row, and most apps don't mind what comes
		// after the last one.
		for {
			gz.Multistream(false)
			part, err := io.ReadAll(io.LimitReader(gz, limit+1-int64(len(out))))
			out = append(out, part...)
			if err != nil || int64(len(out)) > limit {
				return out, false
			}
			if gz.Reset(in) != nil {
				return append([]byte{}, out...), true
			}
		}
	case "deflate":
		var err error
		if z, err = zlib.NewReader(in); err != nil { // some leave out the wrapping
			z = flate.NewReader(bytes.NewReader(b))
		}
	default:
		return nil, false
	}
	out, err := io.ReadAll(io.LimitReader(z, limit+1))
	if len(out) == 0 && err != nil {
		return nil, false
	}
	return out, err == nil
}

var (
	reBoundary   = regexp.MustCompile(`(?i)boundary="?([^";,\s]{1,200})`)
	reBoundaries = regexp.MustCompile(`(?i)boundary[*0-9]*\s*=`) // some apps take the last one, wherever it is
	reCharset    = regexp.MustCompile(`(?i)[;,\s]charset[*0-9]*\s*=\s*["']?(?:[\w-]*'[\w-]*')?([^"';,\s]+)`)
	// Character sets in which the signs that attacks need are the same bytes.
	reLikeASCII = regexp.MustCompile(`^(utf-?8(-sig)?|(us-)?ascii|ansi-x3\.4-19\d\d|(iso-?8859-?|latin-?)\d{1,2}|(windows|cp|ms|ibm)-?(437|720|737|775|85[0-8]|86[0-69]|874|932|936|943|949|950|125[0-8])|(cs)?(windows|cp|ms)-?31j|gb-?2312(-80)?|gbk|gb-?18030|koi8-(r|u|ru)|euc-(jp|kr|cn|tw)|shift-?jis|sjis|big5(-hkscs)?|ks-?c-?5601(-1987)?|tis-?620|mac-?(roman|cyrillic)|macintosh|unicode-1-1-utf-8)$`)
	reFolded    = regexp.MustCompile(`(?i)content-[a-z-]+\s*:`)
	reNamed     = regexp.MustCompile(`(?i)name[*0-9]*\s*=`)
	reInFile    = regexp.MustCompile(`(?i)[;"']\s*name\s*=`)
	reNames     = regexp.MustCompile(`(?i)(?:^|[;,\s])(name|filename)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^;\s]*))`)
)

// likeASCII reports whether the signs that attacks need are the same bytes in a
// character set.
func likeASCII(name string) bool {
	return reLikeASCII.MatchString(strings.TrimPrefix(strings.ReplaceAll(strings.ToLower(name), "_", "-"), "x-"))
}

// loosestBoundary reads the boundary the way PHP does: whatever comes after the
// first "boundary" and the next equals sign.
func loosestBoundary(h string) string {
	i := strings.Index(strings.ToLower(h), "boundary")
	if i < 0 {
		return ""
	}
	_, v, _ := strings.Cut(h[i:], "=")
	if strings.HasPrefix(v, `"`) {
		v, _, _ = strings.Cut(v[1:], `"`)
		return v
	}
	if i := strings.IndexAny(v, ",;"); i >= 0 {
		v = v[:i]
	}
	return strings.TrimRight(v, " \t")
}

// param is one part of a header: name="id".
type param struct {
	key, value, raw string
	direct          bool // no space before the equals sign
}

// params splits a header at the semicolons that aren't within quotes. In those,
// only \" stands for something else: browsers write C:\files\a.txt as it is.
func params(line string) (out []param) {
	for line != "" {
		end, quoted := len(line), false
		for i := 0; i < len(line); i++ {
			if c := line[i]; c == '"' && (i == 0 || !quoted || line[i-1] != '\\') {
				quoted = !quoted
			} else if c == ';' && !quoted {
				end = i
				break
			}
		}
		raw := line[:end]
		line = strings.TrimPrefix(line[end:], ";")
		key, v, ok := strings.Cut(raw, "=")
		x := param{key: strings.ToLower(strings.TrimSpace(key)), raw: raw, direct: ok && key == strings.TrimRight(key, " \t")}
		if v = strings.TrimSpace(v); strings.HasPrefix(v, `"`) {
			v = v[1:]
			for i := 0; i <= len(v); i++ {
				if i == len(v) || v[i] == '"' && (i == 0 || v[i-1] != '\\') {
					v = v[:i]
					break
				}
			}
			v = strings.ReplaceAll(v, `\"`, `"`)
		}
		x.value = v
		out = append(out, x)
	}
	return out
}

// disposition reads the name and the file name in the header of a part. clear is
// false if apps could differ in the name, or in whether it is a file: each looks
// for them in its own way, and some find them within quotes or in another word.
// field is true if some take the content for the value of a field: not all know
// filename*, or a space before the equals sign.
func disposition(h http.Header) (name, file string, isFile, field, clear bool) {
	lines := h.Values("Content-Disposition")
	line := strings.Join(lines, "; ")
	clear = len(lines) == 1
	plain, seen := false, map[string]bool{}
	for i, x := range params(line) {
		if i == 0 && x.value == "" {
			continue // form-data
		}
		clear = clear && !seen[x.key]
		seen[x.key] = x.key == "name" || x.key == "filename" || x.key == "filename*"
		switch x.key {
		case "name":
			var more bool
			if name = x.value; !strings.Contains(x.raw, `"`) {
				name, _, more = strings.Cut(strings.ReplaceAll(name, "\t", " "), " ") // where some apps stop reading
			}
			clear = clear && !more
		case "filename":
			file, isFile = x.value, true
			plain = x.direct
			clear = clear && !reInFile.MatchString(x.raw)
		case "filename*":
			if isFile = true; file == "" {
				_, v, _ := strings.Cut(x.value, "''")
				if file, _ = url.PathUnescape(v); file == "" {
					file = v
				}
			}
			clear = clear && !reInFile.MatchString(x.raw)
		default:
			clear = clear && !reNamed.MatchString(x.raw)
		}
	}
	if strings.HasPrefix(name, "=?") { // some write names with accents like this, and some apps read it
		plainName, err := new(mime.WordDecoder).DecodeHeader(name)
		name, clear = plainName, clear && err == nil
	}
	if name == "" || strings.ContainsAny(name, `\"`) || name[0] == '\'' || strings.Contains(name, "=?") {
		clear = false
	}
	if _, all, err := mime.ParseMediaType(line); err == nil {
		if _, ok := all["filename"]; ok != isFile || all["name"] != name && !strings.HasPrefix(all["name"], "=?") {
			clear = false
		}
	}
	if !clear { // as loosely as the loosest app: the last one counts
		for _, m := range reNames.FindAllStringSubmatch(line, 8) {
			if v := m[2] + m[3] + m[4]; strings.EqualFold(m[1], "name") {
				name = v
			}
		}
	}
	return name, file, isFile, !clear || !plain || file == "" || !rePlainFile.MatchString(line), clear
}

// rePlainFile is what browsers and most programs send for a file, which every app
// reads the same way. To PHP a single quote opens a text as well, so one of those
// can only come after everything else.
var rePlainFile = regexp.MustCompile(`^\s*[Ff]orm-[Dd]ata(\s*;\s*((name|filename|size)=("([^"\\]|\\[^"])*"|[\w!#$%&*+.^|~-]+)|filename\*=[^\s;"',\\]*'[^\s;"',\\]*'[^\s;"',\\]+))+(\s*;\s*filename\*=[^\s;",\\]+)?\s*;?\s*$`)

// bodyType reads a Content-Type header as generously as most apps do. Rejecting
// an odd one here would only hide the body from the checks.
func bodyType(h string) (kind, boundary string) {
	name := strings.ToLower(strings.TrimSpace(h))
	if i := strings.IndexAny(name, ";, \t"); i >= 0 {
		name = name[:i]
	}
	switch {
	case name == "":
		return "", ""
	case strings.Contains(name, "json"):
		return "json", ""
	case strings.Contains(name, "form-urlencoded"):
		return "form", ""
	case strings.HasPrefix(name, "multipart/"):
		if _, params, err := mime.ParseMediaType(h); err == nil {
			return "multipart", params["boundary"]
		}
		if m := reBoundary.FindStringSubmatch(h); m != nil {
			boundary = m[1]
		}
		return "multipart", boundary
	}
	return "other", ""
}

type errReader struct{ err error }

func (e errReader) Read([]byte) (int, error) { return 0, e.err }

type level struct {
	name   string // path to this container
	loose  string
	object bool
	keys   map[string]bool
	key    string // pending key, when object
	hasKey bool
}

// json walks the document token by token. Objects inside arrays share a name,
// so items[0].qty and items[1].qty are both items[].qty.
func (p *Parsed) json(b []byte, cut bool) {
	if !cut && !utf8.Valid(b) {
		p.flag("bad_utf8")
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var stack []*level
	bad := func() {
		if !cut {
			p.flag("bad_json")
		}
	}
	short := func(s string) string {
		if len(s) > maxPath {
			return "{deep}"
		}
		return s
	}
	childName := func() string {
		if len(stack) == 0 {
			return ""
		}
		top := stack[len(stack)-1]
		if !top.object {
			return short(top.name + "[]")
		}
		if top.name == "" {
			return p.named(top.key)
		}
		return short(top.name + "." + p.named(top.key))
	}
	childLoose := func() string {
		if len(stack) == 0 {
			return ""
		}
		top := stack[len(stack)-1]
		if !top.object {
			return top.loose
		}
		return strings.Trim(short(top.loose+"."+Loosen(top.key)), ".")
	}
	done := false
	for n := 0; ; n++ {
		if n > maxTokens {
			p.flag("too_many_fields")
			return
		}
		tok, err := dec.Token()
		if err != nil {
			if !errors.Is(err, io.EOF) || !done {
				bad()
			}
			return
		}
		if done {
			bad() // a second document after the first
			return
		}
		var top *level
		if len(stack) > 0 {
			top = stack[len(stack)-1]
		}
		if d, ok := tok.(json.Delim); ok && (d == '}' || d == ']') {
			stack = stack[:len(stack)-1]
			done = len(stack) == 0
			continue
		}
		if top != nil && top.object && !top.hasKey {
			top.key, _ = tok.(string)
			top.hasKey = true
			if top.keys[top.key] {
				p.flag("dup_json_key")
			}
			top.keys[top.key] = true
			continue
		}
		name, loose := childName(), childLoose()
		if top != nil {
			top.hasKey = false
		}
		var val string
		switch v := tok.(type) {
		case json.Delim:
			if len(stack) >= maxDepth {
				p.flag("bad_json")
				return
			}
			stack = append(stack, &level{name: name, loose: loose, object: v == '{', keys: map[string]bool{}})
			continue
		case string:
			val = v
			p.checkText(v)
		case json.Number:
			val = v.String()
		case bool:
			val = strconv.FormatBool(v)
		}
		done = len(stack) == 0
		if !p.add(Field{Loc: "json", Name: name, Value: val, Loose: loose}) {
			return
		}
	}
}

func (p *Parsed) multipart(b []byte, boundary string, cut bool) {
	bad := func() {
		if !cut {
			p.flag("bad_multipart")
		}
	}
	if boundary == "" {
		p.flag("bad_multipart")
		return
	}
	if !bytes.Contains(b, []byte("--"+boundary+"--")) {
		bad() // no end; some apps read it anyway
	}
	if p.formData { // some apps take another boundary, and find parts where this one has none
		first, last := bytes.Index(b, []byte("--"+boundary)), bytes.LastIndex(b, []byte("--"+boundary+"--"))
		if first > 0 && bytes.Contains(append([]byte("\n"), b[:first]...), []byte("\n--")) || last >= 0 && bytes.Contains(b[last+len(boundary)+4:], []byte("\n--")) {
			bad()
		}
	}
	mr := multipart.NewReader(bytes.NewReader(b), boundary)
	seen := map[string]bool{}
	for n := 0; ; n++ {
		part, err := mr.NextRawPart()
		if errors.Is(err, io.EOF) {
			if bytes.Count(b, []byte("--"+boundary)) != n+1 {
				bad() // some apps see more parts than these
			}
			return
		}
		if err != nil {
			bad()
			return
		}
		key, file, isFile, field, clear := disposition(http.Header(part.Header))
		if !clear && (p.formData || key != "") { // parts of other kinds need no name
			p.flag("bad_multipart")
		}
		for name, all := range part.Header { // some apps take the last of several, or a line that belongs to the one before
			if strings.HasPrefix(name, "Content-") && len(all) > 1 || slices.ContainsFunc(all, reFolded.MatchString) {
				p.flag("bad_multipart")
			}
		}
		if enc := strings.ToLower(strings.TrimSpace(part.Header.Get("Content-Transfer-Encoding"))); enc != "" && enc != "binary" && enc != "8bit" && enc != "7bit" {
			p.flag("encoded_body") // some apps decode it
		}
		if m := reCharset.FindStringSubmatch(part.Header.Get("Content-Type")); m != nil && (field || !isFile) && !likeASCII(m[1]) {
			p.flag("encoded_body")
		}
		if key != "" && seen[key] && !strings.HasSuffix(key, "[]") {
			p.flag("dup_param")
		}
		seen[key] = true
		if isFile {
			var start []byte
			if field {
				start, _ = io.ReadAll(part)
			}
			n, err := io.Copy(io.Discard, part)
			ct, _, _ := mime.ParseMediaType(part.Header.Get("Content-Type"))
			if !p.add(Field{Loc: "file", Name: p.named(key), Value: ct, Size: int64(len(start)) + n}) ||
				!p.add(Field{Loc: "filename", Name: p.named(key), Value: file, Loose: Loosen(key), Bare: part.Header.Get("Content-Type") == ""}) ||
				len(start) > 0 && !p.add(Field{Loc: "form", Name: p.named(key), Value: string(start), Loose: Loosen(key)}) {
				return
			}
			p.checkText(file)
			if file != "" && path.Base(file) != file {
				p.flag("path_in_filename")
			}
			if err != nil {
				bad()
				return
			}
			continue
		}
		val, err := io.ReadAll(part)
		p.checkText(string(val))
		if !p.add(Field{Loc: "form", Name: p.named(key), Value: string(val), Loose: Loosen(key)}) {
			return
		}
		if err != nil {
			bad()
			return
		}
	}
}
