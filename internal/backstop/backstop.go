// Package backstop runs the OWASP rules as a second opinion. It reports what
// matched and never blocks anything itself.
package backstop

import (
	"bytes"
	"encoding/xml"
	"io"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/corazawaf/coraza-coreruleset/v4"
	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/types"

	"openwaf/internal/clients"
	"openwaf/internal/features"
	"openwaf/internal/request"
)

// Only the rule groups that look for attacks. The others judge protocol
// details, such as whether PUT is allowed, which the baseline does better.
const directives = `
Include @coraza.conf-recommended
Include @crs-setup.conf.example
Include @owasp_crs/REQUEST-901-INITIALIZATION.conf
Include @owasp_crs/REQUEST-921-PROTOCOL-ATTACK.conf
Include @owasp_crs/REQUEST-930-APPLICATION-ATTACK-LFI.conf
Include @owasp_crs/REQUEST-931-APPLICATION-ATTACK-RFI.conf
Include @owasp_crs/REQUEST-932-APPLICATION-ATTACK-RCE.conf
Include @owasp_crs/REQUEST-933-APPLICATION-ATTACK-PHP.conf
Include @owasp_crs/REQUEST-934-APPLICATION-ATTACK-GENERIC.conf
Include @owasp_crs/REQUEST-941-APPLICATION-ATTACK-XSS.conf
Include @owasp_crs/REQUEST-942-APPLICATION-ATTACK-SQLI.conf
Include @owasp_crs/REQUEST-943-APPLICATION-ATTACK-SESSION-FIXATION.conf
Include @owasp_crs/REQUEST-944-APPLICATION-ATTACK-JAVA.conf
SecRuleEngine DetectionOnly
SecResponseBodyAccess Off
SecAuditEngine Off
`

const (
	firstRule = 921000
	lastRule  = 944999

	// The rules take about 5 ms per KB, so how much they see is capped.
	fieldBudget  = 4 << 10 // all fields together
	headerBudget = 1 << 10 // all headers and cookies together
	wholeValue   = 1 << 10 // values up to this long are checked whole
	edge         = 192     // checked at each end of a longer value
	around       = 48      // checked on each side of a risky character
	maxValues    = 64
)

type Backstop struct{ waf coraza.WAF }

type Result struct {
	Rules   []int
	Points  int  // 5 for a critical match, less for others, as OWASP scores them
	Partial bool // some of the request was too long to check in full
}

func New() (*Backstop, error) {
	w, err := coraza.NewWAF(coraza.NewWAFConfig().WithRootFS(coreruleset.FS).WithDirectives(directives))
	if err != nil {
		return nil, err
	}
	return &Backstop{w}, nil
}

// Check runs the rules over the parts of a request that could hold an attack.
// It hands them values already split up by request.Parse, so the rules and the
// baseline always read a request the same way. Rules for which skip returns
// true are left out; skip may be nil.
func (b *Backstop) Check(r *http.Request, in *request.Parsed, addr string, skip func(rule int) bool) Result {
	tx := b.waf.NewTransaction()
	defer tx.Close()
	var res Result
	tx.ProcessConnection(addr, 0, "", 0)

	fields := budget{left: fieldBudget}
	uri := r.URL.EscapedPath()
	if len(uri) > wholeValue {
		uri, res.Partial = uri[:wholeValue], true
	}
	tx.ProcessURI(uri, r.Method, "HTTP/1.1")

	headers := budget{left: headerBudget}
	for _, k := range slices.Sorted(maps.Keys(r.Header)) {
		if k == "Authorization" || k == "Content-Type" || k == "Content-Length" {
			continue
		}
		for _, v := range r.Header[k] {
			if k == "Cookie" {
				v = riskyCookies(v)
			}
			if v = headers.take(v); v != "" {
				tx.AddRequestHeader(k, v)
			}
		}
	}
	tx.ProcessRequestHeaders()

	// Risky values first, so padding can't use up the budget before them.
	for _, wanted := range []bool{true, false} {
		add := func(loc, name, v string) {
			kind, _, risky := features.Classify(v)
			if risky != wanted || simple[kind] {
				return
			}
			if v = fields.take(v); v == "" {
				return
			}
			if len(name) > 32 { // odd names are checked as values, below
				name = "field"
			}
			fields.left -= len(name)
			if loc == "query" {
				tx.AddGetRequestArgument(name, v)
			} else {
				tx.AddPostRequestArgument(name, v)
			}
		}
		split := false
		for _, f := range in.Fields {
			switch f.Loc {
			case "file":
				split = true
				continue
			case "json", "form", "filename":
				split = true
			}
			add(f.Loc, f.Name, f.Value)
		}
		for _, n := range in.OddNames {
			add("name", "name", n)
		}
		if broken := slices.Contains(in.Ambiguities, "bad_json"); (!split || broken) && len(in.Prefix) > 0 && textual(in.Prefix) {
			body := string(in.Prefix)
			if strings.Contains(r.Header.Get("Content-Type"), "xml") {
				body = xmlText(in.Prefix)
			}
			add("body", "body", body)
		}
	}
	tx.ProcessRequestBody()
	res.Partial = res.Partial || fields.cut || headers.cut

	for _, m := range tx.MatchedRules() {
		id := m.Rule().ID()
		if id < firstRule || id > lastRule || m.Message() == "" || (skip != nil && skip(id)) {
			continue
		}
		res.Rules = append(res.Rules, id)
		res.Points += Points(m.Rule().Severity())
	}
	return res
}

// Judge runs the rules over loose values and answers for each of them. The values
// are looked at whole, so the caller decides how much that is.
func (b *Backstop) Judge(values []string, skip func(rule int) bool) []Result {
	out := make([]Result, len(values))
	tx := b.waf.NewTransaction()
	defer tx.Close()
	tx.ProcessConnection("192.0.2.1", 0, "", 0)
	tx.ProcessURI("/", "POST", "HTTP/1.1")
	tx.ProcessRequestHeaders()
	for i, v := range values {
		tx.AddPostRequestArgument("v"+strconv.Itoa(i), v)
	}
	tx.ProcessRequestBody()
	for _, m := range tx.MatchedRules() {
		id := m.Rule().ID()
		if id < firstRule || id > lastRule || m.Message() == "" || (skip != nil && skip(id)) {
			continue
		}
		for _, d := range m.MatchedDatas() {
			n, err := strconv.Atoi(strings.TrimPrefix(strings.ToLower(d.Key()), "v"))
			if err != nil || n < 0 || n >= len(out) || slices.Contains(out[n].Rules, id) {
				continue
			}
			out[n].Rules = append(out[n].Rules, id)
			out[n].Points += Points(m.Rule().Severity())
		}
	}
	return out
}

// simple types can't hold an attack.
var simple = map[features.Type]bool{
	features.Empty: true, features.Bool: true, features.Int: true, features.Decimal: true, features.UUID: true,
	features.Date: true, features.Token: true, features.Word: true,
}

func textual(b []byte) bool {
	head := b[:min(len(b), 512)]
	for i, c := range head {
		if c == 0 || (c >= 0x80 && !utf8.FullRune(head[i:]) && len(b) == len(head)) {
			return false
		}
	}
	return utf8.Valid(head) || len(b) > len(head) && utf8.Valid(head[:len(head)-utf8.UTFMax])
}

// xmlText returns the text and attributes of a document, since to the rules any
// tag looks like script injection. A document that doesn't parse is returned
// from the point where it breaks.
func xmlText(b []byte) string {
	d := xml.NewDecoder(bytes.NewReader(b))
	d.Strict = false
	var out []string
	for {
		at := d.InputOffset()
		tok, err := d.RawToken()
		if err != nil {
			if err != io.EOF {
				out = append(out, string(b[at:]))
			}
			return strings.Join(out, "\n")
		}
		switch t := tok.(type) {
		case xml.CharData:
			if s := strings.TrimSpace(string(t)); s != "" {
				out = append(out, s)
			}
		case xml.StartElement:
			for _, a := range t.Attr {
				if a.Name.Space != "xmlns" && a.Name.Local != "xmlns" {
					out = append(out, a.Value)
				}
			}
		case xml.Directive:
			out = append(out, "<!"+string(t)+">")
		}
	}
}

type budget struct {
	left, values int
	cut          bool
}

// take returns as much of v as is worth checking and fits.
func (b *budget) take(v string) string {
	if v == "" {
		return ""
	}
	if b.left <= 0 || b.values >= maxValues {
		b.cut = true
		return ""
	}
	if len(v) > wholeValue || len(v) > b.left {
		b.cut = true
		v = sample(v, min(b.left, wholeValue*2))
	}
	b.values++
	b.left -= len(v)
	return v
}

// sample keeps both ends of a long value and the surroundings of its risky
// characters, up to max bytes.
func sample(v string, max int) string {
	if len(v) <= max {
		max = len(v)
	}
	if max <= 2*edge {
		return v[:max]
	}
	var out strings.Builder
	out.WriteString(v[:edge])
	room := max - 2*edge
	end := edge // everything before this is dealt with
	for i := edge; i < len(v)-edge && room > 0; i++ {
		if !features.RiskyByte(v[i]) || i < end {
			continue
		}
		from, to := i-around, i+around
		if from < end {
			from = end
		} else {
			out.WriteByte(' ')
		}
		to = min(to, len(v)-edge, from+room)
		out.WriteString(v[from:to])
		room -= to - from
		end = to
	}
	out.WriteByte(' ')
	out.WriteString(v[len(v)-edge:])
	return out.String()
}

// riskyCookies drops our own cookie and those too plain to hold an attack.
func riskyCookies(h string) string {
	var keep []string
	for part := range strings.SplitSeq(h, ";") {
		k, v, _ := strings.Cut(strings.TrimSpace(part), "=")
		if kind, _, _ := features.Classify(v); k == clients.CookieName || simple[kind] {
			continue
		}
		keep = append(keep, k+"="+v)
	}
	return strings.Join(keep, "; ")
}

func Points(s types.RuleSeverity) int {
	switch s {
	case types.RuleSeverityEmergency, types.RuleSeverityAlert, types.RuleSeverityCritical:
		return 5
	case types.RuleSeverityError:
		return 4
	case types.RuleSeverityWarning:
		return 3
	}
	return 2
}

// StripCookies removes the named cookies from a Cookie header value.
func StripCookies(header string, names ...string) string {
	var keep []string
next:
	for part := range strings.SplitSeq(header, ";") {
		part = strings.TrimSpace(part)
		k, _, _ := strings.Cut(part, "=")
		for _, n := range names {
			if k == n {
				continue next
			}
		}
		if part != "" {
			keep = append(keep, part)
		}
	}
	return strings.Join(keep, "; ")
}
