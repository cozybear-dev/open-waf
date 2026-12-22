package sim

import (
	"maps"
	"net/http"
	"slices"
	"strings"
	"sync"

	"openwaf/internal/backstop"
	"openwaf/internal/proxy"
	"openwaf/internal/request"
)

// Remember makes the attack rules remember their verdicts, which saves most of
// the time in a simulation.
func (w *World) Remember() {
	w.Proxy.WrapRules(func(c proxy.Checker) proxy.Checker { return remember(c) })
}

func remember(c proxy.Checker) *remembering {
	return &remembering{Checker: c, seen: map[string]backstop.Result{}, judged: map[string][]backstop.Result{}}
}

// remembering keeps the verdicts of the attack rules. They only depend on the
// request, and a replay sends each of those many times. Whatever differs by
// visitor is left out of the comparison: the browser, its languages, and
// openwaf's own cookies, none of which the rules object to.
type remembering struct {
	proxy.Checker
	mu   sync.Mutex
	seen map[string]backstop.Result

	judged map[string][]backstop.Result
}

func (m *remembering) Check(r *http.Request, in *request.Parsed, addr string, skip func(int) bool) backstop.Result {
	var b strings.Builder
	b.WriteString(r.Method + " " + r.URL.String())
	for _, k := range slices.Sorted(maps.Keys(r.Header)) {
		if k != "User-Agent" && k != "Accept-Language" && k != "Cookie" {
			b.WriteString("\n" + k + ": " + strings.Join(r.Header[k], ", "))
		}
	}
	for _, f := range in.Fields {
		b.WriteString("\n" + f.Loc + ":" + f.Name + "=" + f.Value)
	}
	b.WriteString("\n" + strings.Join(in.Ambiguities, ",") + "\n")
	b.Write(in.Prefix)
	key := b.String()
	m.mu.Lock()
	res, ok := m.seen[key]
	m.mu.Unlock()
	if ok && !slices.ContainsFunc(res.Rules, skip) {
		return res
	}
	skipped := false
	res = m.Checker.Check(r, in, addr, func(id int) bool {
		no := skip(id)
		skipped = skipped || no
		return no
	})
	if !skipped {
		m.mu.Lock()
		m.seen[key] = res
		m.mu.Unlock()
	}
	return res
}

func (m *remembering) Judge(values []string, skip func(int) bool) []backstop.Result {
	key := "\x00" + strings.Join(values, "\x00")
	m.mu.Lock()
	res, ok := m.judged[key]
	m.mu.Unlock()
	if ok && !slices.ContainsFunc(res, func(r backstop.Result) bool { return slices.ContainsFunc(r.Rules, skip) }) {
		return res
	}
	skipped := false
	res = m.Checker.Judge(values, func(id int) bool {
		no := skip(id)
		skipped = skipped || no
		return no
	})
	if !skipped {
		m.mu.Lock()
		m.judged[key] = res
		m.mu.Unlock()
	}
	return res
}
