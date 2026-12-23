// Package proxy sits in front of an app and decides, request by request, what
// gets through. Nothing here waits on a network, a database or an AI.
package proxy

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"openwaf/internal/backstop"
	"openwaf/internal/breaker"
	"openwaf/internal/clients"
	"openwaf/internal/config"
	"openwaf/internal/control"
	"openwaf/internal/decoy"
	"openwaf/internal/events"
	"openwaf/internal/features"
	"openwaf/internal/limits"
	"openwaf/internal/policy"
	"openwaf/internal/request"
)

const (
	maxClients    = 200_000
	backstopCap   = 3  // the furthest stage the backstop alone can cause
	backstopLimit = 10 // the most one request can add
	cookieAge     = 180 * 24 * time.Hour
	releaseTime   = 48 * time.Hour // how long a new version of the app gets to settle in; learning takes over a day
)

// Checker judges a request by known attacks.
type Checker interface {
	Check(r *http.Request, in *request.Parsed, addr string, skip func(rule int) bool) backstop.Result
	Judge(values []string, skip func(rule int) bool) []backstop.Result // for each of them
}

type Proxy struct {
	cfg      *config.Config
	now      func() time.Time
	ids      *clients.Identifier
	tracker  *clients.Tracker
	features *features.Extractor
	traps    *decoy.Traps
	logins   *limits.Logins
	items    *limits.Items
	crawlers crawlers
	hosts    hosts
	partners partners
	pages    pages
	there    pages // that the app has
	asking   pages // addresses that want Basic authentication
	given    given
	policy   *policy.Store
	decoys   *decoy.Set
	breaker  *breaker.Breaker
	backstop Checker
	events   *events.Writer
	forward  *httputil.ReverseProxy

	policyMark fileMark // the policy file as last read
	quietUntil atomic.Int64

	aside   chan struct{} // slots for backstop checks nobody is waiting for
	pending atomic.Int64  // work to finish before saving
	turns   turns

	inspecting atomic.Int64 // bytes of bodies held in memory
	holdMu     sync.Mutex
	holding    map[string]int64 // the same by address
	bodyIdle   time.Duration
	saveEvery  time.Duration

	dns      decoy.Resolver
	lookups  chan struct{}
	gateway  netip.Addr
	gateOnce sync.Once
}

// The attack rules never change while running and take a while to compile.
var attackRules = sync.OnceValues(backstop.New)

func New(cfg *config.Config, now func() time.Time) (*Proxy, error) {
	keys, err := events.LoadKeys(cfg.DataDir)
	if err != nil {
		return nil, fmt.Errorf("data directory: %w", err)
	}
	for _, d := range []string{"policy", "control"} {
		if err := os.MkdirAll(filepath.Join(cfg.DataDir, d), 0o700); err != nil {
			return nil, err
		}
	}
	p := &Proxy{
		cfg: cfg, now: now,
		ids:       clients.NewIdentifier(keys.Cookie, cfg.ProxyPrefixes(), cfg.IdentityHeader),
		tracker:   clients.NewTracker(maxClients),
		logins:    limits.NewLogins(),
		items:     limits.NewItems(),
		features:  features.New(keys.Hash),
		traps:     decoy.NewTraps(keys.Traps),
		aside:     make(chan struct{}, max(1, runtime.GOMAXPROCS(0)/2)), // leave cores free for forwarding
		bodyIdle:  20 * time.Second,
		holding:   map[string]int64{},
		saveEvery: time.Minute,
		dns:       net.DefaultResolver,
		lookups:   make(chan struct{}, 4),
		gateway:   containerGateway(),
		policy:    policy.NewStore(filepath.Join(cfg.DataDir, "policy", "current.json")),
	}
	if p.breaker, err = breaker.Load(BreakerPath(cfg)); err != nil {
		slog.Error("the state of paused rules is unreadable, starting without it", "error", err)
	}
	if err := p.tracker.Load(p.statePath()); err != nil {
		slog.Error("client history is unreadable, starting without it", "error", err)
	}
	if err := p.logins.Load(p.loginsPath()); err != nil {
		slog.Error("what is normal for sign-ins is unreadable, starting without it", "error", err)
	}
	if err := p.watched(); err != nil {
		return nil, err
	}
	p.policyMark = modified(p.policyPath()) // before reading, so no change is missed
	if err := p.policy.Reload(); err != nil {
		slog.Error("policy rejected, using the built-in one", "error", err)
	}
	transport := &http.Transport{
		DialContext:           (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		MaxIdleConns:          1024,
		MaxIdleConnsPerHost:   256,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: time.Second,
		DisableCompression:    true, // pass bodies on as they are
		ForceAttemptHTTP2:     true,
	}
	p.decoys = decoy.New(cfg.UpstreamURL(), transport)
	p.decoys.Own = p.traps.Folder()
	p.decoys.Probe(unprobed, p.baits()) // learn the list; the app is asked later
	if off, _ := os.ReadFile(p.cookieOffPath()); !cfg.Honeytokens.Cookie || string(off) == p.policy.Current().DecoyCookie {
		p.decoys.DisableCookie()
	}
	p.backstop = noRules{}
	if cfg.Backstop.Mode != "off" {
		bs, err := attackRules()
		if err != nil {
			return nil, fmt.Errorf("backstop rules: %w", err)
		}
		p.backstop = bs
	}
	if p.events, err = events.NewWriter(filepath.Join(cfg.DataDir, "events"), now, cfg.EventsMaxMB<<20); err != nil {
		return nil, err
	}
	p.forward = &httputil.ReverseProxy{
		Transport:      transport,
		Rewrite:        p.rewrite,
		ModifyResponse: p.respond,
		BufferPool:     &buffers{},
		ErrorHandler:   p.failed,
		ErrorLog:       slog.NewLogLogger(slog.Default().Handler(), slog.LevelWarn),
	}
	return p, nil
}

// buffers are used again for the next answer.
type buffers struct{ sync.Pool }

func (b *buffers) Get() []byte {
	if x, ok := b.Pool.Get().(*[]byte); ok {
		return *x
	}
	return make([]byte, 32<<10)
}

func (b *buffers) Put(x []byte) { b.Pool.Put(&x) }

// watched remembers that openwaf was only watching. Once it starts to protect,
// nobody should be blocked for what they did unhindered before.
func (p *Proxy) watched() error {
	mark := filepath.Join(p.cfg.DataDir, "watched")
	if p.cfg.Watching() {
		return os.WriteFile(mark, nil, 0o600)
	}
	if _, err := os.Stat(mark); err != nil {
		return nil
	}
	p.tracker.Pardon()
	if err := p.tracker.Save(p.statePath(), p.now()); err != nil {
		return err
	}
	slog.Info("from watching to protecting: everyone starts with a clean slate")
	return os.Remove(mark)
}

// BreakerPath is where the proxy tells the tuner about paused rules.
func BreakerPath(cfg *config.Config) string { return filepath.Join(cfg.DataDir, "breaker.json") }

// WrapRules puts something around the attack rules. The test lab uses it to
// remember their verdicts, since it sends the same requests many times.
func (p *Proxy) WrapRules(wrap func(Checker) Checker) { p.backstop = wrap(p.backstop) }

// noRules stands in for the backstop when it is switched off.
type noRules struct{}

func (noRules) Check(*http.Request, *request.Parsed, string, func(int) bool) backstop.Result {
	return backstop.Result{}
}

func (noRules) Judge(values []string, _ func(int) bool) []backstop.Result {
	return make([]backstop.Result, len(values))
}

func (p *Proxy) statePath() string     { return filepath.Join(p.cfg.DataDir, "clients.json") }
func (p *Proxy) loginsPath() string    { return filepath.Join(p.cfg.DataDir, "logins.json") }
func (p *Proxy) cookieOffPath() string { return filepath.Join(p.cfg.DataDir, "decoy-cookie-off") }
func (p *Proxy) policyPath() string    { return filepath.Join(p.cfg.DataDir, "policy", "current.json") }

// call is one request on its way through.
type call struct {
	now      time.Time
	began    time.Time
	id       clients.Identity
	pol      *policy.Policy
	ev       events.Event
	recorded bool
	late     chan verdict // the backstop's answer, if it is still working
	reserved int64        // bytes claimed for inspecting the body
	bait     string       // the bait path asked for; the app's answer decides if it counts
	trap     string       // the planted link followed
	hasDecoy bool         // came with a cookie of the decoy's name
	trusted  bool         // from a trusted source
	opening  *opening     // what the visitor asks to see
	signIns  []signIn     // attempts to sign in that the app has yet to judge
	places   []lead       // addresses in what they sent
	at       string       // the page they ask for, however it is written
	known    bool         // the policy has rules for that page
	longtime bool         // their cookie is an old one, so they count alone
	watched  bool         // would have been refused, and only passes because we are watching
	values   []policy.Value
	others   []policy.Place
}

// unprobed is a finished context, so nothing is sent.
var unprobed = func() context.Context { ctx, stop := context.WithCancel(context.Background()); stop(); return ctx }()

// verdict is what the backstop made of a request.
type verdict struct {
	res     backstop.Result
	charged bool
	failed  bool
}

type callKey struct{}

// refusal is an answer given instead of the app's.
type refusal struct {
	action string
	status int
	until  time.Time
}

func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	c := &call{now: p.now(), began: time.Now()}
	defer p.release(c)
	defer func() { // unless the app's answer has said more
		if r.Context().Err() != nil {
			p.judged(c, limits.Unsure) // they didn't wait for it
		}
		p.judged(c, limits.Unknown)
	}()
	body := pace(w, r, p.bodyIdle)
	no, err := p.safely(c, r)
	body.lift()
	if err != nil {
		slog.Error("check failed", "error", err, "ref", c.ev.Ref, "on_error", p.cfg.OnError)
		c.ev.Reasons = append(c.ev.Reasons, "internal-error")
		no = nil
		if p.cfg.OnError == "closed" {
			no = &refusal{action: "error", status: http.StatusServiceUnavailable}
		}
	}
	if no != nil {
		// The log says the same in watch mode, so that openwaf learns the same
		// and shows exactly what protecting would do.
		c.watched = p.cfg.Watching() && no.action != "timeout" // there is no whole request to pass on
		c.ev.Watched = c.watched
		p.record(c, no.action, no.status)
		if !c.watched {
			if no.action == "limit" && c.id.Kind == "addr" && strings.Contains(r.Header.Get("Accept"), "text/html") {
				p.greet(w.Header(), r, c, false) // so that they can be told apart from now on
			}
			refuse(w, r, c, no)
			return
		}
		c.bait = ""
	}
	p.forward.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), callKey{}, c)))
	p.record(c, "pass", 0) // only if the app never answered
}

// safely turns a crash while checking into an error. The panic value is left
// out of the log unless it comes from the runtime, as it could hold user data.
func (p *Proxy) safely(c *call, r *http.Request) (no *refusal, err error) {
	defer func() {
		if v := recover(); v != nil {
			if re, ok := v.(runtime.Error); ok {
				err = re
			} else {
				err = fmt.Errorf("panic of type %T", v)
			}
			slog.Error("panic", "stack", string(debug.Stack()))
		}
	}()
	return p.examine(c, r), nil
}

// examine runs the checks in order and returns nil if the request may pass.
func (p *Proxy) examine(c *call, r *http.Request) *refusal {
	c.pol = p.policy.Current()
	c.ev = events.Event{T: c.now, Ref: events.NewRef(c.now), Policy: c.pol.Version, Method: method(r.Method), CT: contentType(r.Header.Get("Content-Type"))}
	c.id = p.ids.Identify(r, c.now)
	if c.id.IP == p.gateway && p.gateway.IsValid() {
		p.gateOnce.Do(func() {
			slog.Warn("some visitors arrive through the container's gateway and can't be told apart; this is normal for requests from this machine, otherwise see \"If something is wrong\" in the README", "gateway", p.gateway)
		})
	}
	c.trusted = p.cfg.Trusts(c.id.IP, r.Header)
	d := p.standing(c)
	c.ev.Trusted = c.trusted
	c.ev.Client, c.ev.Addr, c.ev.Net = c.id.Key, c.id.Addr, c.id.Net
	c.ev.Est, c.ev.Stage = d.Established, d.Stage
	c.longtime = d.Longtime && c.id.Kind == "cookie"
	c.ev.Route = request.Route(r.URL)

	if d.Stage >= 4 {
		c.ev.Reasons = d.Reasons
		return &refusal{"block", http.StatusForbidden, d.Until}
	}
	c.hasDecoy = decoy.HasCookie(r, c.pol.DecoyCookie)
	if c.id.Baited && !c.trusted && p.decoys.CookieChanged(r, c.pol) {
		c.ev.Reasons = append(c.ev.Reasons, "decoy-cookie")
		p.tracker.Charge(c.id, clients.Evidence{Kind: "decoy-cookie", Stage: 5}, c.now)
		d = p.tracker.Decide(c.id, c.now)
		c.ev.After = d.Stage
		return &refusal{"block", http.StatusForbidden, d.Until}
	}
	if !c.trusted {
		p.taken(c, r)
	}
	if d.Stage >= 2 && !p.tracker.Allow(c.id, c.now) {
		c.ev.Reasons = append(c.ev.Reasons, "too-fast")
		return &refusal{"slow", http.StatusTooManyRequests, c.now.Add(time.Second)}
	}

	in := request.Parse(r, p.reserve(c, r))
	if errors.Is(in.Err, os.ErrDeadlineExceeded) {
		return &refusal{action: "timeout", status: http.StatusRequestTimeout}
	}
	if c.reserved > 0 {
		r.Body = &releasingBody{ReadCloser: r.Body, left: int64(len(in.Prefix)), done: func() { p.release(c) }}
	}
	c.at = c.pol.Page(pageOf(in.Others[0]))
	c.ev.Fields = p.describe(in.Fields)
	c.values = values(in.Fields, c.ev.Fields)
	for _, o := range in.Others {
		c.others = append(c.others, policy.Place{Shape: o.Route, Vars: values(o.Vars, p.describe(o.Vars))})
	}
	if owner, ok := p.usesSecret(r, in); ok && !c.trusted {
		return p.exposed(c, owner)
	}
	if slices.Contains(in.Ambiguities, "unread_body") && c.pol.BlocksBody(r.Method, in.Route, c.values, c.others...) {
		return &refusal{"busy", http.StatusServiceUnavailable, c.now.Add(2 * time.Second)}
	}
	c.ev.Amb = in.Ambiguities
	if no := p.judge(c, r, in, &d); no != nil {
		// Whether those whom a temporary rule refuses are attackers decides how
		// long it stays, so have the attack rules look too. It costs nobody extra.
		if slices.ContainsFunc(c.ev.Mis, func(m policy.Mismatch) bool { return m.Kind == "pattern" }) {
			if !p.runAside(c, r, in, 0, false) { // no slot free, or they come first anyway
				v := p.consult(c.id, c.pol, c.now, r, in, false)
				merge(&c.ev, v)
				c.ev.Checked = !v.failed && !v.res.Partial && p.cfg.Backstop.Mode != "off"
			}
		}
		return no
	}
	if no := p.secondOpinion(c, r, in); no != nil {
		return no
	}
	if no := p.maySignIn(c, r, in); no != nil {
		return no
	}
	if no := p.mayOpen(c, r, in); no != nil {
		return no
	}
	if p.runAside(c, r, in, d.Stage, true) {
		return nil
	}
	v := p.consult(c.id, c.pol, c.now, r, in, true)
	merge(&c.ev, v)
	if v.charged {
		d = p.standing(c)
		c.ev.After = d.Stage
	}
	// The baseline has had its say. Beyond it, strict means nothing suspicious.
	if d.Stage >= 3 && (len(c.ev.Rules) > 0 || c.pol.Odd(r.Method, in.Route, c.values, c.ev.Amb, c.others...)) {
		return &refusal{action: "strict", status: http.StatusForbidden}
	}
	return nil
}

// consult runs the backstop and, if asked to, charges the client for what it
// finds.
func (p *Proxy) consult(id clients.Identity, pol *policy.Policy, now time.Time, r *http.Request, in *request.Parsed, charge bool) (v verdict) {
	v.res = p.backstop.Check(r, in, id.IP.String(), func(rule int) bool { return pol.Excluded(rule, in.Route) })
	if charge && v.res.Points > 0 && p.cfg.Backstop.Mode == "score" {
		p.tracker.Charge(id, clients.Evidence{Kind: "backstop", Points: float64(min(v.res.Points, backstopLimit)), Cap: backstopCap}, now)
		v.charged = true
	}
	return v
}

// runAside starts the backstop next to the request instead of before it, when
// its answer couldn't change what happens to this request. That is the case
// for everyone not already under suspicion. If all slots are busy the request
// waits its turn, so a flood can't pile up work without limit.
func (p *Proxy) runAside(c *call, r *http.Request, in *request.Parsed, stage int, charge bool) bool {
	if stage >= 3 || (stage == 2 && p.cfg.Backstop.Mode == "score") || p.cfg.OnError == "closed" {
		return false
	}
	select {
	case p.aside <- struct{}{}:
	default:
		return false
	}
	c.late = make(chan verdict, 1)
	out, id, pol, now := c.late, c.id, c.pol, c.now
	seen := &http.Request{Method: r.Method, URL: r.URL, Header: r.Header.Clone()}
	go func() {
		v := verdict{failed: true}
		defer func() {
			if x := recover(); x != nil {
				slog.Error("backstop failed", "type", fmt.Sprintf("%T", x), "stack", string(debug.Stack()))
			}
			<-p.aside
			out <- v
		}()
		v = p.consult(id, pol, now, seen, in, charge)
	}()
	return true
}

func values(in []request.Field, described []events.Field) []policy.Value {
	out := make([]policy.Value, len(in))
	for i, f := range described {
		out[i] = policy.Value{Loc: f.Loc, Name: f.Name, F: f.Features, Loose: in[i].Loose, Bare: in[i].Bare}
	}
	return out
}

func (p *Proxy) describe(in []request.Field) []events.Field {
	out := make([]events.Field, len(in))
	for i, f := range in {
		out[i] = events.Field{Loc: f.Loc, Name: f.Name, Size: f.Size}
		if f.Loc == "file" {
			out[i].CT = contentType(f.Value)
			continue
		}
		out[i].Features = p.features.Extract(f.Name, f.Value)
	}
	return out
}

var methods = []string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "CONNECT", "TRACE"}

func method(m string) string {
	if slices.Contains(methods, m) {
		return m
	}
	return "OTHER"
}

var plainTypes = []string{
	"application/x-www-form-urlencoded", "multipart/form-data", "application/json", "application/xml", "application/graphql",
	"application/grpc", "application/octet-stream", "application/pdf", "application/zip", "text/plain", "text/html", "text/xml", "text/csv",
	"image/png", "image/jpeg", "image/gif", "image/webp", "image/svg+xml", "image/heic", "video/mp4", "audio/mpeg",
}

// contentType keeps only types from a fixed list, since a client can put any
// text it likes in the header.
func contentType(h string) string {
	if h == "" {
		return ""
	}
	t, _, _ := mime.ParseMediaType(h)
	switch {
	case slices.Contains(plainTypes, t):
		return t
	case strings.HasSuffix(t, "+json"):
		return "application/json"
	case strings.HasSuffix(t, "+xml"):
		return "application/xml"
	}
	return "other"
}

func (p *Proxy) record(c *call, action string, status int) {
	if c.recorded {
		return
	}
	c.recorded = true
	c.ev.Action, c.ev.Status, c.ev.MS = action, status, time.Since(c.began).Milliseconds()
	if c.late == nil {
		p.events.Write(c.ev)
		return
	}
	ev, late := c.ev, c.late
	p.pending.Add(1)
	go func() {
		defer p.pending.Add(-1)
		v := <-late
		merge(&ev, v)
		ev.Checked = action == "baseline" && !v.failed && !v.res.Partial && p.cfg.Backstop.Mode != "off"
		p.events.Write(ev)
	}()
}

func merge(ev *events.Event, v verdict) {
	ev.Rules, ev.Points = v.res.Rules, v.res.Points
	if v.res.Partial {
		ev.Amb = append(slices.Clone(ev.Amb), "partly_checked")
	}
	if v.charged {
		ev.Reasons = append(ev.Reasons, "backstop")
	}
	if v.failed {
		ev.Reasons = append(ev.Reasons, "internal-error")
	}
}

// settle waits a moment for checks still running, so nothing is lost.
func (p *Proxy) settle() {
	for end := time.Now().Add(2 * time.Second); p.pending.Load() > 0 && time.Now().Before(end); {
		time.Sleep(time.Millisecond)
	}
}

func (p *Proxy) rewrite(pr *httputil.ProxyRequest) {
	pr.SetURL(p.cfg.UpstreamURL())
	pr.Out.Host = pr.In.Host
	// The path and query go on exactly as sent, odd parts included.
	pr.Out.URL.RawQuery = pr.In.URL.RawQuery
	raw, _, _ := strings.Cut(pr.In.RequestURI, "?")
	if strings.TrimSuffix(p.cfg.UpstreamURL().Path, "/") == "" && strings.HasPrefix(raw, "/") && !strings.HasPrefix(raw, "//") && raw != pr.Out.URL.EscapedPath() {
		pr.Out.URL.Opaque = raw
	}
	c, _ := pr.In.Context().Value(callKey{}).(*call)
	if c != nil && p.mayPlant(c, pr.In) {
		// Something can only be added to what we can read.
		if takesGzip(pr.In.Header) {
			pr.Out.Header.Set("Accept-Encoding", "gzip")
		} else {
			pr.Out.Header.Del("Accept-Encoding")
		}
	}
	if c != nil && slices.ContainsFunc(c.signIns, func(s signIn) bool { return !s.basic }) {
		for _, h := range []string{"Accept-Encoding", "Range", "If-Range"} { // the page that comes back says how it went
			pr.Out.Header.Del(h)
		}
	}
	if c != nil && (c.bait != "" || p.isRobots(pr.In)) {
		// The answer will be compared, so it has to come plain and whole.
		for _, h := range []string{"Accept-Encoding", "If-None-Match", "If-Modified-Since", "Range"} {
			pr.Out.Header.Del(h)
		}
	}
	for _, h := range p.cfg.SecretHeaders() {
		pr.Out.Header.Del(h)
	}
	trusted := p.ids.Trusted(pr.In)
	if trusted {
		pr.Out.Header["X-Forwarded-For"] = pr.In.Header["X-Forwarded-For"]
	}
	pr.SetXForwarded()
	if trusted {
		for _, h := range []string{"X-Forwarded-Proto", "X-Forwarded-Host"} {
			if v := pr.In.Header.Get(h); v != "" {
				pr.Out.Header.Set(h, v)
			}
		}
	}
	if cookies := pr.Out.Header["Cookie"]; cookies != nil {
		pr.Out.Header.Del("Cookie")
		names := []string{clients.CookieName}
		if c != nil && c.id.Baited && p.decoys.CookieEnabled() {
			names = append(names, c.pol.DecoyCookie)
		}
		for _, h := range cookies {
			if h = backstop.StripCookies(h, names...); h != "" {
				pr.Out.Header.Add("Cookie", h)
			}
		}
	}
}

var reGzip = regexp.MustCompile(`(?i)(?:^|,)\s*(?:x-)?gzip\s*(?:;\s*q\s*=\s*([0-9.]+)\s*)?(?:,|$)`)

// takesGzip reports whether a client can read a compressed page. With q=0 it says
// that it can't.
func takesGzip(h http.Header) bool {
	m := reGzip.FindStringSubmatch(strings.Join(h.Values("Accept-Encoding"), ","))
	return m != nil && (m[1] == "" || strings.Trim(m[1], "0.") != "")
}

func (p *Proxy) respond(res *http.Response) error {
	c, _ := res.Request.Context().Value(callKey{}).(*call)
	if c == nil || c.watched {
		return nil
	}
	action, status := "pass", res.StatusCode
	if c.trap != "" {
		action = "decoy"
		p.caught(c, c.trap, res.Request)
	} else if c.bait != "" && p.decoys.Confirms(c.bait, res) {
		action = "decoy"
		p.caught(c, p.baitName(c.bait), res.Request)
		p.makeUp(c, res)
	} else if res.StatusCode < 400 && c.id.Key != "" {
		p.tracker.Success(c.id, c.now)
	}
	if c.ev.Est && !c.trusted && status < 400 {
		p.hosts.add(res.Request.Host)
	}
	p.signedIn(c, res)
	p.welcome(c, res)
	if p.opened(c, res) {
		if c.ev.Watched = p.cfg.Watching(); !c.ev.Watched {
			p.holdUp(c, res)
		}
		p.record(c, "limit", http.StatusTooManyRequests)
		return nil
	}
	if name := c.pol.DecoyCookie; name != "" && p.decoys.CookieEnabled() {
		for _, ck := range res.Cookies() {
			if ck.Name == name {
				slog.Warn("the app has a cookie with the decoy's name, so the decoy cookie is now off", "name", name)
				p.decoys.DisableCookie()
				if err := os.WriteFile(p.cookieOffPath(), []byte(name), 0o600); err != nil {
					slog.Error("could not remember that", "error", err)
				}
			}
		}
	}
	if action == "pass" {
		if p.isRobots(res.Request) {
			p.keepOut(c, res)
		} else if p.mayPlant(c, res.Request) {
			p.plant(c, res)
		}
	}
	p.introduce(c, res)
	p.record(c, action, status)
	return nil
}

// caught charges a client for opening bait. A search engine may have been led
// there by a link on someone else's site, so a claim to be one is checked first,
// after the answer is on its way.
func (p *Proxy) caught(c *call, what string, r *http.Request) {
	kind := "decoy:" + what
	c.ev.Reasons = append(c.ev.Reasons, kind)
	id, now := c.id, c.now
	ev := clients.Evidence{Kind: kind, Stage: 4, Mistake: decoy.Clicked(r) && c.trap == ""} // a trap is only for them
	charge := func() { p.tracker.Charge(id, ev, now) }
	if domains := decoy.CrawlerDomains(r.UserAgent()); domains != nil && p.lookUp(func() {
		if !p.verify(id, domains, now) {
			charge()
		}
	}) {
		return
	}
	charge()
	c.ev.After = p.tracker.Decide(id, now).Stage
}

// introduce gives a new browser its cookies, but only on answers no shared
// cache will hand to someone else.
func (p *Proxy) introduce(c *call, res *http.Response) {
	if c.id.Kind != "addr" || shared(res.Header) {
		return
	}
	kind, _, _ := mime.ParseMediaType(res.Header.Get("Content-Type"))
	if kind != "text/html" && kind != "application/json" {
		return
	}
	makePrivate(res.Header)
	p.greet(res.Header, res.Request, c, kind == "text/html" && c.pol.DecoyCookie != "" && !c.hasDecoy && p.decoys.CookieEnabled())
}

// greet adds the cookies by which we know a visitor again.
func (p *Proxy) greet(h http.Header, r *http.Request, c *call, bait bool) {
	secure := r.TLS != nil || r.Header.Get("X-Forwarded-Proto") == "https"
	add := func(name, value string, hidden bool) {
		ck := http.Cookie{Name: name, Value: value, Path: "/", MaxAge: int(cookieAge.Seconds()), HttpOnly: hidden, Secure: secure, SameSite: http.SameSiteLaxMode}
		h.Add("Set-Cookie", ck.String())
	}
	add(clients.CookieName, p.ids.Issue(c.now, bait), true)
	if bait {
		add(c.pol.DecoyCookie, decoy.CookieValue, false)
	}
}

// shared reports whether a cache between us and the visitor may reuse an answer
// for someone else without asking.
func shared(h http.Header) bool {
	if h.Get("CDN-Cache-Control") != "" || h.Get("Surrogate-Control") != "" {
		return true
	}
	cc := strings.ToLower(strings.Join(h.Values("Cache-Control"), ","))
	if strings.Contains(cc, "s-maxage") || strings.Contains(cc, "immutable") {
		return true
	}
	return strings.Contains(cc, "public") && !mustAsk(cc)
}

// makePrivate tells shared caches to stay away from an answer that now holds
// one visitor's cookie.
func makePrivate(h http.Header) {
	var keep []string
	for d := range strings.SplitSeq(strings.Join(h.Values("Cache-Control"), ","), ",") {
		switch d = strings.TrimSpace(d); strings.ToLower(d) {
		case "", "public":
		case "private", "no-store":
			return
		default:
			keep = append(keep, d)
		}
	}
	h.Set("Cache-Control", strings.Join(append([]string{"private"}, keep...), ", "))
}

// mustAsk is true for the common "public, max-age=0", which allows storing an
// answer but not reusing it unasked.
func mustAsk(cc string) bool {
	for d := range strings.SplitSeq(cc, ",") {
		if d = strings.TrimSpace(d); d == "max-age=0" || d == "no-cache" || d == "no-store" {
			return true
		}
	}
	return false
}

func (p *Proxy) failed(w http.ResponseWriter, r *http.Request, err error) {
	c, _ := r.Context().Value(callKey{}).(*call)
	status := http.StatusBadGateway
	if errors.Is(err, context.Canceled) {
		status = 499 // the visitor left; nobody will read this
	} else if now := time.Now().Unix(); now >= p.quietUntil.Load() {
		p.quietUntil.Store(now + 10) // an app that is down shouldn't flood the log
		slog.Warn("app did not answer", "error", err)
	}
	if c != nil {
		p.record(c, "error", status)
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
}

const blockPage = `<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<title>%[1]s</title><body style="font:16px/1.5 system-ui,sans-serif;max-width:32rem;margin:15vh auto;padding:0 1rem">
<h1 style="font-size:1.4rem">%[1]s</h1><p>%[2]s</p><p>Reference: <code>%[3]s</code></p></body></html>
`

func refuse(w http.ResponseWriter, r *http.Request, c *call, no *refusal) {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	title, text := "Request blocked", "If you think this is a mistake, contact the site owner and quote the reference below."
	switch no.status {
	case http.StatusTooManyRequests:
		title, text = "Too many requests", "Please wait a moment and try again."
	case http.StatusRequestTimeout:
		title, text = "Upload timed out", "The connection was too slow or stopped. Please try again."
		h.Set("Connection", "close")
	case http.StatusServiceUnavailable:
		title, text = "Temporarily unavailable", "Please try again shortly."
	}
	if wait := no.until.Sub(c.now); wait > 0 && no.status != http.StatusForbidden {
		h.Set("Retry-After", strconv.Itoa(max(1, int(wait.Seconds()))))
	}
	accept := r.Header.Get("Accept")
	switch {
	case strings.Contains(accept, "text/html"):
		h.Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(no.status)
		fmt.Fprintf(w, blockPage, title, text, c.ev.Ref)
	case strings.Contains(accept, "json"):
		h.Set("Content-Type", "application/json")
		w.WriteHeader(no.status)
		fmt.Fprintf(w, "{\"error\":%q,\"reference\":%q}\n", title, c.ev.Ref)
	default:
		h.Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(no.status)
		fmt.Fprintf(w, "%s. %s\nReference: %s\n", title, text, c.ev.Ref)
	}
}

// Probe checks which decoys are safe to use with this app.
func (p *Proxy) Probe(ctx context.Context) error {
	return p.decoys.Probe(ctx, p.baits())
}

// baits lists the bait paths: those of the policy, those in the settings, and
// the folder that the traps in pages lead to.
func (p *Proxy) baits() []string {
	pol := p.policy.Current()
	all := slices.DeleteFunc(slices.Concat(pol.Decoys, p.cfg.Honeytokens.Paths), func(at string) bool {
		return slices.ContainsFunc(pol.NoTraps, func(off string) bool { return strings.EqualFold(off, at) })
	})
	return append(all, p.traps.Folder())
}

// Reload reads the policy file again. On any problem the current policy stays.
func (p *Proxy) Reload() error { return p.policy.Reload() }

// Policy returns the policy in force.
func (p *Proxy) Policy() *policy.Policy { return p.policy.Current() }

// Stage returns how suspect an address is, without its cookies.
func (p *Proxy) Stage(addr string) int {
	r := &http.Request{RemoteAddr: net.JoinHostPort(addr, "0"), Header: http.Header{}}
	return p.tracker.Decide(p.ids.Identify(r, p.now()), p.now()).Stage
}

// Sync puts events and client state on disk now.
func (p *Proxy) Sync() error {
	p.settle()
	p.events.Sync()
	return p.save()
}

func (p *Proxy) save() error {
	return errors.Join(p.tracker.Save(p.statePath(), p.now()), p.logins.Save(p.loginsPath()))
}

func (p *Proxy) Close() error {
	p.settle()
	return errors.Join(p.save(), p.events.Close())
}

// Run does the background work until ctx ends.
func (p *Proxy) Run(ctx context.Context) {
	second, minute := time.NewTicker(time.Second/2), time.NewTicker(p.saveEvery)
	defer second.Stop()
	defer minute.Stop()

	reprobe := make(chan struct{}, 1)
	done := make(chan struct{})
	go func() { defer close(done); p.probeLoop(ctx, reprobe) }()
	defer func() { <-done }()

	var dropped uint64
	for {
		select {
		case <-ctx.Done():
			return
		case <-second.C:
			control.Serve(filepath.Join(p.cfg.DataDir, "control"), p.command)
			if m := modified(p.policyPath()); m != p.policyMark {
				p.policyMark = m
				if err := p.policy.Reload(); err != nil {
					slog.Error("policy rejected, keeping the current one", "error", err, "version", p.policy.Current().Version)
					continue
				}
				slog.Info("policy loaded", "version", p.policy.Current().Version)
				select {
				case reprobe <- struct{}{}:
				default:
				}
			}
		case <-minute.C:
			if err := p.save(); err != nil {
				slog.Error("could not save client state", "error", err)
			}
			if n := p.events.Dropped(); n > dropped {
				slog.Warn("events lost", "count", n-dropped)
				dropped = n
			}
		}
	}
}

type fileMark struct {
	at   time.Time
	size int64
}

func modified(path string) fileMark {
	fi, err := os.Stat(path)
	if err != nil {
		return fileMark{}
	}
	return fileMark{fi.ModTime(), fi.Size()}
}

func (p *Proxy) probeLoop(ctx context.Context, again <-chan struct{}) {
	for {
		wait := time.Hour
		if err := p.Probe(ctx); err != nil && ctx.Err() == nil {
			slog.Warn("could not check every decoy, will retry", "error", err, "active", p.decoys.Active())
			wait = 15 * time.Second
		} else if ctx.Err() == nil {
			slog.Info("decoys ready", "active", p.decoys.Active())
			if at := p.decoys.Unsure(p.cfg.Honeytokens.Paths); len(at) > 0 {
				slog.Warn("your app gives the same page for every address, so make sure that it has nothing at these in honeytokens.paths", "paths", at)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-again:
		case <-time.After(wait):
		}
	}
}

func (p *Proxy) command(req control.Request) control.Response {
	switch req.Op {
	case "sync":
		if err := p.Sync(); err != nil {
			return control.Response{Error: err.Error()}
		}
		return control.Response{OK: true}
	case "release":
		if err := p.breaker.Release(p.now().Add(releaseTime)); err != nil {
			return control.Response{Error: err.Error()}
		}
		return control.Response{OK: true}
	case "unblock":
		if !p.tracker.Unblock(req.Key) {
			return control.Response{Error: "unknown client " + strconv.Quote(req.Key)}
		}
		slog.Info("client unblocked by operator", "client", req.Key)
		return control.Response{OK: true}
	}
	return control.Response{Error: "unknown operation"}
}
