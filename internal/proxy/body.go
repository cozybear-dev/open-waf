package proxy

import (
	"io"
	"net/http"
	"time"
)

const (
	maxInspecting = 256 << 20 // bytes of request bodies held at once
	bodyRate      = 8 << 10   // bytes a second an upload has to keep up while we hold it
)

// pacedBody cuts off a client that stalls while its body is held for
// inspection. A slow but steady upload is fine. Once the inspection is over
// the limits are lifted.
type pacedBody struct {
	io.ReadCloser
	conn  *http.ResponseController
	idle  time.Duration
	start time.Time
	n     int64
	off   bool
}

func pace(w http.ResponseWriter, r *http.Request, idle time.Duration) *pacedBody {
	if r.Body == nil || r.Body == http.NoBody || r.ContentLength == 0 {
		return nil
	}
	b := &pacedBody{ReadCloser: r.Body, conn: http.NewResponseController(w), idle: idle, start: time.Now()}
	r.Body = b
	return b
}

func (b *pacedBody) Read(p []byte) (int, error) {
	if !b.off {
		wait, total := time.Now().Add(b.idle), b.start.Add(2*b.idle+time.Duration(b.n)*time.Second/bodyRate)
		if total.Before(wait) {
			wait = total
		}
		b.conn.SetReadDeadline(wait) // not supported everywhere, and then not needed
	}
	n, err := b.ReadCloser.Read(p)
	b.n += int64(n)
	return n, err
}

func (b *pacedBody) lift() {
	if b != nil && !b.off {
		b.off = true
		b.conn.SetReadDeadline(time.Time{})
	}
}

// reserve claims memory for inspecting a request's body. When too much is in
// use already it returns 0, and the body is passed on without a look.
func (p *Proxy) reserve(c *call, r *http.Request) int64 {
	if r.Body == nil || r.Body == http.NoBody || r.ContentLength == 0 {
		return p.cfg.MaxInspectBytes
	}
	need := p.cfg.MaxInspectBytes
	if r.ContentLength > 0 {
		need = min(need, r.ContentLength)
	}
	if p.inspecting.Add(need) > maxInspecting {
		p.inspecting.Add(-need)
		return 0
	}
	c.reserved = need
	return p.cfg.MaxInspectBytes
}

func (p *Proxy) release(c *call) {
	p.inspecting.Add(-c.reserved)
	c.reserved = 0
}
