package httproute

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptrace"
	"net/textproto"
	"sync"
	"sync/atomic"
)

var errAttemptOver = errors.New("httproute: request body read after its attempt ended")

// attemptKey is the context key of a retry's attempt.
type attemptKey struct{}

// attempt is the backend of a retry: its Pick key and that key's
// transports. Dials of the attempt read it from their context, since a
// dial may outlive the attempt that started it.
type attempt struct {
	key   string
	keyed *keyPool
}

// attemptOf returns the key and transports of the attempt in ctx: a
// retry's, else the first attempt's.
func (rs *reqState) attemptOf(ctx context.Context) (string, *keyPool) {
	if a, ok := ctx.Value(attemptKey{}).(*attempt); ok {
		return a.key, a.keyed
	}
	return rs.key, rs.keyed
}

// retry sends req, the outbound request, and sends it again under p while
// an attempt fails before any of its response reached the client.
func (rs *reqState) retry(req *http.Request, p *Retry) (*http.Response, error) {
	limit := p.Attempts
	if limit == 0 {
		limit = 2
	}
	var body *replayBody
	if req.Body != nil && req.Body != http.NoBody {
		body = &replayBody{src: req.Body, limit: p.MaxBodyBytes}
	}
	var failed []Attempt
	cur := &attempt{key: rs.key, keyed: rs.keyed}
	for {
		tr := &attemptTrace{dialing: &rs.dialing}
		ctx := httptrace.WithClientTrace(req.Context(), tr.trace())
		if len(failed) > 0 {
			ctx = context.WithValue(ctx, attemptKey{}, cur)
		}
		out := req.WithContext(ctx)
		var ab *attemptBody
		if body != nil {
			ab = &attemptBody{r: body}
			out.Body = ab
		}
		var res *http.Response
		sent, err := rs.prepare(out, cur.key, len(failed)+1)
		if err == nil {
			out = sent
			res, err = rs.roundTrip(out)
		}
		if err != nil && ab != nil {
			ab.end()
		}
		a := tr.result(cur.key, err)
		if p.Observe != nil {
			p.observe(rs.in, a, res)
		}
		if err == nil {
			return res, nil
		}
		failed = append(failed, a)
		if len(failed) >= limit || !rs.retryable(out, a, body) {
			return nil, err
		}
		key := ""
		if pick := rs.route.proxy.Pick; pick != nil {
			k, perr := pick(rs.in, failed)
			if perr != nil {
				return nil, err
			}
			key = k
		}
		cur = &attempt{key: key}
		if key != "" {
			// Held until the request ends, not only while the attempt
			// runs: a dial of a failed attempt may still finish into it.
			cur.keyed = rs.transport.acquire(key)
			rs.retried = append(rs.retried, cur.keyed)
		}
	}
}

// A panicking observer must not strand the transport's response.
func (p *Retry) observe(req *http.Request, a Attempt, res *http.Response) {
	defer func() {
		if v := recover(); v != nil {
			if res != nil && res.Body != nil {
				_ = res.Body.Close()
			}
			panic(v)
		}
	}()
	p.Observe(req, a)
}

// retryable reports whether a failed attempt of req may be sent again.
func (rs *reqState) retryable(req *http.Request, a Attempt, body *replayBody) bool {
	if req.Context().Err() != nil || a.ResponseStarted || a.Sent && a.Sends > 1 {
		return false
	}
	if _, ok := errors.AsType[*StatusError](a.Err); ok {
		return false
	}
	if body != nil && !body.replayable() {
		return false
	}
	return !a.Sent || idempotent(req)
}

// releaseRetry gives back the transports of the retries' keys.
func (rs *reqState) releaseRetry() {
	for _, k := range rs.retried {
		rs.transport.releaseRequest(k)
	}
	rs.retried = nil
}

// idempotent reports whether a request may be sent again after it may
// have reached a backend.
func idempotent(r *http.Request) bool {
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions, http.MethodTrace, http.MethodPut, http.MethodDelete:
		return true
	}
	_, key := r.Header["Idempotency-Key"]
	_, xkey := r.Header["X-Idempotency-Key"]
	return key || xkey
}

// attemptTrace records what an attempt got from the transport, whose
// goroutines call its hooks.
type attemptTrace struct {
	sends   atomic.Uint32 // connections obtained
	sent    atomic.Bool   // on a connection that the transport has not given up
	started atomic.Bool   // a partial or complete response
	dialing *atomic.Int32 // the request's running calls of Upstream.Dial
}

func (t *attemptTrace) result(key string, err error) Attempt {
	return Attempt{Key: key, Err: err, Sent: t.sent.Load(), Sends: t.sends.Load(), ResponseStarted: t.started.Load() || err == nil}
}

func (t *attemptTrace) trace() *httptrace.ClientTrace {
	return &httptrace.ClientTrace{
		// The transport asks for another connection only once it has
		// decided that the request may be sent again. During a Dial the
		// call may be about an HTTP request of the Dial's own, which has
		// the hooks from its context, and withdraws nothing.
		GetConn: func(string) {
			if t.dialing.Load() == 0 {
				t.sent.Store(false)
			}
		},
		GotConn: func(httptrace.GotConnInfo) {
			t.sends.Add(1)
			t.sent.Store(true)
		},
		GotFirstResponseByte: func() { t.started.Store(true) },
		Got1xxResponse: func(int, textproto.MIMEHeader) error {
			t.started.Store(true)
			return nil
		},
	}
}

// replayBody is a request body that keeps what attempts read of it, up
// to limit bytes, so that the next attempt reads it again before the rest.
// Only one attempt reads at a time: an attempt that ends while its read of
// the client's body is in progress leaves no complete copy, so that no
// attempt follows.
type replayBody struct {
	src     io.ReadCloser
	eof     error // what src returned last, once it failed
	buf     []byte
	limit   int64
	mu      sync.Mutex
	reading bool // a read of src is in progress; under mu
	over    bool // the copy is incomplete: no attempt can follow; under mu
}

func (b *replayBody) replayable() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return !b.over
}

// attemptBody is one attempt's reader of a replayBody.
type attemptBody struct {
	r    *replayBody
	pos  int
	done bool // under r.mu
}

func (a *attemptBody) Read(p []byte) (int, error) {
	b := a.r
	b.mu.Lock()
	if a.done {
		b.mu.Unlock()
		return 0, errAttemptOver
	}
	if a.pos < len(b.buf) {
		n := copy(p, b.buf[a.pos:])
		a.pos += n
		b.mu.Unlock()
		return n, nil
	}
	if err := b.eof; err != nil {
		b.mu.Unlock()
		return 0, err
	}
	b.reading = true
	b.mu.Unlock()
	// Unlocked: the client may take long to send, and the attempt may
	// end meanwhile.
	n, err := b.src.Read(p)
	b.mu.Lock()
	defer b.mu.Unlock()
	b.reading = false
	if n > 0 && !b.over {
		if int64(len(b.buf)+n) > b.limit {
			b.over, b.buf = true, nil
		} else {
			b.buf = append(b.buf, p[:n]...)
			a.pos = len(b.buf)
		}
	}
	if err != nil {
		b.eof = err
	}
	return n, err
}

// end stops the attempt's reads, so that the transport, which may read
// after RoundTrip returns, no longer takes the body from the next attempt.
// A read in progress makes the body unable to be sent again and must be
// unblocked by closing the source.
func (a *attemptBody) end() {
	b := a.r
	b.mu.Lock()
	if a.done {
		b.mu.Unlock()
		return
	}
	a.done = true
	reading := b.reading
	if reading {
		b.over, b.buf = true, nil
	}
	b.mu.Unlock()
	if reading {
		_ = b.src.Close()
	}
}

// Close ends the attempt. The client's body stays open for the next
// attempt unless a read is in progress, in which case no attempt can
// follow. The server also closes it when the request ends.
func (a *attemptBody) Close() error {
	a.end()
	return nil
}
