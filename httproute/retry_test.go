package httproute

import (
	"bufio"
	"context"
	"errors"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

// retryGroup is an upstream of two backends: "bad" reads a whole request
// and closes without answering, "good" echoes the body; "down" never
// connects. It counts the requests each backend read.
type retryGroup struct {
	bad, good atomic.Int32
	mu        sync.Mutex
	picks     [][]Attempt // the failed attempts of each retry's Pick
	up        Upstream
}

func newRetryGroup(t *testing.T) *retryGroup {
	t.Helper()
	g := &retryGroup{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		g.good.Add(1)
		_, _ = io.Copy(w, r.Body)
	}))
	t.Cleanup(srv.Close)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	t.Cleanup(func() { _ = ln.Close(); wg.Wait() })
	wg.Go(func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Go(func() {
				defer func() { _ = c.Close() }()
				req, err := http.ReadRequest(bufio.NewReader(c))
				if err != nil {
					return
				}
				if _, err = io.Copy(io.Discard, req.Body); err == nil {
					g.bad.Add(1)
					switch req.URL.Query().Get("partial") {
					case "head":
						_, _ = io.WriteString(c, "H")
					case "early":
						_, _ = io.WriteString(c, "HTTP/1.1 103 Early Hints\r\n\r\n")
					}
				}
			})
		}
	})
	addrs := map[string]string{"bad": ln.Addr().String(), "good": srv.Listener.Addr().String()}
	g.up = Upstream{Name: "group", Dial: func(ctx context.Context, d DialInfo) (net.Conn, error) {
		if d.Key == "down" {
			return nil, errors.New("down")
		}
		var dl net.Dialer
		return dl.DialContext(ctx, "tcp", addrs[d.Key])
	}}
	return g
}

// pick sends the first attempt to the backend the request names and a
// retry to "good", unless the request asks for none.
func (g *retryGroup) pick(r *http.Request, failed []Attempt) (string, error) {
	if failed == nil {
		return r.URL.Query().Get("to"), nil
	}
	g.mu.Lock()
	g.picks = append(g.picks, slices.Clone(failed))
	g.mu.Unlock()
	if r.URL.Query().Has("noretry") {
		return "", &StatusError{Status: http.StatusServiceUnavailable}
	}
	return "good", nil
}

func TestRetry(t *testing.T) {
	checkLeaks(t)
	g := newRetryGroup(t)
	_, base := startRouter(t, Options{}, Config{
		Upstreams: []Upstream{g.up},
		Routes: []Route{
			{Path: "/none/", Proxy: &Proxy{Upstream: "group", Pick: g.pick}},
			{Proxy: &Proxy{Upstream: "group", Pick: g.pick, Retry: &Retry{MaxBodyBytes: 8}}},
		},
	})
	c := client(t)
	for _, tc := range []struct {
		name, method, path, body string
		header                   http.Header
		status                   int
		bad, good                int32
		sent                     bool // of the failed attempt, when Pick ran
	}{
		{name: "GET", method: "GET", path: "/?to=bad", status: 200, bad: 1, good: 1, sent: true},
		{name: "no Retry", method: "GET", path: "/none/?to=bad", status: 502, bad: 1},
		{name: "POST sent", method: "POST", path: "/?to=bad", body: "abc", status: 502, bad: 1},
		{name: "POST keyed", method: "POST", path: "/?to=bad", body: "abc", header: http.Header{"Idempotency-Key": {"1"}}, status: 200, bad: 1, good: 1, sent: true},
		{name: "PUT over limit", method: "PUT", path: "/?to=bad", body: "123456789", status: 502, bad: 1},
		{name: "POST not sent", method: "POST", path: "/?to=down", body: "123456789", status: 200, good: 1},
		{name: "Pick refuses", method: "GET", path: "/?to=bad&noretry", status: 502, bad: 1, sent: true},
	} {
		g.bad.Store(0)
		g.good.Store(0)
		g.mu.Lock()
		g.picks = nil
		g.mu.Unlock()
		req, err := http.NewRequest(tc.method, base+tc.path, strings.NewReader(tc.body))
		if err != nil {
			t.Fatal(err)
		}
		maps.Copy(req.Header, tc.header)
		res, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		got, _ := io.ReadAll(res.Body)
		_ = res.Body.Close()
		if res.StatusCode != tc.status || tc.status == 200 && string(got) != tc.body {
			t.Errorf("%s: %d %q", tc.name, res.StatusCode, got)
		}
		if b, gd := g.bad.Load(), g.good.Load(); b != tc.bad || gd != tc.good {
			t.Errorf("%s: requests (%d, %d), want (%d, %d)", tc.name, b, gd, tc.bad, tc.good)
		}
		g.mu.Lock()
		if len(g.picks) == 1 && g.picks[0][0].Sent != tc.sent {
			t.Errorf("%s: Sent %v", tc.name, g.picks[0][0].Sent)
		}
		g.mu.Unlock()
	}
}

func TestRetryInvalid(t *testing.T) {
	for _, r := range []*Retry{{Attempts: -1}, {MaxBodyBytes: -1}} {
		_, err := Build(Config{Upstreams: []Upstream{{Name: "u", Dial: func(context.Context, DialInfo) (net.Conn, error) { return nil, errors.ErrUnsupported }}},
			Routes: []Route{{Proxy: &Proxy{Upstream: "u", Retry: r}}}})
		if err == nil {
			t.Errorf("%+v built", *r)
		}
	}
}

func TestRetryResponseStarted(t *testing.T) {
	checkLeaks(t)
	g := newRetryGroup(t)
	observed := make(chan Attempt, 4)
	_, base := startRouter(t, Options{}, Config{Upstreams: []Upstream{g.up}, Routes: []Route{{Proxy: &Proxy{Upstream: "group", Pick: g.pick, Retry: &Retry{Observe: func(_ *http.Request, a Attempt) { observed <- a }}}}}})
	c := client(t)
	for _, part := range []string{"head", "early"} {
		res, err := c.Get(base + "/?to=bad&partial=" + part)
		if err != nil {
			t.Fatal(err)
		}
		_ = res.Body.Close()
		select {
		case a := <-observed:
			if !a.ResponseStarted || !a.Sent || a.Sends != 1 || a.Err == nil {
				t.Fatalf("%s: %+v", part, a)
			}
		default:
			t.Fatal("unreported attempt")
		}
		if res.StatusCode != http.StatusBadGateway || g.good.Load() != 0 {
			t.Fatalf("%s: replayed after response began, status=%d good=%d", part, res.StatusCode, g.good.Load())
		}
	}
}

// When http.Transport gives up a reused connection and gets no other, the
// next backend is tried; a copy sent on the last connection still counts.
func TestTransportReplay(t *testing.T) {
	const idle, lost = "idle", "lost"
	for _, tc := range []struct {
		name, method, body string
		end                string // idle: the connection is dead before the request; lost: the backend closes it on the request
		want               string // the backend that answers
		conns              int    // idle connections
		sends              uint32
		redial, key, sent  bool
	}{
		{name: "GET idle", method: "GET", end: idle, conns: 1, want: "backup", sends: 1},
		{name: "GET two idle", method: "GET", end: idle, conns: 2, want: "backup", sends: 2},
		{name: "GET lost", method: "GET", end: lost, conns: 1, want: "backup", sends: 1},
		{name: "GET lost twice", method: "GET", end: lost, conns: 1, redial: true, sends: 2, sent: true},
		{name: "POST idle", method: "POST", end: idle, conns: 1, want: "backup", sends: 1},
		{name: "POST body idle", method: "POST", body: "b", end: idle, conns: 1, sends: 1, sent: true},
		{name: "POST lost", method: "POST", end: lost, conns: 1, sends: 1, sent: true},
		{name: "POST keyed lost", method: "POST", end: lost, conns: 1, key: true, want: "backup", sends: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checkLeaks(t)
			var warm sync.WaitGroup // holds each warming request until all have a connection
			warm.Add(tc.conns)
			primary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/warm" {
					warm.Done()
					warm.Wait()
					return
				}
				c, _, err := http.NewResponseController(w).Hijack()
				if err != nil {
					t.Error(err)
					return
				}
				_ = c.Close()
			}))
			t.Cleanup(primary.Close)
			backup := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "backup") }))
			t.Cleanup(backup.Close)
			var warmed atomic.Bool
			up := Upstream{Name: "group", Dial: func(ctx context.Context, d DialInfo) (net.Conn, error) {
				addr := backup.Listener.Addr().String()
				if d.Key == "primary" {
					if warmed.Load() && !tc.redial {
						return nil, errors.New("refused")
					}
					addr = primary.Listener.Addr().String()
				}
				var dl net.Dialer
				c, err := dl.DialContext(ctx, "tcp", addr)
				if err != nil {
					return nil, err
				}
				if d.Key == "primary" && tc.end == idle {
					c = &deadConn{Conn: c, dead: &warmed}
				}
				return c, nil
			}}
			var attempts []Attempt
			tab, err := Build(Config{Upstreams: []Upstream{up}, Routes: []Route{{Proxy: &Proxy{
				Upstream: "group",
				Pick: func(_ *http.Request, failed []Attempt) (string, error) {
					if len(failed) == 0 {
						return "primary", nil
					}
					return "backup", nil
				},
				Retry: &Retry{MaxBodyBytes: 8, Observe: func(r *http.Request, a Attempt) {
					if r.URL.Path != "/warm" {
						attempts = append(attempts, a)
					}
				}},
			}}}})
			if err != nil {
				t.Fatal(err)
			}
			r := New(Options{})
			t.Cleanup(func() { _ = r.Close() })
			if err = r.Update(tab); err != nil {
				t.Fatal(err)
			}
			// ServeHTTP returns after the transport has put the connection back.
			serve := func(method, path, body string) *httptest.ResponseRecorder {
				req := httptest.NewRequest(method, path, strings.NewReader(body))
				if tc.key {
					req.Header.Set("Idempotency-Key", "1")
				}
				w := httptest.NewRecorder()
				r.ServeHTTP(w, req)
				return w
			}
			var wg sync.WaitGroup
			for range tc.conns {
				wg.Go(func() {
					if w := serve("GET", "/warm", ""); w.Code != http.StatusOK {
						t.Errorf("warming: %d", w.Code)
					}
				})
			}
			wg.Wait()
			warmed.Store(true)
			w := serve(tc.method, "/", tc.body)
			if tc.want == "" && w.Code != http.StatusBadGateway || tc.want != "" && w.Body.String() != tc.want {
				t.Errorf("%d %q, want %q", w.Code, w.Body, tc.want)
			}
			if n := map[bool]int{true: 1, false: 2}[tc.want == ""]; len(attempts) != n {
				t.Fatalf("%d attempts, want %d: %+v", len(attempts), n, attempts)
			}
			if a := attempts[0]; a.Key != "primary" || a.Sends != tc.sends || a.Sent != tc.sent || a.ResponseStarted || a.Err == nil {
				t.Errorf("%+v, want Sends %d, Sent %v", a, tc.sends, tc.sent)
			}
		})
	}
}

// deadConn fails writes once dead is set, as a connection does that the
// backend has reset.
type deadConn struct {
	net.Conn
	dead *atomic.Bool
}

func (c *deadConn) Write(p []byte) (int, error) {
	if c.dead.Load() {
		return 0, errors.New("connection reset")
	}
	return c.Conn.Write(p)
}

// The hooks of a request see none of the HTTP requests that a Dial makes with
// its context.
func TestDialOwnRequest(t *testing.T) {
	type key struct{}
	tr := &attemptTrace{}
	ctx := httptrace.WithClientTrace(context.WithValue(t.Context(), key{}, "v"), tr.trace())
	if ctx = (untraced{ctx}); httptrace.ContextClientTrace(ctx) != nil || ctx.Value(key{}) != "v" {
		t.Error("the hooks are not hidden, or other values are")
	}
}

// A request that waits for a Dial can get a connection that another request
// gives back. When that one is lost and the next Dial fails, the request was
// not sent, although the first Dial still runs.
func TestReplayDuringDial(t *testing.T) {
	checkLeaks(t)
	first, dialing := make(chan struct{}), make(chan struct{})
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/first" {
			close(first)
			<-dialing // until the other request waits for its own connection
			return
		}
		c, _, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		_ = c.Close()
	}))
	t.Cleanup(backend.Close)
	release := make(chan struct{})
	var dials atomic.Int32
	up := Upstream{Name: "b", Dial: func(ctx context.Context, _ DialInfo) (net.Conn, error) {
		switch dials.Add(1) {
		case 1:
			var dl net.Dialer
			return dl.DialContext(ctx, "tcp", backend.Listener.Addr().String())
		case 2:
			close(dialing)
			<-release
		}
		return nil, errors.New("refused")
	}}
	var got Attempt
	tab, err := Build(Config{Upstreams: []Upstream{up}, Routes: []Route{{Proxy: &Proxy{Upstream: "b", Retry: &Retry{Attempts: 1, Observe: func(r *http.Request, a Attempt) {
		if r.URL.Path != "/first" {
			got = a
		}
	}}}}}})
	if err != nil {
		t.Fatal(err)
	}
	r := New(Options{})
	t.Cleanup(func() { _ = r.Close() })
	if err = r.Update(tab); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	wg.Go(func() { r.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/first", nil)) })
	<-first
	r.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/second", nil))
	close(release)
	wg.Wait()
	if got.Err == nil || got.Sent || got.Sends != 1 || dials.Load() != 3 {
		t.Errorf("%+v after %d dials", got, dials.Load())
	}
}
