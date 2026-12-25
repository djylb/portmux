package httproute

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

// answers is an upstream whose backends are handlers by key. It counts the
// connections and the open ones of each.
type answers struct {
	up   Upstream
	mu   sync.Mutex
	dial map[string]int
	open map[string]int
}

func newAnswers(t *testing.T, backends map[string]http.HandlerFunc) *answers {
	t.Helper()
	g := &answers{dial: map[string]int{}, open: map[string]int{}}
	addrs := map[string]string{}
	for key, h := range backends {
		srv := httptest.NewServer(h)
		t.Cleanup(srv.Close)
		addrs[key] = srv.Listener.Addr().String()
	}
	g.up = Upstream{Name: "group", Dial: func(ctx context.Context, d DialInfo) (net.Conn, error) {
		var dl net.Dialer
		c, err := dl.DialContext(ctx, "tcp", addrs[d.Key])
		if err != nil {
			return nil, err
		}
		g.mu.Lock()
		defer g.mu.Unlock()
		g.dial[d.Key]++
		g.open[d.Key]++
		return &answersConn{Conn: c, closed: sync.OnceFunc(func() {
			g.mu.Lock()
			defer g.mu.Unlock()
			g.open[d.Key]--
		})}, nil
	}}
	return g
}

func (g *answers) conns(key string) (dialed, open int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.dial[key], g.open[key]
}

type answersConn struct {
	net.Conn
	closed func()
}

func (c *answersConn) Close() error {
	c.closed() // before the backend can see it
	return c.Conn.Close()
}

func (c *answersConn) CloseWrite() error { return c.Conn.(*net.TCPConn).CloseWrite() }

// inOrder picks the keys in turn and then has none.
func inOrder(keys ...string) func(*http.Request, []Attempt) (string, error) {
	return func(_ *http.Request, failed []Attempt) (string, error) {
		if len(failed) == len(keys) {
			return "", &StatusError{Status: http.StatusBadGateway}
		}
		return keys[len(failed)], nil
	}
}

func on503(_ *http.Request, res *http.Response) bool {
	return res.StatusCode == http.StatusServiceUnavailable
}

func busy(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("X-Backend", "busy")
	w.WriteHeader(http.StatusServiceUnavailable)
	_, _ = io.WriteString(w, "busy")
}

func echoed(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Backend", "good")
	_, _ = io.WriteString(w, "got ")
	_, _ = io.Copy(w, r.Body)
}

// newRouter is a Router that the test calls without a listener.
func newRouter(t *testing.T, g *answers, p Proxy) *Router {
	t.Helper()
	p.Upstream = "group"
	tab, err := Build(Config{Upstreams: []Upstream{g.up}, Routes: []Route{{Proxy: &p}}})
	if err != nil {
		t.Fatal(err)
	}
	r := New(Options{})
	t.Cleanup(func() { _ = r.Close() })
	if err = r.Update(tab); err != nil {
		t.Fatal(err)
	}
	return r
}

func TestRetryPassedOverResponse(t *testing.T) {
	for _, tc := range []struct {
		name, method, body string
		keys               []string
		attempts           int
		keyed              bool
		status             int
		answer             string
		asked, seen        int // calls of Response, attempts observed
	}{
		{name: "next answers", method: "GET", keys: []string{"busy", "good"}, status: 200, answer: "got ", asked: 1, seen: 2},
		{name: "body again", method: "PUT", body: "12345678", keys: []string{"busy", "good"}, status: 200, answer: "got 12345678", asked: 1, seen: 2},
		{name: "wanted answer", method: "GET", keys: []string{"good", "busy"}, attempts: 3, status: 200, answer: "got ", asked: 1, seen: 1},
		{name: "none left", method: "GET", keys: []string{"busy", "busy", "good"}, status: 503, answer: "busy", asked: 1, seen: 2},
		{name: "one attempt", method: "GET", keys: []string{"busy", "good"}, attempts: 1, status: 503, answer: "busy", seen: 1},
		{name: "Pick has no other", method: "GET", keys: []string{"busy"}, status: 503, answer: "busy", asked: 1, seen: 1},
		{name: "not idempotent", method: "POST", body: "1", keys: []string{"busy", "good"}, status: 503, answer: "busy", seen: 1},
		{name: "key field", method: "POST", body: "1", keyed: true, keys: []string{"busy", "good"}, status: 200, answer: "got 1", asked: 1, seen: 2},
		{name: "body over the limit", method: "PUT", body: "123456789", keys: []string{"busy", "good"}, status: 503, answer: "busy", seen: 1},
		{name: "next fails", method: "GET", keys: []string{"busy", "down"}, status: 502, asked: 1, seen: 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checkLeaks(t)
			g := newAnswers(t, map[string]http.HandlerFunc{
				"busy": func(w http.ResponseWriter, r *http.Request) { _, _ = io.Copy(io.Discard, r.Body); busy(w, r) }, "good": echoed})
			var asked int
			var seen, passed []Attempt
			next := inOrder(tc.keys...)
			r := newRouter(t, g, Proxy{
				Pick: func(q *http.Request, failed []Attempt) (string, error) {
					passed = append(passed[:0], failed...)
					return next(q, failed)
				},
				Retry: &Retry{Attempts: tc.attempts, MaxBodyBytes: 8,
					Observe: func(_ *http.Request, a Attempt) { seen = append(seen, a) },
					Response: func(q *http.Request, res *http.Response) bool {
						if asked++; len(seen) != asked {
							t.Errorf("Response ran before Observe: %d of %d", len(seen), asked)
						}
						return on503(q, res)
					}}})
			req := httptest.NewRequest(tc.method, "/", strings.NewReader(tc.body))
			if tc.keyed {
				req.Header.Set("Idempotency-Key", "1")
			}
			w := httptest.NewRecorder()
			r.ServeHTTP(w, req)
			if w.Code != tc.status || tc.answer != "" && w.Body.String() != tc.answer {
				t.Errorf("%d %q, want %d %q", w.Code, w.Body, tc.status, tc.answer)
			}
			if tc.status == http.StatusServiceUnavailable && w.Header().Get("X-Backend") != "busy" {
				t.Errorf("the response was changed: %v", w.Header())
			}
			if asked != tc.asked || len(seen) != tc.seen {
				t.Errorf("Response ran %d times, want %d; %d attempts, want %d", asked, tc.asked, len(seen), tc.seen)
			}
			if a := seen[0]; a.Key != tc.keys[0] || a.Err != nil || !a.Sent || !a.ResponseStarted {
				t.Errorf("observed %+v, want an answered attempt", a)
			}
			if len(passed) > 0 && passed[0] != seen[0] {
				t.Errorf("Pick got %+v, want %+v", passed[0], seen[0])
			}
		})
	}
}

// A response is passed over without waiting for the end of its body, which
// takes its connection with it; one without a body leaves a connection that
// serves the next request.
func TestRetryResponseConnection(t *testing.T) {
	checkLeaks(t)
	gone := make(chan struct{}, 1)
	g := newAnswers(t, map[string]http.HandlerFunc{
		"endless": func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = io.WriteString(w, "some")
			_ = http.NewResponseController(w).Flush()
			<-r.Context().Done() // the proxy closed the connection
			gone <- struct{}{}
		},
		"empty": func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) },
		"good":  echoed,
	})
	r := newRouter(t, g, Proxy{
		Pick: func(q *http.Request, failed []Attempt) (string, error) {
			return inOrder(q.URL.Query().Get("to"), "good")(q, failed)
		},
		Retry: &Retry{Response: on503},
	})
	for _, tc := range []struct {
		to           string
		dialed, open int // after two requests
	}{{"endless", 2, 0}, {"empty", 1, 1}} {
		for range 2 {
			w := httptest.NewRecorder()
			r.ServeHTTP(w, httptest.NewRequest("GET", "/?to="+tc.to, nil))
			if w.Code != http.StatusOK || w.Body.String() != "got " {
				t.Fatalf("%s: %d %q", tc.to, w.Code, w.Body)
			}
			if tc.to == "endless" {
				<-gone
			}
		}
		if dialed, open := g.conns(tc.to); dialed != tc.dialed || open != tc.open {
			t.Errorf("%s: %d connections, %d open; want %d, %d", tc.to, dialed, open, tc.dialed, tc.open)
		}
	}
	if dialed, _ := g.conns("good"); dialed != 1 {
		t.Errorf("%d connections to the backend that answers, want 1", dialed)
	}
}

// A backend that answers while the client still sends its body has the rest
// of it: the request cannot be sent again.
func TestRetryResponseDuringBody(t *testing.T) {
	checkLeaks(t)
	g := newAnswers(t, map[string]http.HandlerFunc{
		"early": func(w http.ResponseWriter, r *http.Request) {
			rc := http.NewResponseController(w)
			_ = rc.EnableFullDuplex()
			b := make([]byte, 1)
			_, _ = io.ReadFull(r.Body, b)
			w.WriteHeader(http.StatusServiceUnavailable)
			_ = rc.Flush()
			rest, _ := io.ReadAll(r.Body)
			_, _ = w.Write(slices.Concat(b, rest))
		},
		"good": echoed,
	})
	reading := make(chan struct{})
	pr, pw := io.Pipe()
	r := newRouter(t, g, Proxy{Pick: inOrder("early", "good"), Retry: &Retry{
		MaxBodyBytes: 8,
		Observe:      func(*http.Request, Attempt) { <-reading }, // the transport waits for more of the body
		Response: func(*http.Request, *http.Response) bool {
			t.Error("Response ran although the body cannot be sent again")
			return true
		},
	}})
	req := httptest.NewRequest("PUT", "/", nil)
	req.Body, req.ContentLength = &secondRead{ReadCloser: pr, second: reading}, -1
	answer, out := io.Pipe()
	w := &streamWriter{header: http.Header{}, status: make(chan int, 1), body: out}
	go func() {
		defer func() { _ = out.Close() }()
		r.ServeHTTP(w, req)
	}()
	_, _ = pw.Write([]byte("a"))
	status := <-w.status
	_, _ = pw.Write([]byte("b"))
	_ = pw.Close()
	if got, err := io.ReadAll(answer); status != http.StatusServiceUnavailable || string(got) != "ab" || err != nil {
		t.Errorf("%d %q, %v; want the early answer to the whole body", status, got, err)
	}
}

// secondRead reports the start of the second Read.
type secondRead struct {
	io.ReadCloser
	n      int
	second chan struct{}
}

func (b *secondRead) Read(p []byte) (int, error) {
	if b.n++; b.n == 2 {
		close(b.second)
	}
	return b.ReadCloser.Read(p)
}

// While Response and Pick decide, the attempt reads no more of the body: a
// kept response gets the rest of it, a passed over one none.
func TestRetryResponseHoldsBody(t *testing.T) {
	for _, keep := range []bool{true, false} {
		body := &replayBody{src: io.NopCloser(strings.NewReader("abcd")), limit: 8}
		a := &attemptBody{r: body}
		if n, err := a.Read(make([]byte, 2)); n != 2 || err != nil {
			t.Fatal(n, err)
		}
		if !a.hold() {
			t.Fatal("a body between two reads was not held")
		}
		got := make(chan error, 1)
		p := make([]byte, 2)
		go func() { _, err := a.Read(p); got <- err }()
		select {
		case err := <-got:
			t.Fatal("read while held", err)
		default:
		}
		if !keep {
			a.end()
		}
		a.resume()
		if err := <-got; keep && (err != nil || string(p) != "cd") || !keep && !errors.Is(err, errAttemptOver) {
			t.Errorf("keep %v: %q, %v", keep, p, err)
		}
		if keep {
			continue
		}
		if all, err := io.ReadAll(&attemptBody{r: body}); string(all) != "abcd" || err != nil {
			t.Errorf("the next attempt read %q, %v", all, err)
		}
	}
	failed := &attemptBody{r: &replayBody{src: io.NopCloser(io.MultiReader(strings.NewReader("a"), errReader{})), limit: 8}}
	if _, err := io.ReadAll(failed); err == nil || failed.hold() {
		t.Error("held a body that the client did not finish")
	}
}

type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }

// A 101 is final; the response that refuses an upgrade is not.
func TestRetryResponseUpgrade(t *testing.T) {
	checkLeaks(t)
	switching := func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Connection", "Upgrade")
		w.Header().Set("Upgrade", "websocket")
		w.WriteHeader(http.StatusSwitchingProtocols)
		c, _, err := http.NewResponseController(w).Hijack()
		if err == nil {
			_, _ = io.WriteString(c, "hello")
			_ = c.Close()
		}
	}
	g := newAnswers(t, map[string]http.HandlerFunc{"busy": busy, "ws": switching})
	var asked atomic.Int32
	_, base := startRouter(t, Options{}, Config{Upstreams: []Upstream{g.up}, Routes: []Route{{Proxy: &Proxy{
		Upstream: "group", Pick: inOrder("busy", "ws", "busy"),
		Retry: &Retry{Attempts: 5, Response: func(_ *http.Request, res *http.Response) bool {
			if asked.Add(1); res.StatusCode == http.StatusSwitchingProtocols {
				t.Error("asked about a 101")
			}
			return true
		}},
	}}}})
	c, err := net.Dial("tcp", strings.TrimPrefix(base, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	_, _ = io.WriteString(c, "GET / HTTP/1.1\r\nHost: a.example\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
	br := bufio.NewReader(c)
	res, err := http.ReadResponse(br, nil)
	if err != nil || res.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("%v, %v", res, err)
	}
	if b, err := io.ReadAll(br); string(b) != "hello" || err != nil || asked.Load() != 1 {
		t.Errorf("%q, %v, asked %d times", b, err, asked.Load())
	}
}

// A refused extended CONNECT is passed over like a refused upgrade, although
// its method is not idempotent: the backend gets a GET.
func TestRetryResponseExtendedConnect(t *testing.T) {
	checkLeaks(t)
	refuse := func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusForbidden) }
	g := newAnswers(t, map[string]http.HandlerFunc{"busy": busy, "refuse": refuse})
	r := newRouter(t, g, Proxy{Pick: inOrder("busy", "refuse"), Retry: &Retry{Response: on503}})
	for _, major := range []int{2, 3} {
		w := httptest.NewRecorder()
		r.ServeHTTP(w, connectRequest(t.Context(), major, "/", "websocket", http.NoBody))
		if w.Code != http.StatusForbidden {
			t.Errorf("HTTP/%d: status %d, want that of the second backend", major, w.Code)
		}
	}
}

// Interim responses of both attempts reach the client, before one final one.
func TestRetryResponseInterim(t *testing.T) {
	checkLeaks(t)
	hint := func(link string, h http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Link", link)
			w.WriteHeader(http.StatusEarlyHints)
			w.Header().Del("Link")
			h(w, r)
		}
	}
	g := newAnswers(t, map[string]http.HandlerFunc{"busy": hint("</a>", busy), "good": hint("</b>", echoed)})
	_, base := startRouter(t, Options{}, Config{Upstreams: []Upstream{g.up}, Routes: []Route{{Proxy: &Proxy{
		Upstream: "group", Pick: inOrder("busy", "good"), Retry: &Retry{Response: on503}}}}})
	c, err := net.Dial("tcp", strings.TrimPrefix(base, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	_, _ = io.WriteString(c, "GET / HTTP/1.1\r\nHost: a.example\r\n\r\n")
	br := bufio.NewReader(c)
	for _, want := range []struct {
		status        int
		link, backend string
	}{{103, "</a>", ""}, {103, "</b>", ""}, {200, "", "good"}} {
		res, err := http.ReadResponse(br, nil)
		if err != nil || res.StatusCode != want.status || res.Header.Get("Link") != want.link || res.Header.Get("X-Backend") != want.backend {
			t.Fatalf("%v, %v; want %+v", res, err, want)
		}
	}
}

// A client that goes away while Pick chooses ends the request: the response
// in hand is closed and no backend gets another request.
func TestRetryResponseCanceled(t *testing.T) {
	checkLeaks(t)
	gone := make(chan struct{})
	var good atomic.Int32
	g := newAnswers(t, map[string]http.HandlerFunc{
		"endless": func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusServiceUnavailable)
			_ = http.NewResponseController(w).Flush()
			<-r.Context().Done()
			close(gone)
		},
		"good": func(http.ResponseWriter, *http.Request) { good.Add(1) },
	})
	ctx, cancel := context.WithCancel(t.Context())
	var seen []Attempt
	r := newRouter(t, g, Proxy{
		Pick: func(q *http.Request, failed []Attempt) (string, error) {
			if len(failed) > 0 {
				cancel()
			}
			return inOrder("endless", "good")(q, failed)
		},
		Retry: &Retry{Response: on503, Observe: func(_ *http.Request, a Attempt) { seen = append(seen, a) }},
	})
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("GET", "/", nil).WithContext(ctx))
	<-gone
	if len(seen) != 2 || !errors.Is(seen[1].Err, context.Canceled) || seen[1].Sent {
		t.Errorf("%+v, want a second attempt that was not sent", seen)
	}
	if dialed, _ := g.conns("good"); dialed != 0 || good.Load() != 0 {
		t.Errorf("%d connections and %d requests after the client went away", dialed, good.Load())
	}
}

// A panic of Response closes the response and ends the attempt's body.
func TestRetryResponsePanic(t *testing.T) {
	checkLeaks(t)
	src := &panicBody{}
	rs := &reqState{route: &route{proxy: &Proxy{}}}
	res := &http.Response{StatusCode: http.StatusServiceUnavailable, Body: src}
	ab := &attemptBody{r: &replayBody{src: io.NopCloser(strings.NewReader("a")), limit: 8}}
	func() {
		defer func() {
			if v := recover(); v != "response" {
				t.Errorf("recovered %v", v)
			}
		}()
		rs.passOver(&Retry{Response: func(*http.Request, *http.Response) bool { panic("response") }}, res, ab, nil)
	}()
	if !src.closed {
		t.Error("the response stayed open")
	}
	if _, err := ab.Read(make([]byte, 1)); !errors.Is(err, errAttemptOver) {
		t.Errorf("Read = %v, want the end of the attempt", err)
	}
}

type panicBody struct{ closed bool }

func (b *panicBody) Read([]byte) (int, error) { return 0, io.EOF }

func (b *panicBody) Close() error {
	b.closed = true
	return nil
}
