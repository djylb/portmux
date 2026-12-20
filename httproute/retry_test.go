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

func TestTransportReplay(t *testing.T) {
	var tr attemptTrace
	trace := tr.trace()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
	if err != nil {
		t.Fatal(err)
	}
	var rs reqState
	for i := range 2 {
		trace.GotConn(httptrace.GotConnInfo{Reused: i == 0})
		a := tr.result("key", io.EOF)
		if !a.Sent || a.ResponseStarted || a.Sends != uint32(i+1) || rs.retryable(req, a, nil) != (i == 0) {
			t.Fatalf("%+v", a)
		}
	}
	if a := tr.result("key", nil); a.Sends != 2 || !a.ResponseStarted {
		t.Fatalf("success: %+v", a)
	}
}
