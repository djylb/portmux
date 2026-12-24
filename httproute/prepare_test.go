package httproute

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
)

// Each attempt starts from the request as the rules left it: what Prepare
// changed for a backend that failed does not reach the next one.
func TestPrepareEachAttempt(t *testing.T) {
	checkLeaks(t)
	type seen struct{ method, uri, host, to, added, body string }
	got := make(chan seen, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got <- seen{r.Method, r.RequestURI, r.Host, strings.Join(r.Header["X-To"], ","), strings.Join(r.Header["X-Added"], ","), string(b)}
	}))
	t.Cleanup(srv.Close)
	up := Upstream{Name: "group", Dial: func(ctx context.Context, d DialInfo) (net.Conn, error) {
		if d.Transport.HTTP2 != (d.Key == "down") || d.Transport.PoolKey != d.Key+"-pool" {
			t.Error("dial got another attempt's transport")
		}
		if d.Key == "down" {
			return nil, errors.New("down")
		}
		var dl net.Dialer
		return dl.DialContext(ctx, "tcp", srv.Listener.Addr().String())
	}}
	pick := func(_ *http.Request, failed []Attempt) (string, error) {
		if len(failed) == 0 {
			return "down", nil
		}
		return "up", nil
	}
	prepare := func(o Outbound) error {
		o.Transport.PoolKey = o.Key + "-pool"
		o.Transport.HTTP2 = o.Key == "down"
		o.Out.Method = http.MethodPut
		o.Out.Host = o.Key + ".example"
		o.Out.URL.Path += o.Key
		o.Out.URL.RawQuery = "from=" + o.In.URL.RawQuery
		o.Out.Header.Add("X-To", o.Key+strconv.Itoa(o.Attempt))
		o.Out.Header.Add("X-Added", o.In.Header.Get("X-Added"))
		return nil
	}
	_, base := startRouter(t, Options{}, Config{Upstreams: []Upstream{up}, Routes: []Route{
		{Path: "/once", Proxy: &Proxy{Upstream: "group", Pick: func(*http.Request, []Attempt) (string, error) { return "up", nil }, Prepare: prepare}},
		{Proxy: &Proxy{Upstream: "group", Pick: pick, Retry: &Retry{}, Prepare: prepare}},
	}})
	c := client(t)
	for _, tc := range []struct {
		path string
		want seen
	}{
		{"/a/?q", seen{"PUT", "/a/up?from=q", "up.example", "up2", "x,x", "body"}},
		{"/once?q", seen{"PUT", "/onceup?from=q", "up.example", "up1", "x,x", "body"}},
	} {
		req, err := http.NewRequest(http.MethodPost, base+tc.path, strings.NewReader("body"))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("X-Added", "x")
		res, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = res.Body.Close()
		if res.StatusCode != http.StatusOK {
			t.Fatalf("%s: status %d", tc.path, res.StatusCode)
		}
		if s := <-got; s != tc.want {
			t.Errorf("%s: backend got %+v, want %+v", tc.path, s, tc.want)
		}
	}
}

// An error of Prepare fails its attempt without a connection; the next
// backend is tried, except after a *StatusError.
func TestPrepareError(t *testing.T) {
	checkLeaks(t)
	up := backend(t, "group", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, r.Header.Get("X-To")) }))
	var failures []Attempt
	pick := func(_ *http.Request, failed []Attempt) (string, error) {
		failures = failed
		return "k" + strconv.Itoa(len(failed)), nil
	}
	refuse := errors.New("refused")
	prepare := func(o Outbound) error {
		switch {
		case o.In.URL.Path == "/status":
			return &StatusError{Status: http.StatusBadRequest}
		case o.Attempt == 1:
			return refuse
		}
		o.Out.Header.Set("X-To", o.Key)
		return nil
	}
	_, base := startRouter(t, Options{}, Config{Upstreams: []Upstream{up}, Routes: []Route{
		{Path: "/once", Proxy: &Proxy{Upstream: "group", Prepare: prepare}},
		{Proxy: &Proxy{Upstream: "group", Pick: pick, Retry: &Retry{}, Prepare: prepare}},
	}})
	c := client(t)
	for _, tc := range []struct {
		path, body string
		status     int
	}{{"/once", "", http.StatusBadGateway}, {"/status", "", http.StatusBadRequest}, {"/", "k1", http.StatusOK}} {
		res, body := get(t, c, http.MethodGet, base+tc.path, "h", nil)
		if res.StatusCode != tc.status || tc.body != "" && body != tc.body {
			t.Errorf("%s: %d %q", tc.path, res.StatusCode, body)
		}
	}
	if len(failures) != 1 || !errors.Is(failures[0].Err, refuse) || failures[0].Sent || failures[0].Key != "k0" {
		t.Errorf("failed attempts %+v", failures)
	}
}

func TestAttemptPools(t *testing.T) {
	checkLeaks(t)
	up := backend(t, "partitioned", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, r.RemoteAddr) }))
	up.MaxKeys = 2
	r, base := startRouter(t, Options{}, Config{Upstreams: []Upstream{up}, Routes: []Route{{Proxy: &Proxy{Upstream: "partitioned", Prepare: func(o Outbound) error {
		o.Transport.PoolKey = o.In.URL.Path
		o.Transport.SingleUse = o.In.URL.Path == "/once"
		return nil
	}}}}})
	c := client(t)
	call := func(path string) string {
		res, id := get(t, c, http.MethodGet, base+path, "h", nil)
		if res.StatusCode != http.StatusOK || id == "" {
			t.Fatalf("status %d", res.StatusCode)
		}
		return id
	}
	a, b := call("/a"), call("/b")
	once := call("/once")
	if a == b || call("/a") != a || call("/once") == once {
		t.Fatal("incorrect pool identity")
	}
	call("/c")
	if keyCount(r, "partitioned") != 2 || call("/a") != a || call("/b") == b {
		t.Fatal("incorrect eviction")
	}
	r.ResetUpstreams("partitioned")
	if call("/a") == a {
		t.Fatal("reused a retired pool")
	}
}
