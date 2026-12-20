package httproute

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/djylb/netx/httprewrite"
	"github.com/djylb/portmux"
)

type auditResponseBody struct{ closes int }

func (*auditResponseBody) Read([]byte) (int, error)    { return 0, io.EOF }
func (*auditResponseBody) Write(p []byte) (int, error) { return len(p), nil }
func (b *auditResponseBody) Close() error              { b.closes++; return nil }

type auditResponseTransport func(*http.Request) (*http.Response, error)

func (f auditResponseTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func TestAuditResponseCallbackPanicClosesBody(t *testing.T) {
	for _, tc := range []struct {
		name    string
		status  int
		panics  bool
		invalid bool
	}{
		{name: "ordinary_panic", status: http.StatusOK, panics: true},
		{name: "upgrade_panic", status: http.StatusSwitchingProtocols, panics: true},
		{name: "ordinary_success", status: http.StatusOK},
		{name: "ordinary_error", status: http.StatusOK, invalid: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tmpl := httprewrite.MustCompile("${audit}", httprewrite.Vars{
				"audit": func(dst []byte, _ *httprewrite.Context) []byte {
					if tc.panics {
						panic("audit response callback")
					}
					if tc.invalid {
						return append(dst, 0)
					}
					return append(dst, "ok"...)
				},
			})
			body := &auditResponseBody{}
			var event Event
			r := New(Options{Observer: func(e Event) { event = e }})
			t.Cleanup(func() { _ = r.Close() })
			tab, err := Build(Config{
				Upstreams: []Upstream{{Name: "audit", Dial: func(context.Context, DialInfo) (net.Conn, error) {
					return nil, errors.New("unexpected dial: the test supplies a transport")
				}}},
				Routes: []Route{{Proxy: &Proxy{Upstream: "audit"}, ResponseHeaders: []httprewrite.Rule{
					{Name: "X-Audit", Value: tmpl},
				}}},
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := r.Update(tab); err != nil {
				t.Fatal(err)
			}
			r.proxy.Transport = auditResponseTransport(func(req *http.Request) (*http.Response, error) {
				header := make(http.Header)
				if tc.status == http.StatusSwitchingProtocols {
					header.Set("Connection", "Upgrade")
					header.Set("Upgrade", "websocket")
				}
				return &http.Response{
					StatusCode: tc.status, Header: header, Request: req, Body: body,
				}, nil
			})
			w := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			if tc.status == http.StatusSwitchingProtocols {
				req.Header.Set("Connection", "Upgrade")
				req.Header.Set("Upgrade", "websocket")
			}
			r.ServeHTTP(w, req)
			want := http.StatusOK
			if tc.panics {
				want = http.StatusInternalServerError
				if _, ok := errors.AsType[*portmux.PanicError](event.Err); !ok {
					t.Errorf("event error = %v, want PanicError", event.Err)
				}
			} else if tc.invalid {
				want = http.StatusBadGateway
				if !errors.Is(event.Err, httprewrite.ErrInvalidValue) {
					t.Errorf("event error = %v, want ErrInvalidValue", event.Err)
				}
			}
			if w.Code != want {
				t.Errorf("status = %d, want %d", w.Code, want)
			}
			if body.closes != 1 {
				t.Errorf("response body closed %d times, want once", body.closes)
			}
		})
	}
}

// Measure the normal response hook, including the panic cleanup guard.
func BenchmarkAuditModifyResponse(b *testing.B) {
	rs := &reqState{route: &route{proxy: &Proxy{}, rewriter: &httprewrite.Rewriter{}}}
	req, err := http.NewRequest(http.MethodGet, "http://review.test/", nil)
	if err != nil {
		b.Fatal(err)
	}
	req = req.WithContext(context.WithValue(req.Context(), stateKey, rs))
	res := &http.Response{StatusCode: http.StatusOK, Request: req, Header: make(http.Header), Body: http.NoBody}
	b.ReportAllocs()
	for b.Loop() {
		if err := modifyResponse(res); err != nil {
			b.Fatal(err)
		}
	}
}
