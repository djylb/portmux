package httproute

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"time"

	"github.com/djylb/netx/forwarded"
	"github.com/djylb/netx/httphead"
	"github.com/djylb/netx/httprewrite"
)

// MaxRegexpLen bounds the length of Route.PathRegexp.
const MaxRegexpLen = 4096

// ErrInvalidConfig is wrapped by the errors of Build.
var ErrInvalidConfig = errors.New("httproute: invalid config")

// Config is what a Table is built from: the routes, the backends they
// proxy to and what all of them share.
type Config struct {
	// Routes in the order that breaks ties between equally specific routes.
	Routes []Route
	// Upstreams are the backends that Proxy actions name.
	Upstreams []Upstream
	// ErrorPages answer the errors of routes without a page of their own
	// for the status, and of requests that match no route.
	ErrorPages map[int]ErrorPage
	// AbortNoRoute answers requests that match no route by closing the
	// connection, or resetting the stream of HTTP/2, without a response,
	// instead of 404 Not Found.
	AbortNoRoute bool
	// Resolver, if set, finds the client of a request behind trusted
	// proxies, for the client variables, DialInfo.Client and the scheme
	// that RedirectHTTPS checks. Without it the client is the TCP peer.
	// The scheme and host count only when its Metadata trusts them
	// (forwarded.TrustProto, forwarded.TrustHost).
	Resolver *forwarded.Resolver
}

// Route matches requests and acts on them. It has exactly one of Proxy,
// Redirect and Respond.
type Route struct {
	// Name identifies the route in events and the ${route} variable.
	// Names that are not empty must be unique.
	Name string
	// Hosts are host name patterns as hostmatch takes them, such as
	// "example.com", "*.example.com", ".example.com" and "*", which
	// hostmatch.CheckPattern must accept; "" matches requests without a
	// host. "*", like no Hosts at all, matches every request, also those
	// without a host. Names and patterns compare in lower case and without
	// a trailing dot, and non-ASCII names are refused: convert IDNs to
	// A-labels first.
	Hosts []string
	// Path is the path prefix, decoded and clean, matched by whole
	// segments, ';' also ending one: "/api" matches "/api", "/api/v1" and
	// "/api;v=1" but not "/apix". Empty means "/". A Path that ends with
	// "/" matches only paths below it. A Path that ends with '*' is a
	// prefix of bytes: "/api*" also matches "/apix".
	Path string
	// Exact makes Path match only the path itself.
	Exact bool
	// CaseInsensitivePath compares a literal Path without regard to
	// the case of ASCII letters, for backends that do so, such as on
	// Windows file systems, where "/ADMIN" reaches "/admin". For PathRegexp,
	// express case matching in the regexp itself.
	CaseInsensitivePath bool
	// PathRegexp, if set, matches the decoded, clean path with a Go
	// regular expression (linear in the path) instead of Path, which
	// must then be empty. The expression is unanchored: "/admin"
	// matches "/public/admin-ui"; anchor it with ^ and $ to match whole
	// paths. Its groups are the variables ${match_1} to ${match_9}. It is
	// at most MaxRegexpLen bytes long. The path "*" of "OPTIONS *"
	// matches no regexp.
	PathRegexp string
	// Methods, if any, are the methods the route takes, case-sensitively.
	Methods []string
	// Headers, if any, must all match.
	Headers []HeaderMatch
	// TLS, if set, takes only requests that came over TLS (true) or not
	// (false): over a TLS connection, or from a trusted proxy that
	// Config.Resolver finds, with forwarded.TrustProto, and that recorded
	// "https". Neither the scheme of an absolute request target nor fields
	// from untrusted clients count.
	TLS *bool
	// RedirectHTTPS, if set, redirects requests that did not come over
	// TLS to https before the action runs.
	RedirectHTTPS *HTTPSRedirect
	// BasicAuth, if set, requires HTTP Basic authentication after
	// RedirectHTTPS and before the action.
	BasicAuth *BasicAuth

	Proxy    *Proxy
	Redirect *Redirect
	Respond  *Respond

	// RequestHeaders change the request a Proxy sends; a rule on Host
	// rewrites the host. Compile them with Vars.
	RequestHeaders []httprewrite.Rule
	// ResponseHeaders change the responses of the route's action, after
	// a Proxy's Redirects; error responses are not changed.
	ResponseHeaders []httprewrite.Rule
	// ModifyResponse, if set, runs once on the response of the route's
	// action, after ResponseHeaders and before the InterceptErrors of a
	// Proxy; error responses are not changed. It may change the Header and
	// the StatusCode of res, to 200 through 999: another value is logged
	// and the status stays, as does that of a 101 response. A body that the
	// new status does not allow is dropped. The Body of res belongs to the
	// router, and it is nil for a Redirect and a Respond. r is the client's
	// request; ModifyResponse must keep neither argument.
	ModifyResponse func(r *http.Request, res *http.Response)
	// ErrorPages answer the route's errors, before those of the Config.
	ErrorPages map[int]ErrorPage
	// MaxRequestBody limits bytes read from request bodies. An excessive known
	// length, or a proxy read exceeding the limit, receives
	// 413 Content Too Large. 0 means no limit, as backends usually bound
	// uploads themselves, and a negative limit is an invalid config. It
	// does not limit the streams of upgraded connections and of WebSockets
	// over HTTP/2 or HTTP/3.
	MaxRequestBody int64
	// Upgrades are the protocols that the Upgrade field of a request may
	// name, compared without regard to case; nil means "websocket". A
	// request that names another has its Upgrade field removed and goes
	// on as an ordinary request, and HTTP2-Settings is always removed, so
	// that no upgrade to h2c carries requests past the routes. Extended
	// CONNECT for WebSocket over HTTP/2 (RFC 8441) or HTTP/3 (RFC 9220)
	// is routed by path and proxied as an HTTP/1.1 WebSocket upgrade; the
	// server of net/http accepts it over HTTP/2 only in a program started with
	// GODEBUG=http2xconnect=1.
	// Unsupported extended CONNECT protocols receive 501. A route that
	// disallows WebSocket answers 400.
	Upgrades []string
	// UpgradeIdleTimeout closes an upgraded connection, such as a
	// WebSocket, through which no bytes passed either way for that long; 0
	// or a negative value means no timeout, as upgraded connections are
	// often long-lived and quiet.
	UpgradeIdleTimeout time.Duration
	// Wrap, if set, wraps the action once, when the table is built, for
	// authentication, limits or metrics of the caller's. RouteName and
	// Client read the route and client of a request in it. The handler
	// must return when the request's context is done.
	Wrap func(http.Handler) http.Handler
}

// HeaderMatch matches a request header field: present with any value when
// Values is empty, else with one of the values exactly.
type HeaderMatch struct {
	Name   string
	Values []string
}

// HTTPSRedirect redirects requests that did not come over TLS to the same
// URL with the https scheme.
type HTTPSRedirect struct {
	// Port is the port of the https URL; 0 and 443 leave it out.
	Port int
	// Status is 301, 302, 303, 307 or 308; 0 means 308 Permanent
	// Redirect.
	Status int
}

// Proxy passes requests on to an upstream, as a reverse proxy. Hop-by-hop
// fields are removed, and so are the forwarding fields that the client sent,
// Forwarded and X-Forwarded-For, -Host and -Proto: Route.RequestHeaders adds
// them with values that can be trusted.
type Proxy struct {
	// Upstream names one of Config.Upstreams.
	Upstream string
	// Pick, if set, chooses a backend of the upstream for each attempt
	// of a request, such as one member of a group with sticky sessions.
	// It returns a key that names the backend: the upstream keeps
	// connections apart by key and reuses them for requests of the same
	// key, and its Dial gets the key in DialInfo.Key; "" is the
	// upstream's connections without a key. failed is nil for the first
	// attempt; for a retry (see Retry) it lists the attempts that failed
	// or whose response Retry.Response passed over, oldest first, and Pick
	// should choose a backend none of them used. On the first attempt,
	// return a *StatusError to answer with its status, such as 503 when no
	// backend is up; other errors answer 502. On a retry, an error ends
	// the retries and the last attempt's error or response answers. r is
	// the client's request; Pick must not keep failed, nor block for long.
	Pick func(r *http.Request, failed []Attempt) (key string, err error)
	// Prepare, if set, runs before each attempt of a request is sent, the
	// first included, once its backend is chosen and the route's request
	// rules have run. It may change the method, URL path and query, Host
	// and header of Outbound.Out and select Outbound.Transport for the
	// chosen backend. Every attempt gets a copy of its own, so changes made for
	// one backend do not reach the next. An error fails the attempt before
	// it connects: it is retried like any other (see Retry), except for a
	// *StatusError, which answers with its status. Prepare must keep no
	// part of its argument.
	Prepare func(Outbound) error
	// Retry, if set, sends a request again when an attempt fails before
	// any of its response reached the client, or when Retry.Response
	// passes over the response. Nil never retries.
	Retry *Retry
	// PathTemplate, if set, is the path to send instead of the
	// client's, such as "/users/${match_1}" for a PathRegexp route; the
	// query goes on as it was. It is expanded decoded and escaped as a
	// path. It excludes ReplacePath.
	PathTemplate *httprewrite.Template
	// ReplacePath, if not empty, replaces the route's Path at the start of
	// the request path: with Path "/api", ReplacePath "/v2" sends
	// "/api/users" as "/v2/users", and ReplacePath "/" sends it as
	// "/users". Escapes in the rest of the path are kept. Empty sends the
	// path as the client sent it.
	ReplacePath string
	// Redirects rewrite the Location and Refresh fields of responses,
	// from the backend's address to the public one.
	Redirects []httprewrite.Redirect
	// SendRawPath sends the path as the client sent it, such as with "//"
	// or "/../" in it, instead of the decoded, clean path the route was
	// chosen by, for applications that need the path as it was, such as
	// one that holds a URL. Backends may then read another path than the
	// route did.
	SendRawPath bool
	// InterceptErrors replaces the body of a backend response with status
	// 400 or above by the error page for its status, when there is one.
	InterceptErrors bool
}

// Retry says when a Proxy sends a failed request again, to the backend
// that Proxy.Pick chooses next. Without Pick the retry goes to the
// upstream again, on any connection of its pool, which reaches another
// backend only if its Dial chooses one.
//
// Unless Response says otherwise, an attempt is retried only when it failed
// without a response: the transport observed no response byte (even a
// partial header or 1xx), and the client is still waiting. An attempt that
// was not sent (see Attempt.Sent) is retried for any method. One that was
// sent may have reached the backend, and is retried only for the idempotent
// methods of RFC 9110 (GET, HEAD, OPTIONS, TRACE, PUT and DELETE) or for a
// request with an Idempotency-Key or X-Idempotency-Key field. A *StatusError
// from Upstream.Dial is an answer, not a failure, and is never retried. A
// body is sent again only while what was read of it fits MaxBodyBytes.
//
// Within an attempt, http.Transport itself moves a request to another
// connection to the same backend when a reused one fails and it judges the
// request resendable: nothing of it was written, the backend refused it
// unprocessed, or it has no body and is a GET, HEAD, OPTIONS or TRACE or
// has one of the key fields. A request that it sent again this way and that
// fails once more after it was sent is not retried.
type Retry struct {
	// Attempts is the most attempts of a request, the first included;
	// 0 means 2. This bounds retries by the proxy. It cannot stop
	// http.Transport from retrying internally.
	Attempts int
	// Observe runs after each round trip, including the final one and
	// successful ones, before a retry is considered. Its request is
	// the one passed to Pick. A nil Err means response headers arrived.
	Observe func(*http.Request, Attempt)
	// MaxBodyBytes is the most request body bytes kept to send again,
	// read as they are sent, never ahead. 0 keeps none: a request with a
	// body is retried only before any of it was sent.
	MaxBodyBytes int64
	// Response, if set, reports whether to pass over a response, such as
	// a 503, and send the request again. It gets the request passed to
	// Pick and the response as the backend sent it, and may read the
	// status and the header; it must not change the response, read its
	// body or keep it.
	//
	// It runs after Observe, which sees the attempt as answered, and only
	// if another attempt can follow: Attempts leaves one, the client is
	// still waiting, the method is idempotent or the request has a key
	// field (see Retry; Attempt.Sends does not matter here), and the body
	// can be sent again. A body that is still being read from the client
	// cannot. A 101 is never passed over; the response that refuses an
	// upgrade or an extended CONNECT is one like any other. Interim (1xx)
	// responses have reached the client by then and do not matter: those
	// of the next attempt follow them.
	//
	// If it returns true, Pick chooses the next backend, with the attempt
	// last in failed, its Err nil. An error from Pick hands the response
	// to the client unchanged. Otherwise the response is closed with its
	// body unread, and whatever the next attempt brings, an error too,
	// takes its place. If the client goes away meanwhile, the next attempt
	// ends with the context's error before it is sent.
	Response func(*http.Request, *http.Response) bool
}

// Outbound is an attempt that is about to be sent.
type Outbound struct {
	// Transport selects the connection for this attempt after Pick.
	Transport *Transport
	// Upgrade reports an allowed upgrade, including an extended CONNECT.
	// These use HTTP/1.1 to the backend.
	Upgrade bool
	// In is the client's request, the one Proxy.Pick got. It must not be
	// changed.
	In *http.Request
	// Out is the request to send.
	Out *http.Request
	// Key is what Proxy.Pick returned for the attempt.
	Key string
	// Attempt counts the attempts of the request from 1. A resend by
	// http.Transport within an attempt does not count.
	Attempt int
}

// Transport is the connection policy for one attempt. Prepare can change it
// before the pool is chosen. Different policies never share connections.
type Transport struct {
	// PoolKey further partitions the Pick key, for example by TLS server
	// name when Dial performs the handshake. All partitions share MaxKeys.
	PoolKey string
	// DialTLS means Dial returns a handshaken TLS connection exposing
	// ConnectionState() tls.ConnectionState. It excludes Upstream.TLS
	// and Upstream.ProxyProtocol.
	DialTLS bool
	// HTTP2 starts at Upstream.HTTP2. It selects h2c without TLS and
	// ALPN with TLS. An upgrade always clears it before Dial.
	HTTP2 bool
	// SingleUse gives this attempt a private connection, even over HTTP/2.
	SingleUse bool
}

// Attempt describes one round trip. Proxy.Pick sees only failures and
// responses that Retry.Response passed over.
type Attempt struct {
	// Key is what Pick returned for the attempt.
	Key string
	// Err is why it failed, nil on success.
	Err error
	// Sends counts the connections the transport obtained for the
	// attempt, those it gave up included.
	Sends uint32
	// Sent reports that the attempt ended on a connection, so that the
	// backend may have received the request. It is false when the attempt
	// got no connection, and also when the transport gave up a reused one
	// and got no other: it had then judged the request resendable (see
	// Retry), although for the methods and fields named there the backend
	// may have received a copy.
	Sent bool
	// ResponseStarted reports response bytes observed by the transport,
	// including a partial header or an informational response.
	ResponseStarted bool
}

// Redirect answers with a redirect to the expansion of To.
type Redirect struct {
	// To is the target, such as "https://example.com${request_uri}".
	// Compile it with Vars.
	To *httprewrite.Template
	// Status is 301, 302, 303, 307 or 308; 0 means 302 Found.
	Status int
}

// Respond answers with a fixed response.
type Respond struct {
	// Status is 200 to 599; 0 means 200 OK.
	Status int
	// Header holds fields to send; Content-Length is set from Body.
	Header http.Header
	// Body is the content, not sent for HEAD requests and statuses that
	// have none.
	Body []byte
}

// ErrorPage is the response for an error status.
type ErrorPage struct {
	// ContentType is the media type; empty means
	// "text/html; charset=utf-8".
	ContentType string
	// Body is the content, in which ${name} is replaced by the value of a
	// variable, those of httprewrite and of Vars, such as ${status} and
	// ${request_id}, and $$ by $. Values are HTML-escaped when the
	// ContentType is HTML. Unknown variables fail Build.
	Body []byte
}

// Upstream is a backend that Proxy actions pass requests to. Each upstream
// keeps its own pool of idle connections, which a Router keeps across
// Updates for plain HTTP while settings other than Dial stay the same. A TLS
// upstream retains its pool when Table.With leaves that upstream unchanged.
type Upstream struct {
	// Name identifies the upstream; it must be unique and not empty.
	Name string
	// Addr is the backend's address as "host:port", passed to Dial in
	// DialInfo.Addr. It may be empty when Dial needs none.
	Addr string
	// Dial connects to the backend. It is called with the context of the
	// request that needs a new connection, bounded by DialTimeout and
	// canceled when the Router closes, without the httptrace hooks of the
	// request. Nil dials Addr over TCP.
	// For extended CONNECT over an upstream without TLS, a connection
	// with CloseWrite preserves the client's orderly half-close. If
	// the connection cannot half-close, the tunnel closes.
	Dial DialFunc
	// TLS, if set, runs TLS over what Dial returns. Its NextProtos is
	// replaced as HTTP2 asks.
	TLS *tls.Config
	// ServerName is the name that TLS sends and verifies. Empty means
	// TLS.ServerName, else the host of Addr when it is a name, else the
	// Host of the outgoing request, in which case connections are pooled
	// by that host.
	ServerName string
	// ProxyProtocol, if 1 or 2, sends a PROXY protocol header of that
	// version first on each connection, from the client as
	// Config.Resolver finds it to the address the request came in on.
	// Connections then carry one request each, as DisableKeepAlives
	// does; it cannot be used with HTTP2.
	ProxyProtocol int
	// DialTimeout bounds Dial and the TLS handshake; 0 means 10 seconds, and a
	// negative value means no timeout, as for http.Server.IdleTimeout. This
	// differs from net.Dialer.Timeout, where 0 means no timeout.
	DialTimeout time.Duration
	// ResponseHeaderTimeout bounds the wait for a response's header after
	// the request is written, ending in 504; 0 or a negative value means
	// no timeout, as for http.Transport.ResponseHeaderTimeout, since
	// backends may answer slowly by design.
	ResponseHeaderTimeout time.Duration
	// IdleConnTimeout closes idle connections; 0 means 90 seconds, and a
	// negative value means no timeout, as for http.Server.IdleTimeout. This
	// differs from http.Transport.IdleConnTimeout, where 0 means no limit.
	IdleConnTimeout time.Duration
	// MaxIdleConns limits idle connections; 0 means 64, and a negative
	// value means no limit. This differs from http.Transport.MaxIdleConns,
	// where 0 means no limit. DisableKeepAlives keeps none.
	MaxIdleConns int
	// MaxKeys bounds the Proxy.Pick keys that keep connections of their
	// own, each with up to MaxIdleConns idle ones; 0 means 1024, and a
	// negative value means no limit. Above it, the idle connections of
	// the least recently used key are closed. A key whose connections are
	// all closed takes no memory.
	MaxKeys int
	// MaxResponseHeaderBytes limits response heads; 0 means 64 KiB, as
	// http.Transport.MaxResponseHeaderBytes has a default, and a negative
	// limit is an invalid config.
	MaxResponseHeaderBytes int64
	// DisableKeepAlives uses each connection for one request only, so
	// that Dial sees every request, such as to choose a backend per
	// client.
	DisableKeepAlives bool
	// HTTP2 speaks HTTP/2 to the backend: over TLS when the backend
	// offers it by ALPN, else HTTP/1.1; without TLS, h2c with prior
	// knowledge. Upgrades such as WebSockets always use HTTP/1.1.
	HTTP2 bool
}

// DialFunc connects to a backend for a request. A connection is reused by
// later requests of the same upstream unless keep-alives are disabled, so
// DialInfo describes the request that needed it. Return a *StatusError to
// answer with a status of your choice, such as 503 when a backend is
// offline; a timeout answers 504 and any other error 502.
type DialFunc func(ctx context.Context, d DialInfo) (net.Conn, error)

// DialInfo describes the request that needs a new backend connection.
type DialInfo struct {
	// Transport is the final policy selected for the attempt.
	Transport Transport
	Upstream  string
	// Key is what Proxy.Pick returned for the attempt, else "".
	Key string
	// Addr is Upstream.Addr.
	Addr  string
	Route string
	// Host is the host the client asked for, without its port.
	Host string
	// Client is the client, as Config.Resolver finds it, else the TCP
	// peer; it is invalid when the peer's address is not an IP address.
	Client netip.AddrPort
	// TLS reports whether the request came over TLS.
	TLS bool
}

// StatusError is an error that a DialFunc returns to answer the request
// with Status.
type StatusError struct {
	Status int
	Err    error
}

func (e *StatusError) Error() string {
	if e.Err == nil {
		return fmt.Sprintf("httproute: status %d", e.Status)
	}
	return fmt.Sprintf("httproute: status %d: %v", e.Status, e.Err)
}

func (e *StatusError) Unwrap() error { return e.Err }

// BasicAuth requires HTTP Basic authentication (RFC 7617). Requests
// without valid credentials get 401 Unauthorized with a challenge for
// Realm. The Authorization field goes on to a backend; a request rule
// "Authorization: ${unset}" removes it. All Routers of the process together
// hash at most as many passwords at once as GOMAXPROCS was at its start.
type BasicAuth struct {
	// Realm names the protected space; empty means "restricted".
	Realm string
	// Users maps user names to hashes from HashPassword. Every check
	// costs as many rounds as the hash with the most, also for unknown
	// users, so that response times do not tell which users exist.
	Users map[string]string
	// Verify, if set, checks credentials instead of Users, such as
	// against a store of the caller's. It must not block for long.
	Verify func(r *http.Request, user, password string) bool
	// Allow, if set, is asked for every request whose credentials are
	// valid, also when they were remembered from an earlier request, and
	// refuses it with 401 when it returns false: a check of the account,
	// such as whether it has expired or been disabled, that takes effect
	// at once although the credentials stay remembered for CacheTTL. It
	// sees no password and must be cheap.
	Allow func(r *http.Request, user string) bool
	// CacheSize bounds the credentials of Users remembered as verified,
	// the least recently used dropped first; 0 means 1024. It has no
	// unlimited setting: a negative size is an invalid config, and
	// DisableCache remembers none.
	CacheSize int
	// DisableCache remembers no credentials: each request is verified.
	DisableCache bool
	// CacheTTL is how long verified credentials are remembered; 0 means
	// five minutes, and a negative value is an invalid config, as
	// credentials must not be remembered for ever.
	CacheTTL time.Duration
}

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalidConfig, fmt.Sprintf(format, args...))
}

func validRedirectStatus(s int) bool {
	switch s {
	case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther,
		http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
		return true
	}
	return false
}

// isToken reports whether s is an HTTP token, as method and field names are.
func isToken(s string) bool {
	return httphead.ValidFieldName(s)
}

// isCleanPath reports whether p is a clean absolute path, as request paths
// are resolved, keeping a trailing slash.
func isCleanPath(p string) bool {
	if p == "" || p[0] != '/' {
		return false
	}
	return httphead.CleanDecodedPath(p) == p
}
