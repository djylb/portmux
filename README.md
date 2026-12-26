# portmux

Serve multiple protocols on one port by sniffing the first bytes of each
connection — HTTP/1, h2c, TLS (SNI/ALPN/JA4), PROXY protocol, SSH, SOCKS,
Minecraft Java Edition, databases and custom prefixes — and routing them to separate `net.Listener`s
or handlers. Routes, limits and options change while serving.

Requires Go 1.26. Besides the standard library it uses only
[netx](https://github.com/djylb/netx) for HTTP and PROXY protocol headers and
[timeshim](https://github.com/djylb/timeshim) as its injectable clock.

## Install

```bash
go get github.com/djylb/portmux
```

## Packages

| Package               | Contents                                                                   |
|-----------------------|----------------------------------------------------------------------------|
| `portmux`             | Mux, routes, entries, matchers, filters, delivered connections, text rules |
| `portmux/hostmatch`   | `Set` and `Map` of host name patterns such as `*.example.com`              |
| `portmux/ipmatch`     | `Set` of IP prefixes, for block lists and networks                         |
| `portmux/udpsniff`    | UDP protocol detection and QUIC ClientHello reassembly                     |
| `portmux/tlshello`    | TLS ClientHello parser                                                     |
| `portmux/fingerprint` | JA4 and JA3 fingerprints of ClientHellos, and filters by them              |
| `portmux/httproute`   | HTTP request routing: reverse proxy, redirects, header rules, error pages  |

A program carries only the packages it imports: the tool packages work without
a Mux, `fingerprint` and `udpsniff` import hash functions, and only `httproute` imports
`net/http` and `crypto/tls`.

### Migrate from `portmux/httphead`

Import `github.com/djylb/netx/httphead`. `Conn.HTTPRequest`,
`Conn.HTTP2Request`, `Input.HTTPRequest`, `Input.HTTP2Request`, and the two
request fields on `Event` now expose `*httphead.RoutedRequest`. Use that type
for custom `HTTPFilter.Match` methods, `HTTPFilterFunc` callbacks, and explicit
type arguments to filter combinators.

Use `ScanRequest` for one-shot HTTP/1.x parsing and `ParseHTTP2` for h2c.
On a routed request, use `Target` for the raw request target and
`Header.Get` or `Header.All` to read fields. `Header` retains the wire Host
field when present, while `Host` is the authority selected for routing. Use
`hostmatch.NormalizeHost(req.Host)` in place of `req.Name()`. `Query()`
returns a fresh map. Treat requests returned by portmux as read-only.

## Usage

```go
package main

import (
	"crypto/tls"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"time"

	"github.com/djylb/portmux"
)

func main() {
	m := portmux.New()

	// Routes with equal priority are tried in the order they were added.
	agents := m.Listen(portmux.Prefix("AGENT/1\n"))
	admin := m.Listen(portmux.TLS(portmux.SNI("admin.example.com")))
	site := m.Listen(portmux.TLS())
	web := m.Listen(portmux.HTTP1())
	ssh := m.Listen(portmux.SSH(), portmux.Silent(2*time.Second))

	cert, err := tls.LoadX509KeyPair("cert.pem", "key.pem")
	if err != nil {
		log.Fatal(err)
	}
	config := &tls.Config{Certificates: []tls.Certificate{cert}}

	go serveHTTP(tls.NewListener(admin, config), http.FileServer(http.Dir("admin")))
	go serveHTTP(tls.NewListener(site, config), http.FileServer(http.Dir("www")))
	go serveHTTP(web, http.RedirectHandler("https://example.com/", http.StatusMovedPermanently))
	go forward(agents, "127.0.0.1:9000")
	go forward(ssh, "127.0.0.1:22")

	ln, err := net.Listen("tcp", ":443")
	if err != nil {
		log.Fatal(err)
	}
	log.Fatal(m.Serve(ln))
}

func serveHTTP(l net.Listener, h http.Handler) {
	s := &http.Server{Handler: h, ReadHeaderTimeout: 5 * time.Second}
	if err := s.Serve(l); err != nil && !errors.Is(err, net.ErrClosed) {
		log.Print(err)
	}
}

func forward(route *portmux.Route, addr string) {
	for {
		c, err := route.AcceptConn()
		if err != nil {
			log.Print(err)
			return
		}
		go forwardConn(c, addr)
	}
}

func forwardConn(c *portmux.Conn, addr string) {
	defer func() { _ = c.Close() }()
	upstream, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		log.Print(err)
		return
	}
	defer func() { _ = upstream.Close() }()
	backend, ok := upstream.(*net.TCPConn)
	if !ok {
		log.Printf("unexpected upstream connection type %T", upstream)
		return
	}

	done := make(chan struct{})
	go func() {
		copyHalf(backend, c)
		close(done)
	}()
	copyHalf(c, backend)
	<-done
}

type halfConn interface {
	net.Conn
	CloseWrite() error
}

// Half-close at EOF so the peer can still send its response.
func copyHalf(dst halfConn, src net.Conn) {
	_, err := io.Copy(dst, src)
	if err == nil {
		err = dst.CloseWrite()
	}
	if err == nil {
		return
	}
	log.Print(err)
	_ = dst.Close()
	_ = src.Close()
}
```

- Every route is a `net.Listener`. Its `Accept` returns a `*portmux.Conn` that
  replays the sniffed bytes first, so servers see the stream from its first
  byte.
- Routes are tried by priority and then in the order they were added; while a
  route still needs bytes, the routes after it wait. A connection that no route
  takes is closed.
- Routing happens once per connection: a keep-alive HTTP connection stays on
  the route of its first request.

## Matchers

### Client openings

Each protocol matcher looks at bytes the client sends first. The last
column shows where a reply from the server limits what can be routed.

| Matcher | What must arrive | Requested name | When a server reply matters |
|---|---|---|---|
| `TLS(...)` | ClientHello, possibly across records | SNI | Application data follows the handshake |
| `HTTP1(...)` | First HTTP/1.x request head | Host or request authority | Client sends the head first |
| `HTTP2Preface()` | Cleartext HTTP/2 preface | None | Use for clients waiting for SETTINGS |
| `HTTP2(...)` | Preface, SETTINGS and first request headers | Authority or Host | Requires headers before server SETTINGS |
| `HTTP2(GRPC())` | HTTP/2 POST with one native gRPC content type | Same as HTTP/2 | Same SETTINGS limitation |
| `Minecraft(...)` | Java handshake or legacy list ping | Server name when present | Old short pings wait for a reply |
| `XMPP()` | XML stream opening tag with validated namespaces | Unqualified `to` domain, XML references decoded | Features and STARTTLS follow |
| `RTSP()` | Complete RTSP/1.0 or RTSP/2.0 request line | Absolute URI host | `OPTIONS *` may wait for a reply without giving a name |
| `RESP()` | Complete Redis command array of bulk strings | None | Client sends the array first |
| `AMQP()` | Eight-byte 0-9-1 or 1.0 header, including 1.0 TLS and SASL negotiation | None | The virtual host comes after negotiation |
| `STOMP()` | CONNECT or STOMP through NUL with a host and an offer of 1.1 or 1.2 | Virtual host only if it is a host name | Client sends the frame first |
| `Git()` | Initial git:// service pkt-line | Optional host parameter | Server advertises refs or capabilities afterwards |
| `OPCUA()` | OPC UA TCP HEL with an opc.tcp endpoint URL | Endpoint host | Client waits for ACK |
| `SSH()` | Client identification prefix | None | Some clients wait for the server banner |
| `SOCKS4()`, `SOCKS5()` | SOCKS4/4a request or SOCKS5 greeting | None | SOCKS5 waits for method selection |
| `PostgreSQL()` | Startup, cancel or encryption request header | None | Encryption requests need a reply before startup |
| `MQTT()`, `RDP()` | MQTT CONNECT protocol and level or X.224 request header | None | Client starts negotiation |
| `OpenVPN()`, `DNS()` | TCP reset packet header or TCP query header | None | Client sends the opening packet first |

`Domain()` accepts any nonempty requested name. `Domain(patterns...)`,
`ResolveDomain` and `ResolveHosts` share `Input.RequestedName` across all
the protocols above. The same normalized name reaches `Conn.RequestedName`
and `Event.Name`. A custom matcher can override it with `SetRequestedName`.
Use ASCII A-labels for international domains. Treat all names as
client-supplied routing hints.

Use `And(RTSP(), Domain(pattern))` to bind a name to one protocol.
The text form uses the same calls, for example `And(XMPP(), Domain("chat"))`.
For a resolver, `Input.RTSPRequest()`, `GitRequest()`, `STOMPConnect()` and
`OPCUAHello()` return a read-only parsed head and a `Result`. The corresponding
`Conn` methods return the head if parsed. RTSP exposes the original URI and
decoded path without its query. Git exposes the service and repository
path. STOMP keeps the virtual host value even for a path-like name.
Avoid logging whole URLs or paths when they can contain private data.

RTSP requires a standard method, an absolute RTSP URI or an OPTIONS
asterisk, and a version followed by CRLF. Some clients leave the user
name and password in the URI, so do not log it.
HTTP and SIP also use OPTIONS. HTTP CONNECT and STOMP CONNECT differ
on the first line. RESP excludes inline commands, null arguments and
non-printable command names. The first command must fit the sniff limit.
The gRPC filter accepts `application/grpc` and `application/grpc+codec`,
excluding gRPC-Web. For traffic inside TLS, route by SNI or terminate
TLS before inspecting the application protocol.

### Other matchers

| Matcher                                       | Matches                                                    |
|-----------------------------------------------|------------------------------------------------------------|
| `Prefix(p...)`, `Regexp(re, n)`               | The first bytes                                            |
| `Domain(patterns...)`                         | The requested name from any supported protocol             |
| `Silent(d)`                                   | Clients that sent nothing for d, as server-first protocols |
| `RemoteIP(prefixes...)`, `RemoteIPFunc(fn)`   | Client addresses, from a fixed or a changing list          |
| `LocalIP(prefixes...)`, `LocalIPFunc(fn)`     | The address the client connected to                        |
| `LocalPort(ports...)`                         | The port the client connected to                           |
| `AnyBytes()`, `Always()`                      | Any client that sent a byte; every connection, unread      |
| `And`, `Or`, `Not`                            | Combinations, nested in any way                            |
| `MatcherFunc`, `Named(name, m)`               | Your own logic, with a description for `Snapshot`          |

| Filters of | Filters                                                                                                            |
|------------|--------------------------------------------------------------------------------------------------------------------|
| HTTP       | `Host`, `HostRegexp`, `Path`, `PathPrefix`, `PathRegexp`, `Method`, `Header`, `HeaderRegexp`, `Query`, `WebSocket`, `GRPC` |
| TLS        | `SNI`, `SNIRegexp`, `ALPN`, `MinTLSVersion`, `fingerprint.MatchJA4`, `fingerprint.MatchJA3`                        |

- For HTTP, TLS and Domain, host patterns include an exact name;
  `*.example.com`, any name below example.com at any depth (`a.b.example.com`
  too) but not example.com itself; `.example.com`, example.com and every
  name below it; `*`, any name; and `""`, a hello or request without a name.
  No other wildcards exist: `*a.example.com`, `api-*.example.com` and
  `a.*.com` are refused: `hostmatch.CheckPattern` reports them, and
  `Host`, `SNI`, `Domain`, `hostmatch.NewSet` and `hostmatch.Map.Set` panic
  on them, so check patterns from configurations first; `ParseMatcher`
  and `httproute.Build` return errors. Note that a wildcard
  certificate covers one level only: `*.example.com` routes `a.b.example.com`
  but a certificate for `*.example.com` does not cover it. Names compare
  case-insensitively and without a trailing dot, and names with bytes that
  no host name has, such as `@` or any non-ASCII byte, match nothing.
  For legacy `*example.com`, use `example.com` and `*.example.com` so
  names such as `fooexample.com` cannot claim the route.
  `hostmatch.RewriteLegacyPattern` performs this rewrite and passes valid
  patterns through. For partial labels such as `api-*.example.com`, list
  the intended exact hosts to avoid admitting unrelated names.
- Paths are decoded and resolved as servers resolve them, so `/public/../admin/`
  is `/admin/`, a path with a control character once decoded is ruled out, and `PathPrefix("/api")` matches `/api` and `/api/v1` but not
  `/apis`.
- Each protocol is parsed once per connection, incrementally, however many
  routes look at it.
- Address matchers and `Silent` decide without bytes, which routes protocols in
  which the server speaks first. A matcher of your own that waits for
  silence implements `Silencer` and reads `Input.Elapsed`.

A matcher of your own reads what is known about the connection from an
`Input`:

```go
// acmeTLS matches TLS-ALPN-01 challenges of an ACME certificate authority.
var acmeTLS = portmux.MatcherFunc(func(in *portmux.Input) portmux.Result {
	hello, res := in.ClientHello()
	if res != portmux.Match {
		return res // NeedMore until the hello is complete, NoMatch for other protocols
	}
	if slices.Contains(hello.ALPN, "acme-tls/1") {
		return portmux.Match
	}
	return portmux.NoMatch
})
```

Matchers return `NeedMore` until they can decide, and their decisions must be
final: a longer input must get the same answer. They must not block. A parser
of your own can keep its state between calls on one connection with
`Input.SetValue` and `Input.Value`, as the built-in parsers do.

### Minecraft Java Edition

Use `m.Listen(portmux.Minecraft(name))` for each server. Register exact
names before wildcard routes, then `Minecraft()` for a default server if
wanted. A leading `*.` covers **one** label here. No other wildcard, empty
pattern or leading dot is accepted. You can share the listener with TLS,
HTTP and SSH. Put Minecraft before OpenVPN if using both, since some
lengths and protocol versions also look like its three-byte reset header.

`in.MinecraftHandshake()` returns the parsed handshake and a `Result` for
a resolver. After matching, `conn.MinecraftHandshake()` and
`Event.MinecraftHandshake` expose the same fields. `ServerName` contains
the lowercase ASCII name without a trailing dot or IPv6 brackets. Use
A-labels for international names. The matcher checks the whole frame,
including the status, login or transfer intent. It ignores data after a
NUL and, from 26.4, properties after `?` for routing. All bytes are
replayed unchanged. Treat the name as an untrusted routing hint.

For a non-default public port, point each name's `_minecraft._tcp` SRV
record at that same name and publish its address records. A client may
send the SRV target in place of the name the player entered.

Legacy 1.6 pings carry a host. Older `FE` and `FE 01` pings have none and
can start longer packets. Only `Minecraft()` accepts them, at EOF or the
sniff deadline (or final input to `SetBytes`). Reaching the byte limit
alone cannot identify one. Set a finite sniff timeout shorter than the
client's wait if serving such pings. This TCP matcher does not handle
Bedrock Edition.

## Combining Conditions

```go
func combine(m *portmux.Mux, office netip.Prefix) {
	// Every subdomain except two, and nothing under /internal/.
	m.Listen(portmux.HTTP1(
		portmux.Host("*.example.com"),
		portmux.NoneOf(portmux.Host("admin.example.com", "db.example.com"), portmux.PathPrefix("/internal/")),
	))
	// (api.example.com AND /v1/) OR status.example.com.
	m.Listen(portmux.HTTP1(portmux.AnyOf(
		portmux.AllOf(portmux.Host("api.example.com"), portmux.PathPrefix("/v1/")),
		portmux.Host("status.example.com"),
	)))
	// The admin site over TLS 1.2 or newer, from the office only.
	m.Listen(portmux.And(
		portmux.RemoteIP(office),
		portmux.TLS(portmux.SNI("admin.example.com"), portmux.MinTLSVersion(tls.VersionTLS12)),
	))
}
```

| Level                                   | OR                                   | AND                      | NOT      |
|-----------------------------------------|--------------------------------------|--------------------------|----------|
| Values of one filter or address matcher | `Host("a", "b")`, `RemoteIP(p1, p2)` |                          |          |
| Filters of one protocol                 | `AnyOf`                              | the filter list, `AllOf` | `NoneOf` |
| Matchers of any kind                    | the route's matcher list, `Or`       | `And`                    | `Not`    |

`NoneOf` excludes within a protocol: `HTTP1(NoneOf(Host("a")))` matches HTTP
requests for other hosts, while `Not(HTTP1(Host("a")))` also matches
everything that is not HTTP.

## Routes

```go
// setup adds a block list, a route, a reject route and a fallback at once.
func setup(m *portmux.Mux, blocked []netip.Prefix) error {
	return m.Batch(func(b *portmux.Batch) error {
		for _, cfg := range []portmux.RouteConfig{
			{Name: "blocklist", Priority: 100, Reject: true, Matchers: []portmux.Matcher{portmux.RemoteIP(blocked...)}},
			{Name: "admin", Priority: 50, Matchers: []portmux.Matcher{portmux.Domain("admin.example.com")}},
			{Name: "web", Matchers: []portmux.Matcher{portmux.HTTP1(), portmux.TLS()}, MaxConns: 10000},
			{Name: "default", Fallback: true},
		} {
			if _, err := b.Add(cfg); err != nil {
				return err
			}
		}
		return nil
	})
}

// moveAdmin changes a route while serving; its listener keeps running.
func moveAdmin(m *portmux.Mux, host string) error {
	return m.Route("admin").SetMatchers(portmux.Domain(host))
}
```

- A `Reject` route closes what it matches; with address matchers it does so
  before reading. A `Fallback` route takes, after every other route, what they
  all ruled out and what stayed undecided until the sniff timeout.
- Matchers rule out what they cannot parse or find ambiguous, such as a
  request with two Host fields or a path that servers resolve differently, so
  a reject route does not see it and later routes may take it. Where reject
  routes guard the others, list what is allowed rather than what is not, and
  make the fallback a reject route too.
- `MaxConns` limits the connections a route has open at once, and
  `DispatchTimeout` and `MaxQueued` replace the entry's dispatch timeout and
  queue limit for a route whose server is slower to accept than the others.
- Routes can be added, changed with `SetMatchers`, `SetPriority`,
  `SetEntries`, `SetMaxConns`, `SetDispatchTimeout` and `SetMaxQueued`, and
  removed with `Close` at any time.
  `Batch` applies several changes at once, and `Batch.Routes` previews the
  order. Each change rebuilds the routing table, so make many changes, such
  as loading thousands of routes, in one `Batch`.
- Undecided connections use the current routes for every decision;
  connections waiting for a removed route's `Accept` are matched again.

## Entries

An entry names a group of listeners, so that ports and the services behind
them are set up apart: each listener serves an entry, and each route names the
entries it is offered on.

```go
func serveEntries(m *portmux.Mux) error {
	_, err := m.Add(portmux.RouteConfig{Name: "shop", Entries: []string{"web", "web-alt"},
		Matchers: []portmux.Matcher{portmux.Domain("shop.example.com")}})
	if err != nil {
		return err
	}
	// A dedicated port: each connection is handed over before any read.
	_, err = m.Add(portmux.RouteConfig{Name: "tunnel-9000", Entries: []string{"tcp-9000"},
		Matchers: []portmux.Matcher{portmux.Always()}})
	if err != nil {
		return err
	}
	// The public port gets stricter limits than the others.
	m.Entry("web").SetOptions(portmux.WithSniffTimeout(5*time.Second), portmux.WithBanPerClient(10, time.Minute, time.Hour))

	for entry, addr := range map[string]string{"web": ":443", "web-alt": ":8443", "tcp-9000": ":9000"} {
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			return err
		}
		go m.Entry(entry).Serve(ln)
	}
	return nil
}
```

- A route without entries applies to every entry, which suits block lists.
  Each entry has its own matching order and fallback; routes of other entries
  are never asked.
- `Route.SetEntries` moves a service to other ports without touching a
  listener, and closing a listener touches no route.
- `Entry.SetOptions` gives an entry options of its own on top of the Mux's,
  and `ResetOptions` drops them. An entry with its own per-client rate limit
  or ban rule counts its clients apart; a ban applies to every entry.
- `Input.Entry` and `Conn.Entry` name the entry, whatever a PROXY header says.

## Choosing Routes in Code

A resolver route picks the target route itself, as one rule ordered by
priority among the others:

```go
// tunnels binds host names to tunnel routes, which have no matchers and are
// reached only through the name table.
type tunnels struct {
	m     *portmux.Mux
	hosts hostmatch.Map[*portmux.Route]
}

func newTunnels(m *portmux.Mux) (*tunnels, error) {
	t := &tunnels{m: m}
	_, err := m.Add(portmux.RouteConfig{Name: "tunnels", Priority: 10, Resolve: portmux.ResolveDomain(&t.hosts)})
	return t, err
}

func (t *tunnels) add(pattern string) (*portmux.Route, error) {
	r, err := t.m.Add(portmux.RouteConfig{Name: "tunnel:" + pattern})
	if err == nil {
		t.hosts.Set(pattern, r)
	}
	return r, err
}

// resolveSites keeps an HTTPS and an HTTP route per name, and falls back to a
// wider pattern when a name has none for the protocol.
func resolveSites(sites *hostmatch.Map[[2]*portmux.Route]) portmux.ResolveFunc {
	return portmux.ResolveHosts(sites, func(in *portmux.Input, _ string, s [2]*portmux.Route) (*portmux.Route, bool) {
		if _, res := in.ClientHello(); res == portmux.Match {
			return s[0], s[0] != nil
		}
		if _, res := in.HTTPRequest(); res == portmux.Match {
			return s[1], s[1] != nil
		}
		_, res := in.HTTP2Request()
		return s[1], res == portmux.Match && s[1] != nil
	})
}
```

- A `ResolveFunc` sees everything about the connection and returns a route,
  `NeedMore` or `NoMatch`. Its matchers, if any, are conditions checked first.
- `hostmatch.Map` looks a name up by the most specific pattern: the exact name,
  then `.name` for the name itself, then the wildcards by the length of
  their suffix (`*.` before `.` on a tie), then `*`. `LookupFunc`
  and `Matches` fall back to wider patterns for policies of your own. Lookups
  take no lock, and allocate nothing for lowercase names and those that
  `Input` prepared. `Set`, `Delete` and `TryEdit`, which applies many changes
  at once, publish an immutable `hostmatch.Snapshot`. Check the result of
  `TryEdit`: `hostmatch.ErrEditConflict` means another writer committed first;
  a callback panic returns a `*hostmatch.PanicError`. Either error discards the batch.
  `Load` returns the current snapshot.
- `ResolveHosts` and `ResolveDomain` route connections by the name
  the client asks for, and protocols of your own by the name a matcher sets
  with `Input.SetRequestedName`. Paths are for the HTTP server behind the
  route.
- To replace the route of a name while serving, add the new route, point
  the name table to it, then close the old one: `ResolveHosts` passes closed
  routes over, so no connection reaches one.
- `Mux.Upsert` and `Batch.Upsert` add or change routes by name, keeping the
  listener of a route that stays, which suits reloading a configuration:
  upsert the routes it has, then remove the routes it no longer has.
  `SetHandler` and `SetResolve` change those of a route in place.

## Rules as Text

```go
// loadRule adds a route kept as text, as in a configuration file.
func loadRule(m *portmux.Mux, name, text string, office portmux.Matcher) error {
	names := &portmux.Names{Matchers: map[string]portmux.Matcher{"office": office}}
	matcher, err := portmux.ParseMatcher(text, names) // a *portmux.ParseError tells where it failed
	if err != nil {
		return err
	}
	_, err = m.Add(portmux.RouteConfig{Name: name, Matchers: []portmux.Matcher{matcher}})
	return err
}
```

Built-in rules within parser limits describe themselves in `ParseMatcher` syntax,
including the line-anchor semantics of POSIX regular expressions. Use
`FormatMatcher` to check a rule before saving its description. For custom rules, save the original text and reuse the same
`Names` on reload. `ParseMatcher` reads expressions such as
`And(office, TLS(SNI("*.example.com"), MinTLSVersion(1.2)))`, so the matchers
of routes can be stored and read back, next to the other settings of their
`RouteConfig`. `Names` supplies your own matchers and filters, also with
arguments; `fpnames.Register` (package `fingerprint/fpnames`) adds `JA4("...")` and `JA3("...")`.

## Delivery

```go
// serveTunnel serves connections in the goroutine that matched them,
// without an accept loop.
func serveTunnel(m *portmux.Mux, backend string) (*portmux.Route, error) {
	return m.Add(portmux.RouteConfig{
		Matchers: []portmux.Matcher{portmux.Prefix("TUNNEL/1\n")},
		Handler: func(c *portmux.Conn) {
			defer c.Close()
			b, err := net.Dial("tcp", backend)
			if err != nil {
				return
			}
			defer b.Close()
			go io.Copy(b, c)
			io.Copy(c, b)
		},
	})
}
```

- A route delivers to `Accept`, or to its `Handler`, which needs no accept loop
  and scales best for a busy route.
- A `Conn` carries what was parsed: `ClientHello`, `HTTPRequest`,
  `HTTP2Request`, `MinecraftHandshake`, `RTSPRequest`, `GitRequest`,
  `STOMPConnect`, `OPCUAHello`, `RequestedName`, `ProxyHeader`, the values that your
  matchers stored with `Input.SetValue` (`Conn.Value`), `Entry` and `Route`.
  It keeps half-close and the fast copy paths of the underlying connection.
- A panic in a matcher, resolver, PROXY policy or handler closes only its
  connection and is reported as a `*PanicError`.
- `Serve` runs for any number of listeners, and `ServeConn` routes a connection
  obtained elsewhere, without the admission of `Serve`: limits, bans and
  rates apply to connections that come through a `net.Listener` passed to
  `Serve`. `Shutdown` waits for pending connections to be routed; `Close`
  stops at once, after which `Add` and `Batch` return `net.ErrClosed`.
  Neither affects delivered connections.

A route is a `net.Listener`, so TLS can be terminated on it and what it
carries routed again by a second Mux, for example SOCKS and HTTP proxies
inside TLS on the same port as plain ones:

```go
// serveInsideTLS routes the plain connections of l, and those inside TLS
// with cert by the same routes.
func serveInsideTLS(l net.Listener, cert tls.Certificate, proxies func(*portmux.Mux)) error {
	outer, inner := portmux.New(), portmux.New()
	proxies(outer)
	proxies(inner)
	secure := outer.Listen(portmux.TLS())
	go inner.Serve(tls.NewListener(secure, &tls.Config{Certificates: []tls.Certificate{cert}}))
	return outer.Serve(l)
}
```

Connections of the inner Mux keep the client address of the outer one,
including one from a PROXY header. An `http.Server` behind the inner Mux
gets `*portmux.Conn`s rather than `*tls.Conn`s, so `Request.TLS` is nil; take
the state from the TLS connection under the Conn:

```go
type tlsStateKey struct{}

// tlsState puts the TLS state of a connection inside TLS in its requests'
// context, for handlers that need it, such as to set HSTS or Secure cookies.
func tlsState(ctx context.Context, c net.Conn) context.Context {
	if pc, ok := c.(*portmux.Conn); ok {
		if tc, ok := pc.NetConn().(*tls.Conn); ok {
			return context.WithValue(ctx, tlsStateKey{}, tc.ConnectionState())
		}
	}
	return ctx
}

// Then: srv := &http.Server{Handler: h, ConnContext: tlsState}, and in h,
// state, isTLS := r.Context().Value(tlsStateKey{}).(tls.ConnectionState).
```

## PROXY Protocol

```go
// behindLoadBalancer expects PROXY headers on the entry "lb", from the
// balancer's subnet only; TrustPeers(lb) does it for every entry.
func behindLoadBalancer(lb netip.Prefix) *portmux.Mux {
	trusted := portmux.TrustPeers(lb)
	return portmux.New(portmux.WithProxyProtocol(func(entry string, peer, local net.Addr) proxyproto.Policy {
		if entry != "lb" {
			return proxyproto.Ignore
		}
		return trusted(entry, peer, local)
	}))
}
```

Headers of version 1 and 2 are removed before matching, and their addresses are
what address matchers and the `Conn` see. Allow them only from trusted peers.
Per-client limits and bans apply to the sources in the headers; a trusted
peer is not banned for its own connections without a valid header, so that a
misconfigured balancer is not banned with every client behind it.

## Options

```go
func newPublicMux() *portmux.Mux {
	return portmux.New(
		portmux.WithSniffTimeout(5*time.Second),
		portmux.WithMaxPendingPerClient(32),
		portmux.WithRateLimitPerClient(20, 40),
		portmux.WithBanPerClient(10, time.Minute, 10*time.Minute),
		portmux.WithObserver(func(ev portmux.Event) {
			if ev.Err != nil {
				log.Printf("%s %s: %v", ev.Entry, ev.Remote, ev.Err)
			}
		}),
	)
}

// tighten lowers the limits while serving and returns the new settings.
func tighten(m *portmux.Mux) portmux.Config {
	m.SetOptions(portmux.WithMaxPendingPerClient(4), portmux.WithRateLimitPerClient(2, 4))
	return m.Config()
}
```

| Option                           | Default | Effect                                                                    | Per entry |
|----------------------------------|---------|---------------------------------------------------------------------------|-----------|
| `WithSniffTimeout(d)`            | 10s     | Time until a route matches, not counting a wait for a pending slot        | yes       |
| `WithDispatchTimeout(d)`         | 5s      | Time a matched connection waits for `Accept`                              | yes       |
| `WithMaxSniffBytes(n)`           | 16 KiB  | Bytes buffered for matching                                               | yes       |
| `WithMaxPending(n)`              | 4096    | Connections being matched; at the limit the oldest undecided is evicted   |           |
| `WithMaxPendingPerClient(n)`         | none    | Undelivered connections per client                                        | yes       |
| `WithRateLimitPerClient(r, b)`       | none    | New connections per second per client                                     | yes       |
| `WithRateLimitPerListener(r, b)` | none    | New connections per second per listener                                   | yes       |
| `WithBanPerClient(n, w, d)`          | none    | Bans for d a client with n failed connections within w                    | yes       |
| `WithMaxQueued(n)`       | 1024    | Matched connections waiting for one route's `Accept`                      | yes       |
| `WithObserver(fn)`               | none    | Called with an `Event` for every connection delivered or closed           |           |
| `WithProxyProtocol(policy)`      | none    | PROXY protocol v1/v2 per entry and peer                                   |           |
| `WithClientPrefix(v4, v6)`       | 32, 64  | Networks counted as one client by the per-client limits and bans          |           |
| `WithClientRecords(n, full)`     | 65536, fail open | Clients each rate and ban table holds (negative: no limit), and what a full one does: `FullFailOpen`, `FullFailClosed` or `FullEvictOldest` | |
| `WithClock(c)`                   | system  | Time of bans, rate limits and close events; `timeshim.Fake` in tests      |           |
| `WithCloseEvents(on)`            | off     | An `Event` when a delivered connection closes, with duration and bytes    |           |

- `SetOptions` changes options while serving; `Config` reads them back, and
  `Entry.Config` the settings of an entry.
- Clients are IPv4 addresses and IPv6 /64 networks, or the networks of
  `WithClientPrefix`, of the TCP peer, or of the source in the PROXY header of
  a peer that `WithProxyProtocol` lets send one, so that a load balancer is
  not limited or banned for its clients. Failed
  connections that count toward bans matched no route, timed out, hit a reject
  route or sent an invalid PROXY header or none where one is required;
  `Mux.Ban`, `BanPrefix`, `Unban` and `UnbanPrefix` act by hand; `Unban`
  lifts the bans of every network that holds the address, such as a /24
  banned under a shorter prefix.
- A matched connection waiting for `Accept` holds no pending slot: the queue
  of its route, `WithMaxQueued` and `RouteConfig.MaxQueued`, and the dispatch
  timeout bound those. In a `RouteConfig`, a zero `DispatchTimeout` or
  `MaxQueued` keeps the entry's setting and a negative one removes the limit,
  while a zero `MaxConns` means no limit.
- `Entry.ResetOptions` drops one or all of an entry's settings, `Mux.Entries`
  lists the entries in use, which catches a misspelt name, and
  `Config.Options` turns settings read back into options again.
- An `Event` carries the name the client asked for, what matchers parsed and
  stored (`Event.Value`) and the TCP peer, for logs and fingerprints, and
  reports with `Banned` the failure that banned its client. With
  `WithCloseEvents(true)` the observer also hears when a delivered connection
  is closed, how long it was open and how many bytes it carried.
- Rejected connections are reported with `ErrNoMatch`, `ErrRefused`,
  `ErrSniffTimeout`, `ErrDispatchTimeout`, `ErrEvicted`, `ErrPendingLimit`,
  `ErrRateLimited`, `ErrBanned`, `ErrQueueFull`, `ErrConnLimit`,
  `ErrRouteClosed`, `ErrEntryMismatch`, a `*PanicError`, the `proxyproto`
  errors or read errors. Route configurations that are not valid fail with
  errors that wrap `ErrInvalidRoute`.

## Status

```go
func printStatus(m *portmux.Mux) {
	snap := m.Snapshot()
	for _, r := range snap.Routes {
		fmt.Printf("%-12s prio=%-4d matched=%d open=%d %s\n", r.Name, r.Priority, r.Matched, r.Open, strings.Join(r.Matchers, " | "))
	}
	for _, l := range snap.Listeners {
		fmt.Printf("%-8s %s accepted=%d rejected=%d\n", l.Entry, l.Addr, l.Stats.Accepted, l.Stats.Rejected)
	}
}
```

`Snapshot` returns the routes in matching order, the listeners and the
counters at one moment, and `Stats` breaks rejected connections down by
reason. `Mux.Bans` lists the banned clients.

## Security

| Threat                                              | Handling                                                                                        |
|-----------------------------------------------------|-------------------------------------------------------------------------------------------------|
| Scans, garbage, data too short and then silence     | Ruled out at the first impossible byte; sniff timeout; bans                                     |
| Floods of idle or slow connections                  | The pending limit, evicting the oldest undecided connection                                     |
| Floods from one client or from many                 | Rate and pending limits per client, rate limit per listener                                     |
| Heads in tiny pieces, many TLS records, HPACK bombs | Incremental parsing; bounded head and header sizes                                              |
| Ambiguous requests and names                        | Duplicate Host headers or SNI names, folded headers, control characters and names with `@` fail |
| Spoofed client addresses                            | PROXY headers only from peers the policy trusts                                                 |
| A stalled server on one route                       | Queue limit and dispatch timeout per route                                                      |
| Known scanner TLS libraries                         | A reject route with `TLS(fingerprint.MatchJA4(...))`                                            |

portmux sees established TCP connections only: SYN floods are for the kernel,
and delivered connections are the servers' to limit.

## HTTP Routing

`httproute` routes the requests on the connections that routes hand over, as
a reverse proxy does: by host, path, method and header fields, to a backend
that your dial function reaches, to a redirect or to a fixed response.

```go
// serveSites routes the HTTP and HTTPS connections of m by request.
func serveSites(m *portmux.Mux, config *tls.Config, dial httproute.DialFunc) (*httproute.Router, error) {
	headers, err := httprewrite.ParseRules(`
X-Real-IP: ${remote_addr}
X-Forwarded-Proto: ${scheme}
`, httproute.Vars())
	if err != nil {
		return nil, err
	}
	table, err := httproute.Build(httproute.Config{
		Upstreams: []httproute.Upstream{{Name: "app", Dial: dial, ResponseHeaderTimeout: 30 * time.Second}},
		Routes: []httproute.Route{
			{Name: "api", Hosts: []string{"*.example.com"}, Path: "/api", RedirectHTTPS: &httproute.HTTPSRedirect{},
				Proxy: &httproute.Proxy{Upstream: "app", ReplacePath: "/"}, RequestHeaders: headers},
			{Name: "old", Path: "/old", Redirect: &httproute.Redirect{
				To: httprewrite.MustCompile("https://${host}/new/${path_rest}", httproute.Vars()), Status: 301}},
			{Name: "health", Path: "/healthz", Respond: &httproute.Respond{Body: []byte("ok")}},
		},
		ErrorPages: map[int]httproute.ErrorPage{502: {Body: []byte("<h1>Backend down</h1>")}},
	})
	if err != nil {
		return nil, err
	}
	router := httproute.New(httproute.Options{})
	if err := router.Update(table); err != nil {
		return nil, err
	}
	_, err = m.Add(portmux.RouteConfig{Name: "https", Matchers: []portmux.Matcher{portmux.TLS()},
		Handler: func(c *portmux.Conn) { _ = router.ServeConn(tls.Server(c, config)) }})
	if err != nil {
		return nil, err
	}
	_, err = m.Add(portmux.RouteConfig{Name: "http", Matchers: []portmux.Matcher{portmux.HTTP1()},
		Handler: func(c *portmux.Conn) { _ = router.ServeConn(c) }})
	return router, err
}
```

Of the routes whose host patterns match the request, and whose `Methods` and
`Headers` fit it, the router takes:

1. a route whose `Exact` path is the request's path;
2. else the first route whose `PathRegexp` (Go `regexp`, linear time)
   matches it;
3. else the route with the longest `Path` prefix, by whole segments: `/api`
   takes `/api`, `/api/v1` and `/api;v=1` but not `/apix`; `/api/` takes
   only paths below it; `/api*` is a prefix of bytes and also takes `/apix`.

Within a level, the most specific host pattern wins, as `hostmatch.Map`
ranks them: the exact name, then the longer wildcard suffix
(`*.api.example.com` before `*.example.com`), then `*`; then the route
listed first. `Hosts: ["*"]` is the same as no `Hosts`: it takes requests
without a host too. `PathRegexp` is unanchored:
`/admin` matches `/public/admin-ui`, so write `^/admin$` for whole paths.

| Routes                                                      | Request                | Route                      |
|-------------------------------------------------------------|------------------------|----------------------------|
| `a.example.com` `/`, `*.example.com` `/api`                 | `a.example.com/api/x`  | `*.example.com` `/api`     |
| `a.example.com` `/api`, `*.example.com` `/api`              | `a.example.com/api`    | `a.example.com` `/api`     |
| `.example.com` `/`, `*` `/`                                 | `example.com/`         | `.example.com` `/`         |
| `*.example.com` `= /login`, `a.example.com` `/login`        | `a.example.com/login`  | `*.example.com` `= /login` |
| `a.example.com` `~ ^/u/\d+$`, `*.example.com` `~ ^/u/`      | `a.example.com/u/x`    | `*.example.com` `~ ^/u/`   |
| `*` `/img*`, `*` `/`                                        | `x.org/img2/a.png`     | `*` `/img*`                |
| `a.example.com` `/` with `Methods: POST`, `*` `/`           | `GET a.example.com/`   | `*` `/`                    |

Paths are decoded and resolved as `httphead.CleanPath` does: requests
whose path servers read differently, or that holds a control character once
decoded, get 400, and so do hosts that are not ASCII host names. The
backend gets the path the route was chosen by, with the client's escapes
where they fit, unless `Proxy.SendRawPath` is set. `CaseInsensitivePath`
compares literal paths with ASCII case folding. Specify regexp case matching in the
expression. `TLS` filters on whether the request came
over TLS, by the connection or a trusted proxy alone. `Build` refuses
routes that match the same requests as one before them for a host, and
routes that one before them hides entirely.

- `Build` checks a `Config` and returns an immutable `Table`; `Table.With`
  adds, replaces and removes routes and upstreams by name and returns a new
  `Table`, compiling only the host patterns it touches, so one change is
  cheap in a table of any size. `Update` replaces the table while serving,
  and requests keep the table they were matched with. Upstreams whose
  transport settings stay the same keep their idle connections. TLS upstreams
  keep their pool only when the compiled upstream is reused, as with an
  unchanged upstream in `Table.With`. Rebuilding it starts a fresh TLS pool.
- A `DialFunc` gets the request's context and a `DialInfo` with the route,
  host and client; it is where load balancing goes. A `*StatusError` it
  returns sets the status, such as 503 for a backend that is offline;
  other errors give 502 and timeouts 504. A connection serves later
  requests of the upstream unless `DisableKeepAlives` is set.
- `Proxy.Pick` chooses a backend per request, such as a member of a group
  with sticky sessions, and returns a key for it: the upstream pools
  connections per key, and `Dial` gets it as `DialInfo.Key`. A key keeps
  memory only while it has connections; above `Upstream.MaxKeys` (1024)
  the idle connections of the least recently used key are closed. A
  `*StatusError` from `Pick` sets the status as from a `DialFunc`.
- `Proxy.Retry` sends a request again when an attempt fails before any of
  its response reached the client, up to `Retry.Attempts` (2) attempts.
  `Pick` gets the failed attempts and chooses the next backend, one they
  did not use; without `Pick` the retry goes to the upstream again, on
  any connection of its pool. An attempt that got no connection is retried for any method;
  one that did only for idempotent methods or with an `Idempotency-Key`
  field. A body goes again only while what was sent of it fits
  `Retry.MaxBodyBytes` (0: none), kept as it is sent, never read ahead.
  A `*StatusError` from `Dial` is final. `Retry.Response` may also pass
  over a response, such as a 503, under the same rules; if `Pick` finds no
  other backend, that response goes to the client.
- Header rules, redirect targets, `Proxy.PathTemplate` and the `${...}` of
  error pages are `httprewrite` variables, its own and those of `Vars`:
  `route`, `route_path`, `path_rest`, `match_1` to `match_9` (the groups
  of a `PathRegexp`) and `request_id`. Error pages escape values for HTML.
  A rule on `Host` rewrites the host; without one the client's goes on.
  Forwarding fields that clients send are dropped; rules add them, with
  the client that `Config.Resolver` finds behind trusted proxies.
- `Upstream.Addr` alone is enough to dial a backend over TCP. With `TLS`,
  the server name is `ServerName`, else the name in `Addr`, else the
  outgoing Host. `HTTP2` speaks HTTP/2 by ALPN over TLS and h2c without it,
  upgrades staying on HTTP/1.1; `ProxyProtocol` sends a PROXY header of
  version 1 or 2 with the client's address on each connection.
- `Route.BasicAuth` checks Basic credentials against hashes from
  `HashPassword` (PBKDF2-HMAC-SHA256 in a self-describing form), or a
  `Verify` function of yours. Verified credentials are remembered for
  `CacheTTL`, at most `CacheSize` of them (1024; `DisableCache` remembers
  none), with the least recently used dropped first. Unchanged routes in
  tables derived by `With` share their credential cache. Built-in verifiers
  share a process-wide budget set by the initial `GOMAXPROCS`. `Allow` is asked for
  every request with valid credentials, remembered ones too, so that an
  account that expires or is disabled is refused at once.
- Upgrades are limited to `Route.Upgrades`, `websocket` by default; other
  Upgrade fields and `HTTP2-Settings` are removed, so that no h2c upgrade
  gets past the routes. Plain CONNECT gets 405; WebSockets over HTTP/2
  (extended CONNECT) are routed by their path and passed to the backend
  over HTTP/1.1. `net/http` accepts them when the program starts with
  `GODEBUG=http2xconnect=1`.
- `Config.AbortNoRoute` closes the connection, or resets the HTTP/2
  stream, instead of answering 404 when no route matches.
- `${request_id}` is the `X-Request-Id` of a trusted proxy, else random.
- `Route.UpgradeIdleTimeout` closes upgraded connections, such as
  WebSockets, that carry nothing for a while.
- Settings: the zero value of a field selects its default, a safe bound for
  timeouts and limits unless the field says otherwise; a negative timeout
  means no timeout, as for `http.Server.IdleTimeout`; other negative values
  are an invalid config unless the field gives them a meaning.
  `Upstream.MaxIdleConns` and `IdleConnTimeout` default to 64 and 90 s,
  unlike `http.Transport`, where 0 means no limit.
  Zero leaves `Upstream.ResponseHeaderTimeout`, `Route.UpgradeIdleTimeout`
  and `Route.MaxRequestBody` unlimited.
- Hop-by-hop fields are removed; upgrades such as WebSocket, trailers,
  `Expect: 100-continue` and streaming responses pass through. With "h2" in
  the TLS config's `NextProtos`, clients may use HTTP/2.
- `ServeConn` serves a connection that a route hands over, plain or as a
  `*tls.Conn`; `Serve` serves a listener such as a route; the Router is
  also an `http.Handler`. A connection that wraps a TLS connection and has
  a `NetConn` method, such as a `*portmux.Conn` of a nested Mux, gives its
  requests the TLS state. `Route.Wrap` adds authentication, limits or
  metrics of your own, and `Options.Observer` reports every request.
- `Shutdown` and `Close` end upgraded connections too and wait for the
  requests in progress to return.

## Without a Mux

| Function                                                        | Use                                                       |
|-----------------------------------------------------------------|-----------------------------------------------------------|
| `Peek(c, m, sniffOpts...)`, `PeekAny(c, ms, sniffOpts...)`      | Sniff one connection, and tell which matcher took it      |
| `NewPeeker(ms, sniffOpts...)`, `Peeker.Peek(c)`                 | `PeekAny` with its matchers prepared once                 |
| `Peeker.PeekUntil(c, deadline)`                                 | Share a deadline across several peeks on one connection  |
| `tlshello.Parse`, `httphead.ScanRequest`, `httphead.ParseHTTP2` | Parse the first bytes of a connection                     |
| `httphead.CleanPath`, `httphead.HasPathPrefix`                  | Resolve request paths and compare them as routes do       |
| `tlshello.Scanner`, `httphead.Scanner`, `httphead.HTTP2Scanner` | Parse as bytes arrive                                     |
| `fingerprint.JA4`, `fingerprint.JA3`                            | Fingerprint a client's TLS library                        |
| `hostmatch.Set`, `hostmatch.Map`, `ipmatch.Set`                 | Match host names and IP addresses as the routes do        |
| `NewInput`, `ParseMatcher`                                      | Run matchers on bytes of your choice; read them from text |

Pass the same absolute deadline to each `PeekUntil` call, for example
before and after a TLS handshake. Each call stops at the earlier of that
deadline and its own sniff timeout. A zero deadline is equivalent to
`Peek`. An expired deadline returns `ErrSniffTimeout` without reading.
Use the returned `*Conn` for the next step, even on a miss or timeout,
to replay the bytes already read. Both methods clear any read deadline
they set. Bound the handshake separately.

Parsers return `io.ErrUnexpectedEOF` while the bytes are incomplete.
`tlshello` reports invalid input with `ErrInvalid`. For HTTP,
`httphead` distinguishes malformed input, unsupported versions and size
limits with `ErrMalformed`, `ErrVersion` and `ErrTooLarge`.

## UDP flows

Pass the first client datagram to `udpsniff.Detect` for QUIC, WireGuard,
DTLS, STUN, OpenVPN or DNS. It returns `Unknown` without enough evidence.
For QUIC v1 and v2, feed one `Hello` per flow, starting with that same
datagram. Bound the wait and the number of datagrams at the caller.

```go
if len(datagrams) > 0 && udpsniff.Detect(datagrams[0]) == udpsniff.QUIC {
	var h udpsniff.Hello
	for _, d := range datagrams {
		state := h.Add(d)
		if state == udpsniff.Done {
			fmt.Println(h.ServerName(), h.ALPN())
		}
		if state != udpsniff.More {
			break
		}
	}
}
```

## Limits

- Protocols in which the server speaks first are routed by `Silent` or by
  address, and h2c clients that wait for the server's SETTINGS by
  `HTTP2Preface`.
- TLS is told apart only by its cleartext ClientHello; with Encrypted Client
  Hello the SNI is the outer name. Nest a second Mux to route inside TLS.
- UDP is out of scope.
