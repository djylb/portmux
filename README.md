# portmux

**Serve several protocols on one port: HTTPS, HTTP, SSH, your own protocol and
more, each with its usual server.**

Often only port 443 gets through a firewall, or there is one public address and
many services. portmux looks at the first bytes of a connection, decides what it
is, and hands it to the right server with those bytes still unread.

Use it when

- SSH, or a protocol of your own, must share port 443 with a website;
- one address serves many names, and the connections go to different backends
  while TLS stays encrypted;
- you want a reverse proxy inside your Go program, with routes you change while
  it runs.

It is not for a server with several HTTPS sites and nothing else: `net/http`
does that alone, by the `Host` of the request. It cannot look inside TLS without
ending it, and it routes TCP connections, not UDP.

What sets it apart from reading a few bytes and a `switch`:

- **Every route is a `net.Listener`.** `http.Server`, `tls.NewListener` and any
  other server work on it unchanged. A handler function is possible too.
- **Names, not only protocols.** Route by the requested name for TLS, HTTP,
  XMPP, RTSP, Git, Minecraft and others, with wildcards.
- **Clients that wait for the server.** `Silent` catches those that send nothing
  first, as many SSH and mail clients do.
- **Bounded waiting.** A time and a size limit for undecided connections, plus
  rates and bans per client if you want them.
- **The real client address.** PROXY protocol headers are read, from peers you
  trust.
- **Changes while serving.** Add, change and remove routes and limits, several in
  one step.

```sh
go get github.com/djylb/portmux
```

Requires Go 1.26. It depends on the standard library and on
[netx](https://github.com/djylb/netx),
[timeshim](https://github.com/djylb/timeshim) and
[lifecycle](https://github.com/djylb/lifecycle).

## Five services on one port

```go
m := portmux.New()

agents := m.Listen(portmux.Prefix("AGENT/1\n"))
admin := m.Listen(portmux.TLS(portmux.SNI("admin.example.com")))
site := m.Listen(portmux.TLS())
redirect := m.Listen(portmux.HTTP1())
ssh := m.Listen(portmux.SSH(), portmux.Silent(2*time.Second))

go serveAgents(agents)
go forwardSSH(ssh)
go func() { _ = http.Serve(tls.NewListener(admin, &tls.Config{ /* certificates */ }), adminHandler()) }()
go func() { _ = http.Serve(tls.NewListener(site, &tls.Config{ /* certificates */ }), publicHandler()) }()
go func() {
	_ = http.Serve(redirect, http.RedirectHandler("https://example.com/", http.StatusMovedPermanently))
}()
log.Fatal(m.Serve(ln))
```

Routes are asked in the order you add them, unless you give them a priority.
`And`, `Or` and `Not` combine matchers. `ParseMatcher` reads them from text such
as `TLS(SNI("*.example.com"), ALPN("h2"))`, for rules in a configuration file.

## A reverse proxy

`httproute` goes further and routes every request: by host, path, method and
header, to a backend, a redirect or a fixed answer.

```go
table, err := httproute.Build(httproute.Config{
	Upstreams: []httproute.Upstream{{
		Name: "app",
		Dial: func(ctx context.Context, d httproute.DialInfo) (net.Conn, error) {
			var dialer net.Dialer
			return dialer.DialContext(ctx, "tcp", "127.0.0.1:8080")
		},
	}},
	Routes: []httproute.Route{
		{Name: "api", Hosts: []string{"*.example.com"}, Path: "/api", RedirectHTTPS: &httproute.HTTPSRedirect{},
			Proxy: &httproute.Proxy{Upstream: "app", ReplacePath: "/"}, RequestHeaders: headers},
		{Name: "site", Hosts: []string{"example.com"}, Proxy: &httproute.Proxy{Upstream: "app"}, RequestHeaders: headers},
	},
})
if err != nil {
	log.Fatal(err)
}
router := httproute.New(httproute.Options{})
if err := router.Update(table); err != nil {
	log.Fatal(err)
}

config := &tls.Config{NextProtos: []string{"h2", "http/1.1"}} // and certificates
m := portmux.New()
_, _ = m.Add(portmux.RouteConfig{Name: "https", Matchers: []portmux.Matcher{portmux.TLS()},
	Handler: func(c *portmux.Conn) { _ = router.ServeConn(tls.Server(c, config)) }})
_, _ = m.Add(portmux.RouteConfig{Name: "http", Matchers: []portmux.Matcher{portmux.HTTP1()},
	Handler: func(c *portmux.Conn) { _ = router.ServeConn(c) }})
```

`headers` are rules that tell the backend the client's address; they are in the
[complete example](httproute/example_test.go). `Update` replaces the routes while
requests are running. WebSockets, HTTP/2, retries, Basic authentication and
sticky backends are covered as well.

## Packages

The parsers and sets work without a `Mux`.

| You want to | Package |
| --- | --- |
| share a port, or look at the start of one connection (`Peek`) | `portmux` |
| route HTTP requests as a reverse proxy does | `portmux/httproute` |
| match host names with wildcards, or map them to values | `portmux/hostmatch` |
| match IP addresses against many prefixes | `portmux/ipmatch` |
| read the name and protocols from a TLS ClientHello | `portmux/tlshello` |
| recognize a client's TLS library (JA3, JA4) | `portmux/fingerprint` |
| tell QUIC, WireGuard, DNS and others apart in UDP, with the name for QUIC | `portmux/udpsniff` |

## Good to know

- A connection is routed once. All later HTTP requests on it go to the same
  route, whatever their host or path. Use `httproute` to route each request.
- Every route needs a server that accepts, or a handler. Otherwise its
  connections wait and are closed after five seconds.
- `*.example.com` covers names of any depth, but a certificate for it covers only
  one level.
- A `Reject` route closes what it matches, but an ambiguous request matches no
  HTTP route and may go on to a later one. Where refusing matters, make the
  fallback a reject route too.
- For protocols inside TLS, serve a second `Mux` on the `tls.NewListener` of a
  route.

See the [API reference](https://pkg.go.dev/github.com/djylb/portmux) for the
rest.

## License

[Apache-2.0](LICENSE)
