package portmux

import (
	"regexp"
	"slices"
	"strings"

	"github.com/djylb/netx/httphead"
	"github.com/djylb/portmux/hostmatch"
)

// HTTP1 matches connections that start with an HTTP/1.x request and pass every
// filter. It waits for the complete request head, so the parsed request is
// always available from Conn.HTTPRequest. Requests with more than one Host
// header or with obsolete line folding are not matched, since servers
// disagree on what they mean.
//
// Any method token is accepted, including extension methods. Bytes that cannot
// start a request line, such as a TLS record, are rejected immediately.
func HTTP1(filters ...HTTPFilter) Matcher {
	if slices.Contains(filters, nil) {
		panic("portmux: nil filter")
	}
	return httpMatcher(slices.Clone(filters))
}

type httpMatcher []HTTPFilter

func (h httpMatcher) Match(in *Input) Result {
	req, res := in.HTTPRequest()
	return requestFilters(in, h, req, res)
}

func (h httpMatcher) String() string { return call("HTTP1", h, describe[HTTPFilter]) }

// Host accepts requests whose host, without its port, matches one of the
// patterns. Patterns work as in SNI; the empty pattern accepts a request
// without a host. It panics on a pattern that hostmatch.CheckPattern
// refuses.
func Host(patterns ...string) HTTPFilter {
	return hostFilter{hosts: hostmatch.NewSet(patterns...)}
}

type hostFilter struct {
	hosts *hostmatch.Set
}

func (f hostFilter) Match(r *httphead.RoutedRequest) bool {
	return f.hosts.MatchName(hostmatch.NormalizeHost(r.Host))
}

// requestFilters is allFilters for the filters of HTTP1 and HTTP2, with
// the Host filters among them matching the host that in normalized once
// for the request, so that evaluating many routes allocates no name per
// route. Host filters nested in AnyOf or NoneOf normalize it themselves.
func requestFilters(in *Input, filters []HTTPFilter, req *httphead.RoutedRequest, res Result) Result {
	if res != Match {
		return res
	}
	for _, f := range filters {
		var ok bool
		if hf, isHost := f.(hostFilter); isHost {
			ok = hf.hosts.MatchName(in.requestHost(req))
		} else {
			ok = f.Match(req)
		}
		if !ok {
			return NoMatch
		}
	}
	return Match
}
func (f hostFilter) String() string { return call("Host", f.hosts.Patterns(), quote) }

// Method accepts requests with one of the methods. Methods are case-sensitive.
func Method(methods ...string) HTTPFilter {
	return listFilter{name: "Method", values: slices.Clone(methods), field: func(r *httphead.RoutedRequest) string { return r.Method }}
}

// Path accepts requests whose decoded path equals one of the paths. Paths are
// compared after dot segments are resolved, as httphead.CleanPath does it:
// "/public/../admin/" is "/admin/". HTTP1 matches no request whose path holds a
// control character or is read differently by different servers.
func Path(paths ...string) HTTPFilter {
	return listFilter{name: "Path", values: slices.Clone(paths), field: func(r *httphead.RoutedRequest) string { return r.Path }}
}

// PathPrefix accepts requests whose path is one of the prefixes or lies below
// it: PathPrefix("/api") accepts "/api" and "/api/v1" but not "/apis", and
// PathPrefix("/api/") accepts only paths below "/api/".
func PathPrefix(prefixes ...string) HTTPFilter {
	return listFilter{name: "PathPrefix", values: slices.Clone(prefixes), prefix: true, field: func(r *httphead.RoutedRequest) string { return r.Path }}
}

// listFilter compares a request field with a list of values.
type listFilter struct {
	name   string
	values []string
	prefix bool
	field  func(*httphead.RoutedRequest) string
}

func (f listFilter) Match(r *httphead.RoutedRequest) bool {
	v := f.field(r)
	for _, want := range f.values {
		if v == want || f.prefix && httphead.HasPathPrefix(v, want) {
			return true
		}
	}
	return false
}

// Query accepts requests whose query string has the parameter with one of
// the values, or with any value when none are given. Values are compared
// after decoding and case-sensitively.
func Query(name string, values ...string) HTTPFilter {
	return queryFilter{name: name, values: slices.Clone(values)}
}

type queryFilter struct {
	name   string
	values []string
}

func (f queryFilter) Match(r *httphead.RoutedRequest) bool {
	got, ok := r.Query()[f.name]
	if !ok {
		return false
	}
	if len(f.values) == 0 {
		return true
	}
	for _, v := range got {
		if slices.Contains(f.values, v) {
			return true
		}
	}
	return false
}

func (f queryFilter) String() string {
	return call("Query", append([]string{f.name}, f.values...), quote)
}

// HostRegexp accepts requests whose host, lowercased and without its port,
// matches re. Hosts with bytes that no DNS name or IP address has never match.
func HostRegexp(re *regexp.Regexp) HTTPFilter {
	return newRegexpFilter("HostRegexp", re, func(r *httphead.RoutedRequest, re *regexp.Regexp) bool {
		n := hostmatch.NormalizeHost(r.Host)
		return n.Valid() && n.String() != "" && re.MatchString(n.String())
	})
}

// PathRegexp accepts requests whose path, decoded and resolved as Path is,
// matches re.
func PathRegexp(re *regexp.Regexp) HTTPFilter {
	return newRegexpFilter("PathRegexp", re, func(r *httphead.RoutedRequest, re *regexp.Regexp) bool {
		return re.MatchString(r.Path)
	})
}

// HeaderRegexp accepts requests with a field of the given name whose value
// matches re. Every field of that name is tried.
func HeaderRegexp(name string, re *regexp.Regexp) HTTPFilter {
	if re == nil {
		panic("portmux: nil regexp")
	}
	return headerRegexpFilter{name: name, re: re}
}

type headerRegexpFilter struct {
	name string
	re   *regexp.Regexp
}

func (f headerRegexpFilter) Match(r *httphead.RoutedRequest) bool {
	for v := range r.Header.All(f.name) {
		if f.re.MatchString(v) {
			return true
		}
	}
	return false
}

func (f headerRegexpFilter) String() string {
	return call("HeaderRegexp", []string{f.name, regexpText(f.re)}, quote)
}

// regexpFilter matches a value of a request or hello with a regular
// expression. match is given the expression rather than the values one by
// one, so that matching allocates nothing.
type regexpFilter[T any] struct {
	name  string
	re    *regexp.Regexp
	match func(T, *regexp.Regexp) bool
}

func newRegexpFilter[T any](name string, re *regexp.Regexp, match func(T, *regexp.Regexp) bool) regexpFilter[T] {
	if re == nil {
		panic("portmux: nil regexp")
	}
	return regexpFilter[T]{name: name, re: re, match: match}
}

func (f regexpFilter[T]) Match(v T) bool { return f.match(v, f.re) }

func (f regexpFilter[T]) String() string { return call(f.name, []string{regexpText(f.re)}, quote) }

func (f listFilter) String() string { return call(f.name, f.values, quote) }

// Header accepts requests with a field of the given name whose value, as a
// comma-separated list, contains one of the tokens, compared
// case-insensitively. Without tokens, any value is accepted.
func Header(name string, tokens ...string) HTTPFilter {
	return headerFilter{name: name, tokens: slices.Clone(tokens)}
}

type headerFilter struct {
	name   string
	tokens []string
}

func (f headerFilter) Match(r *httphead.RoutedRequest) bool {
	for v := range r.Header.All(f.name) {
		if len(f.tokens) == 0 || hasToken(v, f.tokens) {
			return true
		}
	}
	return false
}

func (f headerFilter) String() string {
	return call("Header", append([]string{f.name}, f.tokens...), quote)
}

// WebSocket accepts WebSocket upgrade requests: the Connection header lists
// "upgrade" and the Upgrade header lists "websocket".
func WebSocket() HTTPFilter {
	return webSocketFilter{}
}

type webSocketFilter struct{}

var (
	connectionUpgrade = headerFilter{name: "Connection", tokens: []string{"upgrade"}}
	upgradeWebSocket  = headerFilter{name: "Upgrade", tokens: []string{"websocket"}}
)

func (webSocketFilter) Match(r *httphead.RoutedRequest) bool {
	return connectionUpgrade.Match(r) && upgradeWebSocket.Match(r)
}

func (webSocketFilter) String() string { return "WebSocket()" }

func hasToken(list string, tokens []string) bool {
	for part := range httphead.Tokens(list) {
		for _, t := range tokens {
			if strings.EqualFold(part, t) {
				return true
			}
		}
	}
	return false
}

// HTTP2 matches cleartext HTTP/2 connections with prior knowledge (h2c)
// whose first request passes every filter, as HTTP1 does for HTTP/1.x: the
// filters see the request's :method, :path and :authority as Method, Path
// and Host, and its header fields. It waits for the client connection
// preface, the SETTINGS frame that follows it and the header block of the
// first request, so the parsed request is available from Conn.HTTP2Request.
//
// Clients that wait for the server's SETTINGS frame before they send a
// request, as some gRPC implementations do, cannot be matched by their
// request; route them with HTTP2Preface, which matches the preface alone.
func HTTP2(filters ...HTTPFilter) Matcher {
	if slices.Contains(filters, nil) {
		panic("portmux: nil filter")
	}
	return http2Matcher(slices.Clone(filters))
}

type http2Matcher []HTTPFilter

func (h http2Matcher) Match(in *Input) Result {
	req, res := in.HTTP2Request()
	return requestFilters(in, h, req, res)
}

func (h http2Matcher) String() string { return call("HTTP2", h, describe[HTTPFilter]) }

// GRPC accepts HTTP/2 POST requests with a native gRPC content type.
// Use HTTP2(GRPC()) on connections where the client sends its headers
// without waiting for the server's SETTINGS.
func GRPC() HTTPFilter { return grpcFilter{} }

type grpcFilter struct{}

func (grpcFilter) String() string { return "GRPC()" }
func (grpcFilter) Match(r *httphead.RoutedRequest) bool {
	const grpcMethod = "POST"
	if r.Proto != "HTTP/2.0" || r.Method != grpcMethod {
		return false
	}
	found := false
	for v := range r.Header.All("Content-Type") {
		if found {
			return false
		}
		media, _, _ := strings.Cut(v, ";")
		media = strings.TrimSpace(media)
		base, sub, plus := strings.Cut(media, "+")
		if !strings.EqualFold(base, "application/grpc") || plus && !grpcSubtype(sub) {
			return false
		}
		found = true
	}
	return found
}

func grpcSubtype(s string) bool {
	for i := range len(s) {
		c := s[i]
		if c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' {
			continue
		}
		if strings.IndexByte("!#$&^_.+-", c) < 0 {
			return false
		}
	}
	return s != ""
}
