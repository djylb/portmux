package portmux

import (
	"errors"
	"io"
	"net"
	"time"

	"github.com/djylb/netx/httphead"
	"github.com/djylb/netx/proxyproto"
	"github.com/djylb/portmux/hostmatch"
	"github.com/djylb/portmux/tlshello"
)

// Input holds what is known about a connection while it is being matched.
// Parsed protocol heads are cached and parsing resumes where it stopped, so
// every matcher on a connection shares one incremental parse.
type Input struct {
	data    []byte
	elapsed time.Duration
	remote  net.Addr
	local   net.Addr
	peer    net.Addr
	proxy   *proxyproto.Header
	entry   string

	opening openingScan
	resp    respScan
	mc      minecraftScan
	hello   *tlshello.Hello
	tls     tlshello.Scanner
	req     *httphead.RoutedRequest
	http    httphead.Scanner
	req2    *httphead.RoutedRequest
	h2      httphead.HTTP2Scanner
	// hosts are the normalized hosts of req and req2, made on first use:
	// every route that asks for the host of a request gets it from here
	// instead of normalizing, and so allocating, it again.
	hosts [2]requestHost

	// values are the ones of SetValue, in the order set.
	values valueList
	// name is the name of SetRequestedName, when named.
	name hostmatch.Name

	// memo keeps the decisions of the first Regexp matchers that decided,
	// which do not change, so that a matcher that waits for more bytes in
	// the same route does not run their expressions again on every read.
	memo  [4]memoEntry
	nmemo int

	// The state of the three scans above, kept together: they are a few
	// bytes each.
	tlsP        parseState
	httpP       parseState
	h2P         parseState
	named       bool // name is set
	final       bool // no more bytes will come
	endOfStream bool // EOF or sniff deadline, not a truncated buffer
}

type inputValue struct{ key, value any }

// valueList holds the values of SetValue.
type valueList []inputValue

// get returns the value stored under key, or nil.
func (l valueList) get(key any) any {
	for _, v := range l {
		if v.key == key {
			return v.value
		}
	}
	return nil
}

// Value returns the value that SetValue stored under key for this
// connection, or nil.
func (in *Input) Value(key any) any {
	return in.values.get(key)
}

// parsed returns what matching found so far, sharing it with in: the parses
// that succeeded, the values and the requested name. A parse counts once it
// returned Match, so a connection and its events report the same heads
// whatever the outcome.
func (in *Input) parsed() parsed {
	p := parsed{values: in.values}
	p.head, _ = in.protocolHead(false)
	if in.named {
		p.name = &in.name
	}
	return p
}

// protocolHead selects the first complete name-bearing protocol head.
// Name-based routes scan on demand. Delivery and events only consult
// completed scans, so they never start parsing another protocol.
func (in *Input) protocolHead(scan bool) (any, Result) {
	if scan {
		in.ClientHello()
	}
	if in.tlsP.res == Match {
		return in.hello, Match
	}
	if scan {
		in.HTTPRequest()
	}
	if in.httpP.res == Match && in.req != nil {
		return in.req, Match
	}
	if scan {
		in.HTTP2Request()
	}
	if in.h2P.res == Match && in.req2 != nil {
		return in.req2, Match
	}
	if scan {
		in.scanMinecraft()
	}
	if in.mc.parsed.res == Match {
		return in.mc.handshake(in.data), Match
	}
	if in.opening.head != nil {
		return in.opening.head, Match
	}
	need := false
	if scan {
		for _, m := range [...]openingMatcher{xmpp, rtsp, stomp, git, opcua} {
			switch m.Match(in) {
			case Match:
				return in.opening.head, Match
			case NoMatch:
				continue
			case NeedMore:
				need = true
			}
		}
	}
	if need || in.tlsP.res == NeedMore || in.httpP.res == NeedMore || in.h2P.res == NeedMore || in.mc.parsed.res == NeedMore {
		return nil, NeedMore
	}
	return nil, NoMatch
}

// SetValue stores value under key for the rest of the matching of this
// connection, so that a Matcher of your own can keep the state of an
// incremental parse across calls, as the parsers of Input do, and share it
// with other matchers. key must be comparable; to avoid collisions, use a
// value of an unexported type, as for context keys. SetBytes with shorter
// data drops the values, as it does the parses.
func (in *Input) SetValue(key, value any) {
	for i := range in.values {
		if in.values[i].key == key {
			in.values[i].value = value
			return
		}
	}
	in.values = append(in.values, inputValue{key, value})
}

type memoEntry struct {
	m   *regexpMatcher
	res Result
}

// recalled returns the decision that m made on the input, if it was kept.
func (in *Input) recalled(m *regexpMatcher) (Result, bool) {
	for _, e := range in.memo[:in.nmemo] {
		if e.m == m {
			return e.res, true
		}
	}
	return NoMatch, false
}

// remember keeps the decision of m, while there is room.
func (in *Input) remember(m *regexpMatcher, res Result) {
	if in.nmemo < len(in.memo) {
		in.memo[in.nmemo] = memoEntry{m, res}
		in.nmemo++
	}
}

// parseState is the result of a protocol parser on the input so far.
type parseState struct {
	res     Result
	started bool
}

// step runs scan when it may change the result of the last run: at first,
// and while it needs more, once the data reached need or ended.
func (in *Input) step(p *parseState, need int, scan func() error) Result {
	if !p.started || p.res == NeedMore && (len(in.data) >= need || in.final) {
		p.started = true
		switch err := scan(); {
		case err == nil:
			p.res = Match
		case errors.Is(err, io.ErrUnexpectedEOF) && !in.final:
			p.res = NeedMore
		default:
			p.res = NoMatch
		}
	}
	return p.res
}

// NewInput returns an Input for running matchers outside a Mux, for example
// to test a matcher or to match bytes received elsewhere. remote and local
// are the addresses that address matchers see, and may be nil. Call SetBytes
// with the bytes received so far before calling a matcher.
func NewInput(remote, local net.Addr) *Input {
	return &Input{remote: remote, local: local, peer: remote}
}

// SetBytes sets the bytes received so far; final reports that no more will
// arrive. Each call should pass the bytes of the previous one followed by the
// new ones, so that parses continue where they stopped; shorter data starts
// them over. Matchers must not call SetBytes on the Input they are given.
func (in *Input) SetBytes(data []byte, final bool) {
	if len(data) < len(in.data) {
		in.opening = openingScan{}
		in.resp = respScan{}
		in.mc = minecraftScan{}
		in.hello, in.tls, in.tlsP = nil, tlshello.Scanner{}, parseState{}
		in.http.Reset()
		in.req, in.httpP = nil, parseState{}
		in.h2.Reset()
		in.req2, in.h2P = nil, parseState{}
		in.nmemo = 0
		clear(in.values)
		in.values = in.values[:0]
		in.name, in.named = hostmatch.Name{}, false
	}
	in.data, in.final, in.endOfStream = data, final, final
}

// Bytes returns the bytes received so far, after any PROXY protocol header.
// The slice is only valid during the Match call and must not be modified.
func (in *Input) Bytes() []byte {
	return in.data
}

// Final reports whether no more bytes will arrive before the decision: the
// client closed its side, or the sniff size limit was reached. A NeedMore
// result is treated as NoMatch on final input.
func (in *Input) Final() bool {
	return in.final
}

// RemoteAddr returns the client address, taken from the PROXY protocol header
// when one was parsed.
func (in *Input) RemoteAddr() net.Addr {
	return in.remote
}

// LocalAddr returns the address the client connected to, taken from the PROXY
// protocol header when one was parsed.
func (in *Input) LocalAddr() net.Addr {
	return in.local
}

// SetRequestedName sets the host name that the connection asks for, for a
// protocol of your own that names its target: Domain, ResolveHosts,
// ResolveDomain, Conn.RequestedName and Event.Name then see it, in place of
// any parsed protocol name. It is normalized as hostmatch.Normalize
// does; a name that is not a valid host name matches no name. Like a value,
// it lasts for the rest of the matching of the connection.
func (in *Input) SetRequestedName(name string) {
	in.name, in.named = hostmatch.Normalize(name), true
}

// Elapsed returns, during a check for silence, how long the connection has
// been taken without sending anything: the checks run, for connections that
// sent nothing, at the times that the Silencers among the matchers report.
// At other calls it returns zero.
func (in *Input) Elapsed() time.Duration {
	return in.elapsed
}

// Entry returns the name of the entry the connection came through; see
// Mux.Entry.
func (in *Input) Entry() string {
	return in.entry
}

// SetEntry sets the entry that Entry reports, for running matchers outside a
// Mux. Matchers must not call it on the Input they are given.
func (in *Input) SetEntry(name string) {
	in.entry = name
}

// PeerAddr returns the address of the TCP peer itself. It differs from
// RemoteAddr when a PROXY protocol header was parsed: the peer is then the
// proxy that sent it.
func (in *Input) PeerAddr() net.Addr {
	return in.peer
}

// ProxyHeader returns the PROXY protocol header, or nil.
func (in *Input) ProxyHeader() *proxyproto.Header {
	return in.proxy
}

// ClientHello parses the input as a TLS ClientHello with tlshello. It
// returns Match and the parsed hello once a complete, well-formed ClientHello
// was received, and NoMatch when the input is not one.
func (in *Input) ClientHello() (*tlshello.Hello, Result) {
	res := in.step(&in.tlsP, in.tls.Need(), func() (err error) {
		in.hello, err = in.tls.Scan(in.data)
		return err
	})
	if res != Match {
		return nil, res
	}
	return in.hello, Match
}

// HTTPRequest parses the input as the head of an HTTP/1.x request with
// httphead. It returns Match and the parsed request once the request line and
// every header field were received, and NoMatch when the input is not an
// HTTP/1.x request.
func (in *Input) HTTPRequest() (*httphead.RoutedRequest, Result) {
	res := in.step(&in.httpP, in.http.Need(), func() (err error) {
		in.req, err = in.http.Scan(in.data)
		return err
	})
	if res != Match {
		return nil, res
	}
	return in.req, Match
}

// HTTP2Request parses the input as a cleartext HTTP/2 connection with prior
// knowledge, with httphead. It returns Match and the first request once its
// header block was received, and NoMatch when the input is not such a
// connection; see HTTP2.
func (in *Input) HTTP2Request() (*httphead.RoutedRequest, Result) {
	res := in.step(&in.h2P, in.h2.Need(), func() (err error) {
		in.req2, err = in.h2.Scan(in.data)
		return err
	})
	if res != Match {
		return nil, res
	}
	return in.req2, Match
}

// RDPCookie returns the cookie of a Remote Desktop connection request, the
// routing token that load balancers route by, for example in a resolver: the
// user name of "Cookie: mstshash=name" or the token of "Cookie: msts=token".
// It returns NoMatch for input that is not a connection request or has no
// cookie, and NeedMore while the request is incomplete.
func (in *Input) RDPCookie() (string, Result) {
	cookie, res := rdpCookie(in.data)
	if res == NeedMore && in.final {
		return "", NoMatch
	}
	return cookie, res
}

// requestHost is the normalized host of a parsed request.
type requestHost struct {
	req  *httphead.RoutedRequest
	name hostmatch.Name
}

// requestHost returns hostmatch.NormalizeHost(req.Host) for req, the
// request of HTTPRequest or HTTP2Request, normalizing it once per request.
// It assumes, as the scans guarantee, that a parsed request is not changed
// afterwards; other requests are normalized on every call.
func (in *Input) requestHost(req *httphead.RoutedRequest) hostmatch.Name {
	var h *requestHost
	switch req {
	case in.req:
		h = &in.hosts[0]
	case in.req2:
		h = &in.hosts[1]
	default:
		return hostmatch.NormalizeHost(req.Host)
	}
	if h.req != req {
		h.req, h.name = req, hostmatch.NormalizeHost(req.Host)
	}
	return h.name
}
