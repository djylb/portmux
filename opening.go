package portmux

import (
	"bytes"
	"encoding/binary"
	"net/url"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/djylb/portmux/hostmatch"
)

// Each of these client openings can supply a name. They have disjoint
// signatures, so only the successful parser needs to keep a result.
type openingMatcher string

const (
	xmpp  openingMatcher = "XMPP"
	rtsp  openingMatcher = "RTSP"
	stomp openingMatcher = "STOMP"
	git   openingMatcher = "Git"
	opcua openingMatcher = "OPCUA"
)

type openingScan struct {
	kind   openingMatcher
	head   any
	uriEnd int
	stomp  stompScan
}

func (m openingMatcher) String() string { return string(m) + "()" }

func (m openingMatcher) Match(in *Input) Result {
	s := &in.opening
	if s.head != nil {
		return matchIf(s.kind == m)
	}
	var head any
	var r Result
	switch m {
	case xmpp:
		var to []byte
		to, r = matchXMPP(in.data)
		if r == Match {
			head = xmppName(xmppDomain(to))
		}
	case rtsp:
		head, r = s.requestLine(in.data)
	case stomp:
		head, r = s.stomp.scan(in.data)
	case git:
		head, r = gitRequest(in.data)
	case opcua:
		head, r = uaHello(in.data)
	}
	if r == Match {
		s.kind, s.head = m, head
	}
	if in.final && r == NeedMore {
		return NoMatch
	}
	return r
}

// A name in a protocol field must be a literal, never a routing pattern.
// A virtual host may be meaningful to the server even without a DNS name.
func literalName(name string) string {
	if strings.HasPrefix(name, "[") && strings.HasSuffix(name, "]") && strings.Contains(name, ":") {
		name = name[1 : len(name)-1]
	}
	if strings.Contains(name, "*") || strings.HasPrefix(name, ".") || hostmatch.CheckPattern(name) != nil {
		return ""
	}
	return hostmatch.Normalize(name).String()
}

// Git and absolute URIs use a host with an optional decimal port.
func authorityName(authority string) string {
	n := hostmatch.NormalizeHost(authority)
	if !n.Valid() || strings.HasSuffix(n.String(), ".") || strings.HasPrefix(n.String(), ".") || hostmatch.CheckPattern(n.String()) != nil {
		return ""
	}
	return n.String()
}

type xmppName string

func xmppDomain(to []byte) string {
	if !bytes.ContainsRune(to, '&') {
		return literalName(string(to))
	}
	var name strings.Builder
	for len(to) > 0 {
		r, n := xmlValueRune(to) // Validated by xmppAttributes.
		name.WriteRune(r)
		to = to[n:]
	}
	return literalName(name.String())
}

// RTSP matches an RTSP/1.0 or RTSP/2.0 request line, including its CRLF. The
// request has a standard method and an absolute RTSP URI, or is "OPTIONS *".
func RTSP() Matcher { return rtsp }

// RTSPRequest is a request line. Host is normalized without the port.
// URI can carry credentials, which some clients leave in it.
// Path is decoded and excludes the query. Both are empty for OPTIONS *.
type RTSPRequest struct{ Method, URI, Version, Host, Path string }

// RTSPRequest returns the parsed RTSP request line. Treat it as read-only.
func (in *Input) RTSPRequest() (*RTSPRequest, Result) {
	r := rtsp.Match(in)
	h, _ := in.opening.head.(*RTSPRequest)
	return h, r
}

// RTSPRequest returns the request line parsed while matching, or nil.
func (c *Conn) RTSPRequest() *RTSPRequest {
	h, _ := c.head.(*RTSPRequest)
	return h
}

const rtspOptions = "OPTIONS"

var rtspMethods = []string{
	rtspOptions + " ", "DESCRIBE ", "ANNOUNCE ", "GET_PARAMETER ", "PAUSE ", "PLAY ", "PLAY_NOTIFY ",
	"RECORD ", "REDIRECT ", "SETUP ", "SET_PARAMETER ", "TEARDOWN ",
}

// RFC 2326 section 6 and RFC 7826 section 20.2. Never decide by
// method alone. OPTIONS also starts HTTP and SIP requests.
func (s *openingScan) requestLine(b []byte) (*RTSPRequest, Result) {
	if r := matchPrefixes(b, rtspMethods); r != Match {
		return nil, r
	}
	space := bytes.IndexByte(b, ' ')
	start := space + 1
	if s.uriEnd < start {
		s.uriEnd = start
	}
	for s.uriEnd < len(b) && b[s.uriEnd] != ' ' {
		if b[s.uriEnd] <= 0x20 || b[s.uriEnd] >= 0x7f || b[s.uriEnd] == '#' {
			return nil, NoMatch
		}
		s.uriEnd++
	}
	if s.uriEnd == len(b) {
		return nil, NeedMore
	}
	target := b[start:s.uriEnd]
	if len(target) == 0 {
		return nil, NoMatch
	}
	version := b[s.uriEnd+1:]
	if r := matchPrefixes(version, []string{"RTSP/1.0\r\n", "RTSP/2.0\r\n"}); r != Match {
		return nil, r
	}
	req := RTSPRequest{Method: string(b[:space]), URI: string(target), Version: string(version[:8])}
	if req.URI == "*" && req.Method == rtspOptions {
		return &req, Match
	}
	u, host := endpoint(req.URI)
	if u == nil || u.Scheme != "rtsp" && u.Scheme != "rtsps" && u.Scheme != "rtspu" {
		return nil, NoMatch
	}
	req.Host, req.Path = host, u.Path
	return &req, Match
}

func endpoint(raw string) (*url.URL, string) {
	if !utf8.ValidString(raw) || strings.ContainsAny(raw, " #\\") {
		return nil, ""
	}
	u, err := url.ParseRequestURI(raw)
	if err != nil || u.Host == "" || strings.ContainsAny(u.Path, "\x00\r\n") {
		return nil, ""
	}
	host := authorityName(u.Host)
	if host == "" {
		return nil, ""
	}
	return u, host
}

// Git matches the initial git:// service request in a single pkt-line.
func Git() Matcher { return git }

// GitRequest describes a Git daemon request. Path is the repository path
// as sent. Host is normalized without the optional port, or empty.
type GitRequest struct{ Service, Path, Host string }

// GitRequest returns the parsed service request. Treat it as read-only.
func (in *Input) GitRequest() (*GitRequest, Result) {
	r := git.Match(in)
	h, _ := in.opening.head.(*GitRequest)
	return h, r
}

// GitRequest returns the service request parsed while matching, or nil.
func (c *Conn) GitRequest() *GitRequest {
	h, _ := c.head.(*GitRequest)
	return h
}

var gitServices = []string{"git-upload-pack ", "git-receive-pack ", "git-upload-archive "}

// gitprotocol-pack, Git Transport. The length includes its four hex
// digits. A second NUL separates the optional extra parameters.
func gitRequest(b []byte) (*GitRequest, Result) {
	for _, c := range b[:min(4, len(b))] {
		if strings.IndexByte("0123456789abcdefABCDEF", c) < 0 {
			return nil, NoMatch
		}
	}
	if len(b) < 4 {
		return nil, NeedMore
	}
	n, _ := strconv.ParseUint(string(b[:4]), 16, 16)
	if int(n) < 4+len(gitServices[0])+2 || n > 65520 {
		return nil, NoMatch
	}
	body := b[4:min(int(n), len(b))]
	// Leave room for a nonempty repository path and its NUL even
	// when the service token itself is still incomplete.
	if r := matchPrefixes(body, gitServices); r != Match {
		if r == NeedMore && len(body) >= int(n)-4-2 {
			return nil, NoMatch
		}
		return nil, r
	}
	if len(b) < int(n) {
		return nil, NeedMore
	}
	service, rest, _ := bytes.Cut(body, []byte(" "))
	path, rest, ok := bytes.Cut(rest, []byte{0})
	if !ok || len(path) == 0 {
		return nil, NoMatch
	}
	var host string
	if bytes.HasPrefix(rest, []byte("host=")) {
		var addr []byte
		addr, rest, ok = bytes.Cut(rest[5:], []byte{0})
		if !ok {
			return nil, NoMatch
		}
		host = authorityName(string(addr))
		if host == "" {
			return nil, NoMatch
		}
	}
	if len(rest) > 0 {
		if len(rest) < 3 || rest[0] != 0 || rest[len(rest)-1] != 0 || bytes.Contains(rest, []byte{0, 0}) {
			return nil, NoMatch
		}
	}
	return &GitRequest{Service: string(service), Path: string(path), Host: host}, Match
}

// OPCUA matches an OPC UA TCP Hello message.
func OPCUA() Matcher { return opcua }

// OPCUAHello contains the endpoint URL and its normalized host without a port.
type OPCUAHello struct{ EndpointURL, Host string }

// OPCUAHello returns the parsed Hello. Treat it as read-only.
func (in *Input) OPCUAHello() (*OPCUAHello, Result) {
	r := opcua.Match(in)
	h, _ := in.opening.head.(*OPCUAHello)
	return h, r
}

// OPCUAHello returns the Hello parsed while matching, or nil.
func (c *Conn) OPCUAHello() *OPCUAHello {
	h, _ := c.head.(*OPCUAHello)
	return h
}

// OPC 10000-6 section 7.1.2.3. HEL is a single final chunk with five
// UInt32 fields followed by a length-prefixed UTF-8 string.
func uaHello(b []byte) (*OPCUAHello, Result) {
	if r := matchPrefixes(b, []string{"HELF"}); r != Match {
		return nil, r
	}
	if len(b) < 8 {
		return nil, NeedMore
	}
	n := binary.LittleEndian.Uint32(b[4:])
	if n <= 32+uint32(len("opc.tcp://")) || n >= 32+4096 {
		return nil, NoMatch
	}
	if len(b) >= 12 && binary.LittleEndian.Uint32(b[8:]) != 0 ||
		len(b) >= 16 && binary.LittleEndian.Uint32(b[12:]) < 1024 ||
		len(b) >= 20 && binary.LittleEndian.Uint32(b[16:]) < 1024 {
		return nil, NoMatch
	}
	if len(b) < 32 {
		return nil, NeedMore
	}
	if binary.LittleEndian.Uint32(b[28:]) != n-32 {
		return nil, NoMatch
	}
	if len(b) < int(n) {
		return nil, NeedMore
	}
	raw := string(b[32:n])
	u, host := endpoint(raw)
	if u == nil || u.User != nil || u.Scheme != "opc.tcp" {
		return nil, NoMatch
	}
	return &OPCUAHello{EndpointURL: raw, Host: host}, Match
}
