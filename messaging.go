package portmux

import (
	"bytes"
	"math"
	"strings"
	"unicode/utf8"
)

// AMQP matches the eight-byte protocol header of AMQP 0-9-1 or 1.0,
// including the AMQP 1.0 TLS and SASL negotiation headers.
func AMQP() Matcher {
	return prefixMatcher{name: "AMQP", prefixes: []string{"AMQP\x00\x00\x09\x01", "AMQP\x00\x01\x00\x00", "AMQP\x02\x01\x00\x00", "AMQP\x03\x01\x00\x00"}}
}

// RESP matches a complete nonempty Redis command array of bulk strings.
// Inline commands and null entries are excluded. The first command must fit
// the sniff limit.
func RESP() Matcher { return respMatcher{} }

type respMatcher struct{}

func (respMatcher) String() string { return "RESP()" }
func (respMatcher) Match(in *Input) Result {
	r := in.resp.scan(in.data)
	if r == NeedMore && in.final {
		return NoMatch
	}
	return r
}

// Keep only offsets and counters. In particular, never copy command
// arguments or reserve memory according to an untrusted count.
type respScan struct {
	offset, remaining int
	first             bool
}

func (s *respScan) scan(b []byte) Result {
	if s.offset == 0 {
		count, n, r := respLength(b, '*')
		if r != Match {
			return r
		}
		if count == 0 {
			return NoMatch
		}
		s.offset, s.remaining, s.first = n, count, true
	}
	for s.remaining > 0 {
		size, n, r := respLength(b[s.offset:], '$')
		if r != Match {
			return r
		}
		start := s.offset + n
		if size > len(b)-start {
			return NeedMore
		}
		end := start + size
		if r = matchPrefixes(b[end:], []string{"\r\n"}); r != Match {
			return r
		}
		if s.first {
			if size == 0 {
				return NoMatch
			}
			for _, c := range b[start:end] {
				if c <= 0x20 || c >= 0x7f {
					return NoMatch
				}
			}
			s.first = false
		}
		s.offset = end + 2
		s.remaining--
	}
	return Match
}

func respLength(b []byte, marker byte) (int, int, Result) {
	if len(b) == 0 {
		return 0, 0, NeedMore
	}
	if b[0] != marker {
		return 0, 0, NoMatch
	}
	n := 0
	for i := 1; i < len(b); i++ {
		c := b[i]
		if c == '\r' && i > 1 {
			return n, i + 2, matchPrefixes(b[i:], []string{"\r\n"})
		}
		if c < '0' || c > '9' || i > 1 && b[1] == '0' || n > (math.MaxInt-int(c-'0'))/10 {
			return 0, 0, NoMatch
		}
		n = n*10 + int(c-'0')
	}
	return 0, 0, NeedMore
}

// STOMP matches a STOMP 1.1 or 1.2 CONNECT or STOMP frame through
// the terminating NUL. It requires accept-version and host.
func STOMP() Matcher { return stomp }

// STOMPConnect describes the client's first frame. Host is the virtual
// host as interpreted by STOMP, which need not be a DNS name.
type STOMPConnect struct {
	Command, Host string
	name          string
}

// STOMPConnect returns the parsed connection frame. Treat it as read-only.
func (in *Input) STOMPConnect() (*STOMPConnect, Result) {
	r := stomp.Match(in)
	h, _ := in.opening.head.(*STOMPConnect)
	return h, r
}

// STOMPConnect returns the connection frame parsed while matching, or nil.
func (c *Conn) STOMPConnect() *STOMPConnect {
	h, _ := c.head.(*STOMPConnect)
	return h
}

type stompScan struct {
	start, checked       int
	hostStart, hostEnd   int
	version, length, end bool
}

func (s *stompScan) scan(b []byte) (*STOMPConnect, Result) {
	if s.start == 0 {
		if r := matchPrefixes(b, []string{"CONNECT\n", "CONNECT\r\n", "STOMP\n", "STOMP\r\n"}); r != Match {
			return nil, r
		}
		s.start = bytes.IndexByte(b, '\n') + 1
		s.checked = s.start
	}
	escape := b[0] == 'S'
	for !s.end {
		for s.checked < len(b) && b[s.checked] != '\n' {
			if b[s.checked] == 0 || s.checked > s.start && b[s.checked-1] == '\r' {
				return nil, NoMatch
			}
			s.checked++
		}
		if s.checked == len(b) {
			return nil, NeedMore
		}
		line := bytes.TrimSuffix(b[s.start:s.checked], []byte("\r"))
		if len(line) == 0 {
			if !s.version || s.hostStart == 0 {
				return nil, NoMatch
			}
			s.end = true
		} else if !s.header(line, escape) {
			return nil, NoMatch
		}
		s.checked++
		s.start = s.checked
	}
	if len(b) == s.start {
		return nil, NeedMore
	}
	if b[s.start] != 0 {
		return nil, NoMatch
	}
	raw := b[s.hostStart:s.hostEnd]
	cmd := "CONNECT"
	if escape {
		cmd = "STOMP"
	}
	var host string
	if escape && bytes.IndexByte(raw, '\\') >= 0 {
		var decoded strings.Builder
		decoded.Grow(len(raw))
		for i := 0; i < len(raw); i++ {
			if raw[i] == '\\' {
				i++
				decoded.WriteByte(stompEscape[raw[i]]) // checked by header
			} else {
				decoded.WriteByte(raw[i])
			}
		}
		host = decoded.String()
	} else {
		host = string(raw)
	}
	return &STOMPConnect{Command: cmd, Host: host, name: literalName(host)}, Match
}

var stompEscape = [256]byte{'r': '\r', 'n': '\n', 'c': ':', '\\': '\\'}

// CONNECT is exempt from STOMP header escaping. Reject duplicate
// routing and framing fields rather than choosing a broker's policy.
func (s *stompScan) header(line []byte, escape bool) bool {
	key, value, ok := bytes.Cut(line, []byte(":"))
	if !ok || len(key) == 0 || !utf8.Valid(line) {
		return false
	}
	if escape {
		if bytes.IndexByte(value, ':') >= 0 {
			return false
		}
		for i := 0; i < len(line); i++ {
			if line[i] == '\\' {
				i++
				if i == len(line) || stompEscape[line[i]] == 0 {
					return false
				}
			}
		}
	}
	switch string(key) {
	case "accept-version":
		if s.version {
			return false
		}
		for v := range bytes.SplitSeq(value, []byte(",")) {
			if string(v) == "1.1" || string(v) == "1.2" {
				s.version = true
			}
		}
		return s.version
	case "host":
		if len(value) == 0 || s.hostStart != 0 {
			return false
		}
		s.hostStart = s.start + len(key) + 1
		s.hostEnd = s.hostStart + len(value)
	case "content-length":
		if s.length || string(value) != "0" {
			return false
		}
		s.length = true
	}
	return true
}
