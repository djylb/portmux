package portmux

import (
	"bytes"
	"encoding/binary"
	"errors"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/djylb/portmux/hostmatch"
)

// Minecraft matches a Minecraft Java Edition handshake or legacy server
// list ping. With patterns it requires a name that matches an exact host
// or a leading "*." covering one label. Other patterns panic.
//
// Add exact names before wildcards, and Minecraft before OpenVPN, whose short
// reset header some handshakes resemble. What follows a NUL or a "?" in the
// name is ignored. A client may send the target of the server's SRV record in
// place of the name the player entered, so point the record at that name.
//
// The oldest pings, the bytes FE or FE 01, carry no name and can start longer
// packets. Only Minecraft without patterns matches them, once the client is
// done sending or the sniff timeout ends, which must be shorter than the
// client waits. Bedrock Edition uses UDP and is not covered.
func Minecraft(patterns ...string) Matcher {
	if len(patterns) == 0 {
		return minecraftMatcher{}
	}
	for _, p := range patterns {
		if err := checkMinecraftPattern(p); err != nil {
			panic(err)
		}
	}
	return minecraftMatcher{hostmatch.NewSet(patterns...)}
}

var errMinecraftPattern = errors.New("portmux: Minecraft requires an exact host or a leading *. wildcard")

func checkMinecraftPattern(p string) error {
	if p == "" || p == "*" || strings.HasPrefix(p, ".") {
		return errMinecraftPattern
	}
	return hostmatch.CheckPattern(p)
}

type minecraftMatcher struct{ hosts *hostmatch.Set }

func (m minecraftMatcher) String() string {
	if m.hosts == nil {
		return "Minecraft()"
	}
	return call("Minecraft", m.hosts.Patterns(), quote)
}

func (m minecraftMatcher) Match(in *Input) Result {
	if r := in.scanMinecraft(); r != Match || m.hosts == nil {
		return r
	}
	var scratch [mcMaxAddress]byte
	return matchIf(m.hosts.MatchOneLevel(hostmatch.Normalize(string(in.mc.host(in.data, scratch[:])))))
}

// MinecraftHandshake describes the first Java Edition packet. ServerName
// is the normalized host without mod data or connection properties.
// NextState is 1 for status, 2 for login or 3 for transfer. Legacy pings
// have state 1 and may omit the version, name and port (zero values).
type MinecraftHandshake struct {
	ServerName      string
	ProtocolVersion int32
	ServerPort      uint16
	NextState       byte
	Legacy          bool
}

// MinecraftHandshake returns the parsed handshake once the entire packet
// is available. Treat it as read-only. A lone FE or FE 01 is ambiguous
// until the end of input.
func (in *Input) MinecraftHandshake() (*MinecraftHandshake, Result) {
	if r := in.scanMinecraft(); r != Match {
		return nil, r
	}
	return in.mc.handshake(in.data), Match
}

// Keep offsets, never slices of the replay buffer. Materialize the stable
// result only when a resolver, connection or observer needs it.
type minecraftScan struct {
	head           *MinecraftHandshake
	version        int32
	start, end     int
	checked, units int
	port           uint16
	state          byte
	legacy         bool
	parsed         parseState
}

func (s *minecraftScan) handshake(b []byte) *MinecraftHandshake {
	if s.head == nil {
		var scratch [mcMaxAddress]byte
		s.head = &MinecraftHandshake{
			ServerName:      hostmatch.Normalize(string(s.host(b, scratch[:]))).String(),
			ProtocolVersion: s.version, ServerPort: s.port, NextState: s.state, Legacy: s.legacy,
		}
	}
	return s.head
}

// Decode the ASCII label bytes directly into caller storage. Folding
// here keeps even mixed-case host misses off the heap.
func (s *minecraftScan) host(b, dst []byte) []byte {
	host := b[s.start:s.end]
	step := 1
	if s.legacy {
		step = 2
	}
	if len(host) > 0 && host[step-1] == '[' {
		host = host[step : len(host)-step]
	}
	for i := range len(host) / step {
		c := host[(i+1)*step-1]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		dst[i] = c
	}
	return dst[:len(host)/step]
}

func (in *Input) scanMinecraft() Result {
	s := &in.mc
	if s.parsed.started && s.parsed.res != NeedMore {
		return s.parsed.res
	}
	b := in.data
	var r Result
	switch {
	case len(b) > 0 && b[0] == 0xfe && (len(b) == 1 || b[1] == 1 && len(b) == 2):
		r = NeedMore
		if in.endOfStream {
			s.state, s.legacy, r = 1, true, Match
		}
	case len(b) >= 3 && b[0] == 0xfe && b[1] == 1 && b[2] == 0xfa:
		r = s.ping(b)
	default:
		r = s.modern(b)
	}
	if r == NeedMore && in.final {
		r = NoMatch
	}
	s.parsed = parseState{res: r, started: true}
	return r
}

// Java VarInts use at most five groups (three for the frame length).
// Padding with zero groups is legal. Bound each value and its width by
// what can still fit in this frame, even before the last group arrives.
func minecraftInt(b []byte, width, limit int) (int32, int, Result) {
	var v int32
	for i, c := range b[:min(len(b), width)] {
		if i == 4 && c > 15 {
			return 0, 0, NoMatch
		}
		v |= int32(c&127) << (7 * i)
		if limit >= 0 && (v < 0 || int(v) > limit) {
			return 0, 0, NoMatch
		}
		if c < 128 {
			return v, i + 1, Match
		}
	}
	if len(b) >= width {
		return 0, 0, NoMatch
	}
	return v, len(b), NeedMore
}

const (
	mcPropertiesVersion = 778 // 26.4 raised String(255) to String(1024)
	mcMaxAddress        = 1024
)

func (s *minecraftScan) modern(b []byte) Result {
	// ID, version, byte count, nonempty address, port and intent.
	length, n, r := minecraftInt(b, 3, 4*5+3*mcMaxAddress+2)
	// A third group can only pad the length, since even the longest
	// handshake is smaller than 1<<14.
	if n == 2 && length < 7 {
		return NoMatch
	}
	if r != Match {
		return r
	}
	left := int(length)
	if left < 7 {
		return NoMatch
	}
	b = b[n:min(len(b), n+left)]
	_, k, r := minecraftInt(b, min(5, left-6), 0)
	if r != Match {
		return r
	}
	left -= k
	b = b[k:]
	version, k, r := minecraftInt(b, min(5, left-5), -1)
	if r != Match {
		return r
	}
	s.version = version
	left -= k
	b = b[k:]
	limit := 255
	if s.version >= mcPropertiesVersion {
		limit = mcMaxAddress
	}
	if left > 3*limit+12 {
		return NoMatch
	}
	size, w, r := minecraftInt(b, min(5, left-4), min(3*limit, left-4))
	if r == NeedMore && w > 0 {
		// A padded length still has to leave exactly two port bytes
		// and one to five intent bytes. Missing groups add multiples of
		// 128 (then 16384, already larger than any address).
		for width := w + 1; width <= 5; width++ {
			lo, hi := max(1, left-width-7), min(3*limit, left-width-3)
			candidate := int(size)
			if candidate < lo && w == 1 {
				candidate += ((lo - candidate + 127) / 128) * 128
			}
			if candidate >= lo && candidate <= hi {
				return NeedMore
			}
		}
		return NoMatch
	}
	if r != Match {
		return r
	}
	tail := left - w - int(size) - 2
	if size == 0 || tail < 1 || tail > 5 {
		return NoMatch
	}
	s.start = n + int(length) - left + w
	b = b[w:]
	if r = s.address(b[:min(len(b), int(size))], int(size), limit); r != Match {
		return r
	}
	if len(b) < int(size)+2 {
		return NeedMore
	}
	s.port = binary.BigEndian.Uint16(b[size:])
	b = b[size+2:]
	if len(b) > 0 && b[0]&127 == 0 {
		return NoMatch
	}
	_, w, r = minecraftInt(b, tail, 3)
	if r == Match {
		if w != tail {
			return NoMatch
		}
		s.state = b[0] & 127
	}
	return r
}

// Count UTF-16 units as the Java string codec does. A suffix is opaque
// for routing but still part of the length and UTF-8 checks.
func (s *minecraftScan) address(b []byte, size, limit int) Result {
	for s.checked < len(b) {
		p := b[s.checked:]
		c := p[0]
		if s.end == 0 {
			if c == 0 || c == '?' && s.version >= mcPropertiesVersion {
				if !validMinecraftHost(b[:s.checked]) {
					return NoMatch
				}
				s.end = s.start + s.checked
			} else if !minecraftHostByte(c) || c == '.' && (s.checked == 0 || b[s.checked-1] == '.') {
				return NoMatch
			}
		}
		r, n := utf8.DecodeRune(p)
		if r == utf8.RuneError && n == 1 {
			if !utf8.FullRune(p) {
				width := 2
				if c >= 0xf0 {
					width = 4
				} else if c >= 0xe0 {
					width = 3
				}
				if width <= size-s.checked && (width < 4 || limit-s.units >= 2) {
					return NeedMore
				}
			}
			return NoMatch
		}
		s.checked += n
		s.units += utf16.RuneLen(r)
		if size-s.checked > 3*(limit-s.units) {
			return NoMatch
		}
	}
	if len(b) < size {
		return NeedMore
	}
	if s.end == 0 {
		if !validMinecraftHost(b) {
			return NoMatch
		}
		s.end = s.start + size
	}
	return Match
}

func minecraftHostByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("-._:%[]", c) >= 0
}

func validMinecraftHost(host []byte) bool {
	if bytes.ContainsAny(host, ":%[]") {
		if host[0] == '[' && host[len(host)-1] == ']' {
			host = host[1 : len(host)-1]
		}
		return minecraftIPv6(string(host))
	}
	return len(host) > 0 && host[0] != '.' && !bytes.Contains(host, []byte(".."))
}

// Only validate the literal. Parsing an address here would allocate even
// for a miss (the error retains the input). Count the 16-bit groups on
// either side of the optional compression marker, including a dotted tail.
func minecraftIPv6(host string) bool {
	ip, zone, scoped := strings.Cut(host, "%")
	if scoped && (zone == "" || strings.ContainsAny(zone, "%:[]")) {
		return false
	}
	left, right, compressed := strings.Cut(ip, "::")
	groups := 0
	for i, part := range [...]string{left, right} {
		for part != "" {
			field, rest, more := strings.Cut(part, ":")
			if more && rest == "" {
				return false
			}
			part = rest
			if strings.Contains(field, ".") {
				if i == 0 && compressed || more || !minecraftDottedTail(field) {
					return false
				}
				groups += 2
				continue
			}
			if len(field) < 1 || len(field) > 4 {
				return false
			}
			for j := range len(field) {
				c := field[j]
				if strings.IndexByte("0123456789abcdefABCDEF", c) < 0 {
					return false
				}
			}
			groups++
		}
	}
	if compressed {
		return groups < 8
	}
	return groups == 8
}

func minecraftDottedTail(s string) bool {
	for i := range 4 {
		field, rest, more := strings.Cut(s, ".")
		if more != (i < 3) {
			return false
		}
		s = rest
		if len(field) == 0 || len(field) > 3 || len(field) > 1 && field[0] == '0' {
			return false
		}
		n := 0
		for i := range len(field) {
			if field[i] < '0' || field[i] > '9' {
				return false
			}
			n = n*10 + int(field[i]-'0')
		}
		if n > 255 {
			return false
		}
	}
	return true
}

const mcPingHeader = "\xfe\x01\xfa\x00\x0b\x00M\x00C\x00|\x00P\x00i\x00n\x00g\x00H\x00o\x00s\x00t"

func (s *minecraftScan) ping(b []byte) Result {
	const start = len(mcPingHeader) + 5
	if r := matchPrefixes(b, []string{mcPingHeader}); r != Match {
		return r
	}
	if len(b) > len(mcPingHeader) && b[len(mcPingHeader)] > 2 {
		return NoMatch
	}
	if len(b) < len(mcPingHeader)+2 {
		return NeedMore
	}
	size := int(binary.BigEndian.Uint16(b[len(mcPingHeader):])) - 7
	if size < 2 || size > 510 || size%2 != 0 {
		return NoMatch
	}
	if len(b) >= start-2 && b[start-3] < 73 {
		return NoMatch
	}
	if len(b) >= start-1 && b[start-2] != 0 {
		return NoMatch
	}
	if len(b) < start {
		return NeedMore
	}
	if int(b[start-1])*2 != size {
		return NoMatch
	}
	s.start, s.end, s.legacy = start, start+size, true
	for s.checked < size && start+s.checked < len(b) {
		c := b[start+s.checked]
		if s.checked%2 == 0 && c != 0 || s.checked%2 != 0 && (!minecraftHostByte(c) || c == '.' && (s.checked == 1 || b[start+s.checked-2] == '.')) {
			return NoMatch
		}
		s.checked++
	}
	if len(b) < s.end {
		return NeedMore
	}
	var host [255]byte
	for i := range size / 2 {
		host[i] = b[start+2*i+1]
	}
	if !validMinecraftHost(host[:size/2]) {
		return NoMatch
	}
	for _, c := range b[s.end:min(len(b), s.end+2)] {
		if c != 0 {
			return NoMatch
		}
	}
	if len(b) < s.end+4 {
		return NeedMore
	}
	s.version = int32(b[start-3])
	s.state = 1
	s.port = binary.BigEndian.Uint16(b[s.end+2:])
	return Match
}
