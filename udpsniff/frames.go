package udpsniff

import (
	"strings"

	"github.com/djylb/portmux/tlshello"
)

// RFC 9000 §§12.4, 17.2.2 and 19. Frame types here must fit in one
// byte. Check the entire authenticated packet before reporting Done.
func (h *Hello) frames(c cursor) State {
	if len(c) == 0 {
		return Invalid
	}
	closed := false
	// Borrow a complete first message until all remaining frames validate.
	var whole []byte
	for len(c) > 0 {
		typ := c[0]
		c = c[1:]
		switch typ {
		case 0, 1: // PADDING, PING
		case 2, 3: // ACK, ACK_ECN
			if !c.ack(typ == 3) {
				return Invalid
			}
		case 6: // CRYPTO
			offset, ok := c.number()
			if !ok {
				return Invalid
			}
			data, ok := c.field()
			if !ok || offset > MaxHello || len(data) > MaxHello-int(offset) {
				return Invalid
			}
			if len(data) == 0 {
				continue
			}
			if whole != nil {
				// Multiple frames must agree on every overlapping byte.
				if !h.insert(0, whole) {
					return Invalid
				}
				whole = nil
			}
			if h.stream == nil && offset == 0 && len(data) >= 4 && 4+u24(data[1:]) <= len(data) {
				whole = data
				continue
			}
			if !h.insert(int(offset), data) {
				return Invalid
			}
		case 0x1c: // Transport CONNECTION_CLOSE, never application close.
			if !c.skipNumbers(2) {
				return Invalid
			}
			if _, ok := c.field(); !ok {
				return Invalid
			}
			closed = true
		default:
			return Invalid
		}
	}
	if whole != nil {
		return h.parse(whole)
	}
	if h.stream != nil {
		if state := h.result(); state != More {
			return state
		}
	}
	if closed {
		return Invalid // RFC 9000 §10.2.2, no more handshake data.
	}
	return More
}

func (c *cursor) skipNumbers(n int) bool {
	for range n {
		if _, ok := c.number(); !ok {
			return false
		}
	}
	return true
}

// RFC 9000 §19.3.1. A gap skips one more packet than its encoding.
// Each iteration consumes input even for a malicious range count.
func (c *cursor) ack(ecn bool) bool {
	largest, ok := c.number()
	if !ok || !c.skipNumbers(1) {
		return false
	}
	count, ok := c.number()
	if !ok {
		return false
	}
	for {
		width, valid := c.number()
		if !valid || width > largest {
			return false
		}
		if count == 0 {
			return !ecn || c.skipNumbers(3)
		}
		count--
		gap, valid := c.number()
		if !valid || gap+2 > largest-width {
			return false
		}
		largest -= width + gap + 2
	}
}

const (
	pageSize  = 128
	maxRanges = 256
)

// Only touched pages exist. A bitmap keeps insertion and overlap checks
// constant time per byte regardless of the number or order of fragments.
type cryptoStream struct {
	pages  [MaxHello / pageSize]*page
	ranges int
	prefix int
}

type page struct {
	data [pageSize]byte
	bits [pageSize / 64]uint64
}

func (s *cryptoStream) has(i int) bool {
	if i < 0 || i >= MaxHello {
		return false
	}
	p := s.pages[i/pageSize]
	return p != nil && p.bits[i%pageSize/64]&(1<<(i%64)) != 0
}

func (h *Hello) insert(offset int, data []byte) bool {
	if h.stream == nil {
		h.stream = new(cryptoStream)
	}
	s := h.stream
	for j, v := range data {
		i := offset + j
		p := s.pages[i/pageSize]
		if p == nil {
			p = new(page)
			s.pages[i/pageSize] = p
		}
		index := i % pageSize
		if s.has(i) {
			if p.data[index] != v {
				return false // Conflicting retransmission.
			}
			continue
		}
		// A new byte starts a range unless joined to the left. Joining
		// to the right also removes the start of the following range.
		if !s.has(i - 1) {
			s.ranges++
		}
		if s.has(i + 1) {
			s.ranges--
		}
		p.data[index] = v
		p.bits[index/64] |= 1 << (index % 64)
	}
	for s.has(s.prefix) {
		s.prefix++
	}
	return s.ranges <= maxRanges
}

func (h *Hello) result() State {
	s := h.stream
	if s.prefix == 0 {
		return More
	}
	header := s.pages[0].data[:4]
	if header[0] != 1 {
		return Invalid
	}
	if s.prefix < 4 {
		return More
	}
	n := 4 + u24(header[1:])
	if n > MaxHello {
		return Invalid
	}
	if s.prefix < n {
		return More
	}
	msg := make([]byte, n)
	for i := 0; i < n; i += pageSize {
		copy(msg[i:], s.pages[i/pageSize].data[:])
	}
	return h.parse(msg)
}

func (h *Hello) parse(msg []byte) State {
	hello, err := tlshello.ParseHandshake(msg)
	if err != nil {
		return Invalid
	}
	h.name = hello.ServerName
	// Retaining a []string for thousands of one-byte protocols could
	// exceed MaxHello. Keep just their length-prefixed representation.
	var size int
	for _, name := range hello.ALPN {
		size += 1 + len(name)
	}
	var protocols strings.Builder
	protocols.Grow(size)
	for _, name := range hello.ALPN {
		protocols.WriteByte(byte(len(name) & 0xff))
		protocols.WriteString(name)
	}
	h.protocols = protocols.String()
	return Done
}
