// Package udpsniff recognizes the protocol of a UDP flow by its first datagrams.
package udpsniff

// Protocol is what a flow speaks.
type Protocol uint8

// The protocols whose first datagram is specific enough to tell.
const (
	Unknown Protocol = iota
	QUIC
	WireGuard
	DTLS
	STUN
	OpenVPN
	DNS
)

// String returns the lowercase protocol name or "unknown".
func (p Protocol) String() string {
	names := [...]string{
		Unknown: "unknown", QUIC: "quic", WireGuard: "wireguard", DTLS: "dtls",
		STUN: "stun", OpenVPN: "openvpn", DNS: "dns",
	}
	if int(p) >= len(names) {
		return names[Unknown]
	}
	return names[p]
}

// The 16-bit UDP length includes the eight-byte header. No jumbograms.
const maxDatagram = 1<<16 - 1 - 8

// Detect classifies the first datagram of a flow. It does not keep b, does
// not allocate, and returns Unknown for payloads larger than 65527 bytes.
func Detect(b []byte) Protocol {
	if len(b) < 14 || len(b) > maxDatagram { // The shortest match is a plain OpenVPN reset.
		return Unknown
	}
	// The QUIC versions, DTLS version and STUN cookie conflict with
	// DNS header fields. A DNS ID can look like a WireGuard type or an
	// OpenVPN opcode, though. Prefer a complete DNS parse to those
	// signatures, which leave most of the datagram opaque.
	switch {
	case b[0]&0x80 != 0 && isQUIC(b):
		return QUIC
	case isDTLS(b):
		return DTLS
	case isSTUN(b):
		return STUN
	case isDNS(b):
		return DNS
	case isWireGuard(b):
		return WireGuard
	case isOpenVPN(b):
		return OpenVPN
	default:
		return Unknown
	}
}

// State is the progress of a Hello.
type State uint8

// States of a Hello.
const (
	More    State = iota // further datagrams of the client are needed
	Done                 // ServerName and ALPN are valid
	Invalid              // no ClientHello can come of this flow; final
)

// MaxHello bounds the handshake message a Hello accepts, its four-octet
// header included: one TLS record.
const MaxHello = 16 << 10

// Hello assembles the TLS ClientHello from the Initial packets of a QUIC
// client. Use one zero value per flow, start with the datagram that Detect
// classified, and bound the wait and the number of datagrams at the caller.
// While incomplete it retains up to 16 KiB of handshake bytes, 2 KiB of
// bitmaps, 128 page pointers, counters and one set of Initial keys.
// Done retains only the name and encoded ALPN (together at most 16 KiB).
// Invalid releases all buffers. Add never retains its input.
type Hello struct {
	keys      *initialKeys
	stream    *cryptoStream
	name      string
	protocols string
	next      uint64
	state     State
}

// Add reads one datagram of the client. Datagrams outside 1200–65527 bytes
// count as lost. After Done or Invalid it returns the same state.
func (h *Hello) Add(datagram []byte) State {
	if h.state != More {
		return h.state
	}
	// RFC 9000 §§12.2, 14.1. The minimum applies to the whole datagram.
	if len(datagram) < minInitial || len(datagram) > maxDatagram {
		return More
	}
	for len(datagram) != 0 {
		p, ok := readPacket(datagram)
		if !ok {
			break // No trustworthy boundary for the next packet.
		}
		datagram = datagram[len(p.data):]
		if p.kind != 0 || !p.hasSample() {
			continue
		}
		if state := h.initial(p); state != More {
			h.keys, h.stream, h.state = nil, nil, state
			break
		}
	}
	return h.state
}

// ServerName is the name as sent, empty if absent.
func (h *Hello) ServerName() string { return h.name }

// ALPN lists the offered protocols in the client's order.
func (h *Hello) ALPN() []string {
	var names []string
	for s := h.protocols; len(s) > 0; {
		n := 1 + int(s[0])
		names = append(names, s[1:n])
		s = s[n:]
	}
	return names
}
