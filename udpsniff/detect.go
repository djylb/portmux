package udpsniff

import "encoding/binary"

func u16(b []byte) int { return int(binary.BigEndian.Uint16(b)) }

func u24(b []byte) int { return int(b[0])<<16 | u16(b[1:]) }

// WireGuard protocol, handshake, cookie reply and data message formats.
// The three reserved bytes are zero. Padding may stop at the MTU.
func isWireGuard(b []byte) bool {
	if len(b) < 4 {
		return false
	}
	switch binary.LittleEndian.Uint32(b) {
	case 1:
		return len(b) == 148
	case 2:
		return len(b) == 92
	case 3:
		return len(b) == 64
	case 4:
		return len(b) >= 32
	default:
		return false
	}
}

// RFC 8489 §§5, 14. Attribute lengths exclude the 32-bit alignment padding.
func isSTUN(b []byte) bool {
	if len(b) < 20 || b[0]&0xc0 != 0 || binary.BigEndian.Uint32(b[4:]) != 0x2112a442 ||
		len(b)%4 != 0 || u16(b[2:]) != len(b)-20 {
		return false
	}
	for b = b[20:]; len(b) != 0; {
		n := 4 + (u16(b[2:])+3)&^3
		if n > len(b) {
			return false
		}
		b = b[n:]
	}
	return true
}

// RFC 6347 §§4.1, 4.2.2-3 and RFC 9147 §§4, 5.2, 5.5. The first
// plaintext record can contain just a fragment of the ClientHello.
func isDTLS(b []byte) bool {
	if len(b) < 25 || b[0] != 22 || b[1] != 254 || (b[2] != 255 && b[2] != 253) ||
		u16(b[3:]) != 0 || b[13] != 1 {
		return false
	}
	record, message := u16(b[11:]), u24(b[14:])
	offset, fragment := u24(b[19:]), u24(b[22:])
	// Even with empty session ID and cookie, the body needs the version,
	// random, one cipher suite and one compression method.
	return message >= 42 && record <= len(b)-13 && record <= 1<<14 && fragment > 0 &&
		12+fragment <= record && offset+fragment <= message
}

// OpenVPN ssl_pkt.h, ssl_pkt.c (tls_pre_decrypt_lite, swap_hmac) and
// ssl.c (session_move_pre_start). The first reset carries no TLS data.
func isOpenVPN(b []byte) bool {
	const (
		v2    = 7 << 3
		v3    = 10 << 3
		plain = 1 + 8 + 1 + 4  // opcode, session, ACK count, message ID
		crypt = plain + 8 + 32 // long replay ID and tls-crypt tag
	)
	if len(b) < plain || (b[0] != v2 && b[0] != v3) || binary.BigEndian.Uint64(b[1:]) == 0 {
		return false
	}
	// packet_id.h and packet_id.c put the incremented counter before
	// the timestamp. ssl.c starts V3 early negotiation at EARLY_NEG_START.
	if b[0] == v3 {
		// tls_crypt.h and tls_crypt.c count the tag, key, optional
		// metadata and the trailing length itself in WKc.
		n := u16(b[len(b)-2:])
		id := binary.BigEndian.Uint32(b[9:])
		return n >= 32+256+2 && n <= 1024 && len(b) == crypt+n &&
			(id == 1 || id == 0x0f000001)
	}
	if len(b) == crypt && binary.BigEndian.Uint32(b[9:]) == 1 {
		return true // tls-crypt encrypts both ACK count and message ID.
	}
	if len(b) != plain {
		// crypto.c and crypto_openssl.c use the digest size, including
		// OpenSSL's 36-byte MD5-SHA1. The replay ID follows the HMAC.
		size := len(b) - plain - 8
		switch size {
		case 16, 20, 28, 32, 36, 48, 64:
			if binary.BigEndian.Uint32(b[9+size:]) != 1 {
				return false
			}
		default:
			return false
		}
	}
	return b[len(b)-5] == 0 && binary.BigEndian.Uint32(b[len(b)-4:]) == 0
}
