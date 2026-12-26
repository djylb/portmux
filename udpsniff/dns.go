package udpsniff

import "encoding/binary"

const (
	query  = 0
	notify = 4
	update = 5
	soa    = 6
	sig    = 24
	opt    = 41
	tsig   = 250
	ixfr   = 251
)

// RFC 1035 §4.1, RFC 1996 §3.7 and RFC 2136 §§2.2-3. AD and CD
// (RFC 4035 §3.2) are no longer part of the reserved field.
func isDNS(b []byte) bool {
	if len(b) < 17 || b[2]&0x80 != 0 || b[3]&0x40 != 0 || u16(b[4:]) != 1 {
		return false
	}
	op := b[2] >> 3
	if op != query && op != notify && op != update {
		return false
	}
	if u16(b[6:])|u16(b[8:])|u16(b[10:]) == 0 {
		return dnsMessage(b, op, nil)
	}
	return dnsMessage(b, op, new(suffixes))
}

// A compression pointer has 14 bits. Cache the expanded size at each
// completed label boundary, so even a chain of pointers costs one lookup
// per name. A lone question has no possible targets and needs no table.
type suffixes [1 << 14]byte

// RFC 1035 §§2.3.4, 4.1.4. Return the end of the encoded name or -1.
func (s *suffixes) name(b []byte, start int) int {
	i := start
	for i < len(b) && i-start < 255 {
		n := int(b[i])
		if n > 0 && n <= 63 {
			i += n + 1
			continue
		}
		end, tail := i+1, 1
		if n != 0 {
			if n < 192 || i+1 >= len(b) || s == nil {
				return -1
			}
			tail = int(s[u16(b[i:])&0x3fff])
			end++
		}
		if tail == 0 || i-start+tail > 255 {
			return -1
		}
		if s != nil {
			for j := start; j <= i && j < len(s); j += 1 + int(b[j]) {
				s[j] = byte((i - j + tail) & 0xff)
			}
		}
		return end
	}
	return -1
}

func dnsMessage(b []byte, op byte, s *suffixes) bool {
	i := s.name(b, 12)
	if i < 0 || i+4 > len(b) {
		return false
	}
	qtype, class := u16(b[i:]), u16(b[i+2:])
	if qtype == 0 || class == 0 || (op == update && (qtype != soa || class == 254 || class == 255)) {
		return false
	}
	i += 4
	counts := [...]int{u16(b[6:]), u16(b[8:]), u16(b[10:])}
	// RFC 1995 §3 permits the client's SOA in an IXFR query.
	if op == query && (counts[0] != 0 || counts[1] > 1 || counts[1] != 0 && qtype != ixfr) {
		return false
	}
	seenOPT := false
	for section, count := range counts {
		for left := count; left > 0; left-- {
			owner := i
			i = s.name(b, i)
			if i < 0 || i+10 > len(b) {
				return false
			}
			typ, rrclass := u16(b[i:]), u16(b[i+2:])
			ttl := binary.BigEndian.Uint32(b[i+4:])
			size := u16(b[i+8:])
			i += 10
			end := i + size
			if typ == 0 || end > len(b) {
				return false
			}
			additional := section == 2
			switch {
			case typ == opt: // RFC 6891 §6.1
				if !additional || seenOPT || b[owner] != 0 || !options(b[i:end]) {
					return false
				}
				seenOPT = true
			case typ == tsig: // RFC 8945 §§4.2, 5.2
				if !additional || left != 1 || rrclass != 255 || ttl != 0 || !validTSIG(b[i:end]) {
					return false
				}
			case typ == sig && additional: // RFC 2931 §3.1, SIG(0)
				if left != 1 || size < 20 || u16(b[i:]) != 0 {
					return false
				}
				signer := s.name(b[:end], i+18)
				if signer < 0 || signer >= end {
					return false
				}
			case op == query && (additional || typ != soa || rrclass != class):
				return false
			case op == update && !additional:
				// RFC 2136 §§3.2.5, 3.4.1.3. Prerequisites and
				// deletions have zero TTL. Class ANY, and NONE in
				// prerequisites, omit the value even for fixed-size RRs.
				if (section == 0 || rrclass != class) && ttl != 0 {
					return false
				}
				if typ >= ixfr && typ < 255 {
					return false
				}
				if rrclass == 255 || section == 0 && rrclass == 254 {
					if size != 0 {
						return false
					}
				} else if (rrclass != class && rrclass != 254) || typ == 255 || !s.rdata(b[:end], i, typ, class) {
					return false
				}
			default:
				if rrclass == 0 || !s.rdata(b[:end], i, typ, rrclass) {
					return false
				}
			}
			i = end
		}
	}
	return i == len(b)
}

// RFC 1035 §3.3. Check embedded names and common fixed-size records.
// Unknown types have opaque RDATA bounded by the enclosing RDLENGTH.
func (s *suffixes) rdata(b []byte, i, typ, class int) bool {
	switch typ {
	case 1: // A
		return class != 1 || len(b)-i == 4
	case 28: // AAAA, RFC 3596 §2.2
		return class != 1 || len(b)-i == 16
	case 2, 3, 4, 5, 7, 8, 9, 12: // NS, MD, MF, CNAME, MB, MG, MR, PTR
		return s.name(b, i) == len(b)
	case 15: // MX
		return s.name(b, i+2) == len(b)
	case soa, 14: // SOA, MINFO
		i = s.name(b, i)
		if i < 0 {
			return false
		}
		i = s.name(b, i)
		if typ == soa {
			return i >= 0 && i+20 == len(b)
		}
		return i == len(b)
	case 16: // TXT
		if i == len(b) {
			return false
		}
		for i < len(b) {
			i += 1 + int(b[i])
		}
		return i == len(b)
	default:
		return true
	}
}

func options(b []byte) bool {
	for len(b) > 0 {
		if len(b) < 4 || u16(b[2:]) > len(b)-4 {
			return false
		}
		b = b[4+u16(b[2:]):]
	}
	return true
}

func validTSIG(b []byte) bool {
	// Uncompressed algorithm name, time, fudge, MAC, original ID,
	// error and other data. The signature itself is opaque.
	i := (*suffixes)(nil).name(b, 0)
	if i < 0 || i+10 > len(b) {
		return false
	}
	i += 10 + u16(b[i+8:])
	return i+6 <= len(b) && i+6+u16(b[i+4:]) == len(b)
}
