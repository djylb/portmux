package udpsniff

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	"slices"
)

const (
	version1   = 1
	version2   = 0x6b3343cf
	minInitial = 1200
)

type packet struct {
	data     []byte
	dcid     []byte
	pnOffset int
	version  uint32
	kind     byte
}

func isQUIC(b []byte) bool {
	p, ok := readPacket(b)
	// RFC 9000 §§7.2, 14.1. A reordered 0-RTT packet can arrive alone.
	return ok && p.hasSample() && (p.kind == 0 && len(p.dcid) >= 8 && len(b) >= minInitial || p.kind == 1)
}

// RFC 9001 §5.4.2 samples after the longest possible packet number.
func (p packet) hasSample() bool { return len(p.data)-p.pnOffset >= 4+aes.BlockSize }

// RFC 8999 §5.1, RFC 9000 §17.2, RFC 9369 §§3.1-2. Ignore the fixed
// bit (RFC 9287 §3). Handshake also has a Length, so Add can skip it.
func readPacket(b []byte) (packet, bool) {
	if len(b) < 7 || b[0]&0x80 == 0 {
		return packet{}, false
	}
	version := binary.BigEndian.Uint32(b[1:])
	typ := (b[0] >> 4) & 3
	switch version {
	case version1:
	case version2:
		typ = (typ + 3) & 3
	default:
		return packet{}, false
	}
	d := int(b[5])
	if typ == 3 || d > 20 || len(b) < 7+d {
		return packet{}, false
	}
	s := int(b[6+d])
	if s > 20 || len(b) < 7+d+s {
		return packet{}, false
	}
	c := cursor(b[7+d+s:])
	if typ == 0 {
		if _, ok := c.field(); !ok {
			return packet{}, false
		}
	}
	payload, ok := c.field()
	if !ok {
		return packet{}, false
	}
	end := len(b) - len(c)
	return packet{data: b[:end], dcid: b[6 : 6+d], pnOffset: end - len(payload), version: version, kind: typ}, true
}

type cursor []byte

// RFC 9000 §16. Non-minimal encodings are allowed except for frame types.
func (c *cursor) number() (uint64, bool) {
	b := *c
	if len(b) == 0 {
		return 0, false
	}
	n := 1 << (b[0] >> 6)
	if n > len(b) {
		return 0, false
	}
	v := uint64(b[0] & 63)
	for _, x := range b[1:n] {
		v = v<<8 | uint64(x)
	}
	*c = b[n:]
	return v, true
}

func (c *cursor) field() ([]byte, bool) {
	n, ok := c.number()
	if !ok || n > uint64(len(*c)) {
		return nil, false
	}
	data := (*c)[:n]
	*c = (*c)[n:]
	return data, true
}

type initialKeys struct {
	hp      cipher.Block
	aead    cipher.AEAD
	iv      [12]byte
	version uint32
}

// RFC 9001 §§5.1-2 and RFC 9369 §3.3. Only the salt and the three
// packet protection labels change in v2.
func deriveKeys(version uint32, dcid []byte) *initialKeys {
	salt := []byte{
		0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17,
		0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a,
	}
	prefix := "quic "
	if version == version2 {
		salt = []byte{
			0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93,
			0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9,
		}
		prefix = "quicv2 "
	}
	secret, err := hkdf.Extract(sha256.New, dcid, salt)
	if err != nil {
		return nil
	}
	client := expand(secret, "client in", sha256.Size)
	key, err := aes.NewCipher(expand(client, prefix+"key", 16))
	if err != nil {
		return nil
	}
	aead, err := cipher.NewGCM(key)
	if err != nil {
		return nil
	}
	hp, err := aes.NewCipher(expand(client, prefix+"hp", 16))
	if err != nil {
		return nil
	}
	return &initialKeys{hp: hp, aead: aead, iv: [12]byte(expand(client, prefix+"iv", 12)), version: version}
}

// RFC 8446 §7.1, HKDF-Expand-Label with empty context and fixed sizes.
func expand(secret []byte, label string, size byte) []byte {
	label = "tls13 " + label
	info := string([]byte{0, size, byte(len(label) & 0xff)}) + label + "\x00"
	out, err := hkdf.Expand(sha256.New, secret, info, int(size))
	if err != nil {
		panic(err) // All output lengths are at most one SHA-256 block.
	}
	return out
}

// RFC 9000 Appendix A.3. Pick the closest packet number to expected.
func packetNumber(expected, low uint64, n int) uint64 {
	window := uint64(1) << (8 * n)
	pn := expected&^(window-1) | low
	if pn+window/2 <= expected && pn < 1<<62-window {
		return pn + window
	}
	if pn > expected+window/2 && pn >= window {
		return pn - window
	}
	return pn
}

func (k *initialKeys) nonce(pn uint64) []byte {
	iv := k.iv
	binary.BigEndian.PutUint64(iv[4:], binary.BigEndian.Uint64(iv[4:])^pn)
	return iv[:]
}

// RFC 9001 §§5.3-4. Unmask and decrypt a private copy in place. Neither
// the packet number nor the reserved bits are trustworthy before Open.
func (h *Hello) initial(p packet) State {
	k := h.keys
	if k == nil {
		if len(p.dcid) < 8 {
			return More
		}
		k = deriveKeys(p.version, p.dcid)
	}
	if k == nil || k.version != p.version {
		return More
	}
	b := slices.Clone(p.data)
	var mask [aes.BlockSize]byte
	k.hp.Encrypt(mask[:], b[p.pnOffset+4:])
	b[0] ^= mask[0] & 15
	n := 1 + int(b[0]&3)
	var low uint64
	for i, x := range mask[1 : 1+n] {
		b[p.pnOffset+i] ^= x
		low = low<<8 | uint64(b[p.pnOffset+i])
	}
	pn := packetNumber(h.next, low, n)
	end := p.pnOffset + n
	plaintext, err := k.aead.Open(b[end:end], k.nonce(pn), b[end:], b[:end])
	if err != nil {
		return More
	}
	if b[0]&0x0c != 0 || pn >= 1<<62 {
		return Invalid
	}
	h.keys = k
	h.next = max(h.next, pn+1)
	return h.frames(plaintext)
}
