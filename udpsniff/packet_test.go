package udpsniff

import (
	"crypto/aes"
	"crypto/tls"
	"encoding/binary"
	"testing"
)

// makeHello returns the Initial handshake bytes from a TLS client.
func makeHello(tb testing.TB, name string, offered []string, curves []tls.CurveID, params []byte) []byte {
	tb.Helper()
	client := tls.QUICClient(&tls.QUICConfig{TLSConfig: &tls.Config{
		ServerName: name, MinVersion: tls.VersionTLS13, NextProtos: offered, CurvePreferences: curves,
	}})
	client.SetTransportParameters(params)
	if err := client.Start(tb.Context()); err != nil {
		tb.Fatal(err)
	}
	defer func() { _ = client.Close() }()
	var msg []byte
	for {
		event := client.NextEvent()
		if event.Kind == tls.QUICErrorEvent {
			tb.Fatal(event.Err)
		}
		if event.Kind == tls.QUICNoEvent {
			if len(msg) == 0 {
				tb.Fatal("no ClientHello")
			}
			return msg
		}
		if event.Kind == tls.QUICWriteData {
			if event.Level != tls.QUICEncryptionLevelInitial {
				tb.Fatal("unexpected handshake level")
			}
			msg = append(msg, event.Data...)
		}
	}
}

// appendNumber appends a QUIC variable-length integer.
func appendNumber(b []byte, v uint64) []byte {
	switch {
	case v < 64:
		return append(b, byte(v))
	case v < 1<<14:
		return binary.BigEndian.AppendUint16(b, 0x4000|uint16(v))
	case v < 1<<30:
		return binary.BigEndian.AppendUint32(b, 0x80000000|uint32(v))
	default:
		return binary.BigEndian.AppendUint64(b, 0xc000000000000000|v)
	}
}

// cryptoFrame encodes a fragment of the Initial CRYPTO stream.
func cryptoFrame(offset uint64, data []byte) []byte {
	b := appendNumber([]byte{6}, offset)
	b = appendNumber(b, uint64(len(data)))
	return append(b, data...)
}

// sealer keeps the original client Initial keys even if the DCID changes.
type sealer struct {
	*initialKeys
	dcid  []byte
	flags byte
}

func newSealer(version uint32) sealer {
	dcid := fromHex("8394c8f03e515708")
	flags := byte(0xc0)
	if version == version2 {
		flags = 0xd0
	}
	return sealer{deriveKeys(version, dcid), dcid, flags}
}

// seal protects one packet, padding it to at least size bytes.
func (s sealer) seal(pn uint64, width, size int, frames []byte) []byte {
	dcidLen := len(s.dcid)
	if width < 1 || width > 4 || dcidLen > 20 {
		panic("invalid QUIC header dimensions")
	}
	b := binary.BigEndian.AppendUint32([]byte{s.flags | byte(width-1)}, s.version)
	b = append(b, byte(dcidLen))
	b = append(b, s.dcid...)
	b = append(b, 2, 9, 8, 3, 1, 2, 3) // SCID and token
	n := max(4+16, width+len(frames)+16, size-len(b)-2)
	if n >= 1<<14 {
		panic("test packet too long")
	}
	b = binary.BigEndian.AppendUint16(b, 0x4000|uint16(n))
	offset := len(b)
	b = append(b, binary.BigEndian.AppendUint64(nil, pn)[8-width:]...)
	plain := make([]byte, n-width-16)
	copy(plain, frames)

	b = s.aead.Seal(b, s.nonce(pn), plain, b)
	var mask [aes.BlockSize]byte
	s.hp.Encrypt(mask[:], b[offset+4:])
	b[0] ^= mask[0] & 15
	for i := range width {
		b[offset+i] ^= mask[i+1]
	}
	return b
}
