package udpsniff

import (
	"bytes"
	"encoding/binary"
	"slices"
	"testing"
)

type example struct {
	data []byte
	want Protocol
}

func wireMessage(typ byte, n int) []byte {
	b := make([]byte, n)
	b[0] = typ
	binary.LittleEndian.PutUint32(b[4:], 42)
	return b
}

func reset(hmac, wkc int, crypt bool) []byte {
	b := fromHex("380102030405060708")
	if crypt {
		id := uint32(1)
		if wkc != 0 {
			b[0] = 0x50
			id = 0x0f000001
		}
		b = binary.BigEndian.AppendUint32(b, id)
		b = binary.BigEndian.AppendUint32(b, 1700000000)
		b = append(b, bytes.Repeat([]byte{0xab}, 32+5)...)
		if wkc != 0 {
			b = append(b, make([]byte, wkc-2)...)
			b = binary.BigEndian.AppendUint16(b, uint16(wkc))
		}
		return b
	}
	if hmac != 0 {
		b = append(b, bytes.Repeat([]byte{0x55}, hmac)...)
		b = binary.BigEndian.AppendUint32(b, 1)
		b = binary.BigEndian.AppendUint32(b, 1700000000)
	}
	return append(b, 0, 0, 0, 0, 0)
}

func dtlsHello() []byte {
	// RFC 6347 §4.2.1, empty session ID and cookie, one cipher suite.
	body := append([]byte{254, 253}, make([]byte, 32)...)
	body = append(body, 0, 0, 0, 2, 0xc0, 0x2f, 1, 0)
	b := fromHex("16fefd000000000000000000360100002a000000000000002a")
	return append(b, body...)
}

func earlyData(version uint32) []byte {
	b := fromHex("d0000000010801020304050607080014")
	if version == version2 {
		b[0] = 0xa0 // Cleared fixed bit.
		binary.BigEndian.PutUint32(b[1:], version)
	}
	return append(b, make([]byte, 20)...)
}

const (
	question  = "076578616d706c6503636f6d00"
	lookup    = "aabb01300001000000000000" + question + "00010001"
	edns      = "00002904d0000080000006000c00020000"
	authority = "c00c00060001000000000018c00cc00c0000000100000002000000030000000400000005"
)

func examples() []example {
	fragment := dtlsHello()[:30]
	fragment[2], fragment[12], fragment[21], fragment[24] = 255, 17, 37, 5
	cases := []example{
		{fromHex(clientV1), QUIC}, {fromHex(clientV2), QUIC},
		{earlyData(version1), QUIC}, {earlyData(version2), QUIC},
		{wireMessage(1, 148), WireGuard}, {wireMessage(2, 92), WireGuard},
		{wireMessage(3, 64), WireGuard}, {wireMessage(4, 32), WireGuard}, {wireMessage(4, 33), WireGuard}, {wireMessage(4, 80), WireGuard},
		{dtlsHello(), DTLS}, {fragment, DTLS},
		{fromHex(bindingRequest), STUN}, {fromHex("000100002112a442000102030405060708090a0b"), STUN},
		{reset(0, 0, false), OpenVPN}, {reset(0, 0, true), OpenVPN},
		{reset(0, 299, true), OpenVPN}, {reset(0, 1024, true), OpenVPN},
		{fromHex(lookup), DNS},
		{fromHex("1234010000010000000000010000020001" + edns), DNS},
		{fromHex("123400000001000000010000" + question + "00fb0001" + authority), DNS},
		{fromHex("123424000001000100000000" + question + "00060001" + authority), DNS},
		{fromHex("123428000001000100010000" + question + "00060001" +
			"c00c000100fe000000000000c00c000100010000003c0004c0000201"), DNS},
		{fromHex("123401000001000000000001" + question + "00010001" +
			"036b65790000fa00ff0000000000210b686d61632d73686132353600000000000001012c000401020304123400000000"), DNS},
		{fromHex("123401000001000000000001" + question + "00010001" +
			"00001800ff0000000000140000080000000000000000000000000000010001"), DNS},
	}
	for _, size := range []int{16, 20, 28, 32, 36, 48, 64} {
		cases = append(cases, example{reset(size, 0, false), OpenVPN})
	}
	return cases
}

func TestDetect(t *testing.T) {
	for i, ex := range examples() {
		b := ex.data
		if got := Detect(b); got != ex.want {
			t.Errorf("example %d, Detect = %d, want %d", i, got, ex.want)
		}
		for proto, match := range []func([]byte) bool{nil, isQUIC, isWireGuard, isDTLS, isSTUN, isOpenVPN, isDNS} {
			if match != nil && match(b) != (Protocol(proto) == ex.want) {
				t.Errorf("example %d, unexpected result for rule %d", i, proto)
			}
		}
		if n := testing.AllocsPerRun(100, func() { Detect(b) }); n != 0 {
			t.Errorf("example %d allocated %v times", i, n)
		}
		for j, original := range b {
			probe(b[:j])
			b[j] ^= 0xff
			probe(b)
			b[j] = original
		}
	}
}

func probe(b []byte) {
	Detect(b)
	var h Hello
	h.Add(b)
}

func changed(b []byte, i int, v byte) []byte {
	out := slices.Clone(b)
	out[i] = v
	return out
}

func TestUnknown(t *testing.T) {
	v1, v2 := fromHex(clientV1), fromHex(clientV2)
	stun, dtls := fromHex(bindingRequest), dtlsHello()
	auth, plain, crypt, v3 := reset(20, 0, false), reset(0, 0, false), reset(0, 0, true), reset(0, 299, true)
	for i, b := range [][]byte{
		nil, make([]byte, 1200), v1[:1199], changed(v1, 0, 0x40), changed(v1, 4, 0), changed(v1, 4, 2),
		changed(v1, 0, 0xe0), changed(v1, 0, 0xf0), changed(v2, 0, 0xc0), changed(v2, 0, 0xf0),
		changed(v1, 5, 21), changed(v1, 14, 21), changed(v1, 15, 0xff), changed(v1, 17, 0xff),
		changed(v1, 16, 0), changed(earlyData(version1), 15, 19),
		wireMessage(1, 147), wireMessage(2, 93), wireMessage(3, 63), wireMessage(4, 31),
		changed(wireMessage(4, 32), 2, 1), wireMessage(5, 32),
		changed(stun, 0, 64), changed(stun, 4, 0), changed(stun, 3, 4), changed(stun, 23, 255), stun[:107],
		changed(dtls, 0, 23), changed(dtls, 2, 254), changed(dtls, 4, 1), changed(dtls, 13, 2),
		changed(dtls, 21, 1), changed(changed(dtls, 16, 1), 24, 1), changed(dtls, 24, 0), changed(dtls, 12, 53), dtls[:len(dtls)-1],
		changed(plain, 0, 0x39), changed(plain, 0, 0x40), changed(plain, 9, 1), changed(plain, 13, 1),
		changed(auth, 32, 0), changed(auth, 37, 1), changed(auth, 41, 1), reset(21, 0, false),
		changed(crypt, 12, 0), changed(v3, 9, 1), changed(v3, len(v3)-1, 0), reset(0, 289, true), reset(0, 1025, true),
	} {
		if got := Detect(b); got != Unknown {
			t.Errorf("invalid example %d (%x) matched %d", i, b[:min(25, len(b))], got)
		}
	}
	if Detect(changed(v1, 0, 0x80)) != QUIC || Detect(changed(v3, 9, 0)) != OpenVPN {
		t.Fatal("missed greased QUIC or legacy V3")
	}
}

func TestDNS(t *testing.T) {
	q := fromHex(lookup)
	long := bytes.Repeat(append([]byte{63}, bytes.Repeat([]byte{'a'}, 63)...), 3)
	long = append(long, 62)
	long = append(long, make([]byte, 62)...)
	name := append(slices.Clone(q[:12]), long...)
	name = append(name, 0, 0, 1, 0, 1)
	// A complete 32-byte question with the type-4 WireGuard prefix.
	both := fromHex("040000000001000000000000" + "076578616d706c6503636f6d0278610000010001")
	if Detect(both) != DNS || !isWireGuard(both) {
		t.Errorf("ambiguous DNS name (%x)", both)
	}
	if Detect(slices.Delete(changed(name, 204, 61), 205, 206)) != DNS {
		t.Fatal("255-byte name rejected")
	}
	for i, b := range [][]byte{
		name, changed(q, 2, 0x81), changed(q, 2, 0x08), changed(q, 3, 64), changed(q, 5, 2), changed(q, 5, 0),
		changed(q, 12, 64), changed(q, 12, 128), changed(q, 12, 0xc0), changed(q, 2, 0x28),
		append(slices.Clone(q), 0), fromHex("000001000001000000000000c00000010001"),
		fromHex("1234010000010000000000020000010001" + edns + edns),
		fromHex("1234010000010000000000010000010001" + edns[:len(edns)-6] + "030000"),
		fromHex("123401000001000100000000" + question + "00010001" + authority),
		fromHex("123401000001000000010000" + question + "00010001" + authority),
		fromHex("123428000001000100000000" + question + "00060001c00c00010001000000010004c0000201"),
		fromHex("123428000001000000010000" + question + "00060001c00c000100ff000000000004c0000201"),
		fromHex("123428000001000000010000" + question + "00060001c00c000100fe00000000000100"),
		fromHex("123424000001000100000000" + question + "00060001c01d" + authority[4:]),
		fromHex("123424000001000100000000" + question + "00060001c00d" + authority[4:]),
		fromHex("123424000001000100000000" + question + "00060001" + authority[:24] + "c0ff" + authority[28:]),
	} {
		if Detect(b) != Unknown {
			t.Errorf("bad DNS message %d accepted", i)
		}
	}
}

func FuzzDetect(f *testing.F) {
	for _, data := range invalidSizes() {
		f.Add(data)
	}
	for _, ex := range examples() {
		f.Add(ex.data)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		if Detect(b) > DNS {
			t.Fatal("unknown result")
		}
	})
}

func invalidSizes() [][]byte {
	oversized := make([]byte, maxDatagram+1)
	copy(oversized, fromHex(clientV1))
	return [][]byte{{}, {0xc0}, reset(0, 0, false)[:13], oversized, wireMessage(4, 1<<16)}
}

func TestDatagramSizes(t *testing.T) {
	var h Hello
	for _, data := range invalidSizes() {
		if Detect(data) != Unknown || h.Add(data) != More || h.keys != nil || h.stream != nil {
			t.Errorf("accepted %d bytes", len(data))
		}
	}
	if Detect(wireMessage(4, maxDatagram)) != WireGuard || h.Add(fromHex(clientV1)) != Done {
		t.Fatal("missed valid datagram")
	}
}

func TestProtocolString(t *testing.T) {
	for i, want := range []string{"unknown", "quic", "wireguard", "dtls", "stun", "openvpn", "dns", "unknown"} {
		if got := Protocol(i).String(); got != want {
			t.Errorf("protocol %d = %q, want %q", i, got, want)
		}
	}
}
