package udpsniff

import (
	"bytes"
	"crypto/tls"
	"net/netip"
	"slices"
	"testing"
)

const serverName = "Mixed"

var offered = []string{"h3", "h3-29", "custom\x00protocol"}

func clientHello(tb testing.TB, name string, curves ...tls.CurveID) []byte {
	tb.Helper()
	return makeHello(tb, name, offered, curves, []byte{})
}

func checkHello(t *testing.T, h *Hello, name string, alpn []string) {
	t.Helper()
	if h.ServerName() != name || !slices.Equal(h.ALPN(), alpn) {
		t.Fatalf("got %q %q, want %q %q", h.ServerName(), h.ALPN(), name, alpn)
	}
	if h.Add(nil) != Done || h.keys != nil || h.stream != nil {
		t.Fatal("Done did not release assembly state")
	}
}

func TestClientInitial(t *testing.T) {
	for _, v := range []string{clientV1, clientV2} {
		b := fromHex(v)
		var h Hello
		if len(b) != 1200 || h.Add(b) != Done || !bytes.Equal(b, fromHex(v)) {
			t.Fatal("RFC Initial failed or was modified")
		}
		checkHello(t, &h, string(fromHex(question)[1:8])+"."+string(fromHex(question)[9:12]), []string{"alpn"})
	}
}

func TestSplit(t *testing.T) {
	// Default curves include X25519MLKEM768.
	msg := clientHello(t, serverName)
	if len(msg) <= 1200 || len(msg) > 2200 {
		t.Fatalf("expected a two-datagram ClientHello, got %d bytes", len(msg))
	}
	for _, version := range []uint32{version1, version2} {
		s := newSealer(version)
		s.flags &^= 0x40
		a := s.seal(0, 1, 1200, cryptoFrame(0, msg[:1100]))
		b := s.seal(1, 2, 1200, cryptoFrame(1050, msg[1050:]))
		for _, order := range [][][]byte{{a, b}, {b, a}} {
			var h Hello
			first := slices.Clone(order[0])
			for range 2 {
				if h.Add(first) != More {
					t.Fatal("incomplete stream")
				}
			}
			clear(first)
			if h.Add(order[1]) != Done {
				t.Fatal("overlap did not complete the stream")
			}
			checkHello(t, &h, serverName, offered)
		}
	}
}

func TestCoalesced(t *testing.T) {
	msg := clientHello(t, serverName, tls.X25519)
	for _, version := range []uint32{version1, version2} {
		s := newSealer(version)
		early := earlyData(version)
		var h Hello
		if h.Add(bytes.Repeat(early, 40)) != More {
			t.Fatal("0-RTT advanced the stream")
		}
		// ACK with two ranges, ACK_ECN, PING, PADDING, CRYPTO.
		frames := []byte{2, 10, 0, 1, 2, 1, 1, 3, 5, 0, 0, 1, 0, 0, 0, 1, 0}
		frames = append(frames, cryptoFrame(2, msg[2:])...)
		a := s.seal(255, 3, 0, frames)
		bad := s.seal(256, 1, 0, []byte{0xff})
		bad[len(bad)-1] ^= 1
		s.dcid = []byte{7}
		b := s.seal(256, 1, 1200, cryptoFrame(0, msg[:2]))
		if h.Add(bytes.Join([][]byte{early, a, bad, early, b}, nil)) != Done {
			t.Fatal("failed to skip 0-RTT or corrupt packet, reuse keys or decode wrapped packet number")
		}
		checkHello(t, &h, serverName, offered)
	}
}

func TestSingleBytes(t *testing.T) {
	msg := clientHello(t, netip.IPv4Unspecified().String(), tls.X25519)
	s := newSealer(version1)
	var h Hello
	var frames []byte
	var pn uint64
	for i := range slices.Backward(msg) {
		frames = append(frames, 1, 0)
		frames = append(frames, cryptoFrame(uint64(i), msg[i:i+1])...)
		if len(frames) > 1050 || i == 0 {
			state := h.Add(s.seal(pn, 4, 1200, frames))
			if i > 0 && state != More || i == 0 && state != Done {
				t.Fatalf("offset %d, state %d", i, state)
			}
			pn++
			frames = frames[:0]
		}
	}
	checkHello(t, &h, "", offered)
}

func TestLoss(t *testing.T) {
	var h Hello
	b := fromHex(clientV1)
	for _, bad := range [][]byte{nil, b[:1199], changed(b, 7, 42), changed(b, 1199, 1), changed(b, 15, 0xff)} {
		if h.Add(bad) != More || h.keys != nil || h.stream != nil {
			t.Fatal("bad packet advanced the stream")
		}
	}
	if h.Add(b) != Done {
		t.Fatal("retransmission failed")
	}
}

func TestInvalid(t *testing.T) {
	s := newSealer(version1)
	msg := clientHello(t, serverName, tls.X25519)
	for i, frames := range [][]byte{
		{0x1d}, {0x1c, 0, 0, 0}, {8}, {0x40, 1}, {6, 0, 0xff}, {2, 1, 0, 0, 2}, {2, 1, 0, 1, 0, 0, 0},
		cryptoFrame(0, []byte{2}), cryptoFrame(0, []byte{1, 0, 0, 0}), cryptoFrame(0, []byte{1, 0, 0x3f, 0xfd}),
		cryptoFrame(MaxHello, []byte{1}), cryptoFrame(1<<62-1, []byte{1}),
		append(cryptoFrame(40, []byte{1, 2}), cryptoFrame(41, []byte{3})...),
		append(cryptoFrame(0, msg), 0x1d),
		append(cryptoFrame(0, msg), cryptoFrame(0, []byte{2})...),
	} {
		var h Hello
		if h.Add(s.seal(0, 4, 1200, frames)) != Invalid || h.Add(fromHex(clientV1)) != Invalid ||
			h.stream != nil || h.keys != nil || h.ServerName() != "" || h.ALPN() != nil {
			t.Errorf("case %d did not become terminal", i)
		}
	}
	s.flags |= 4
	var h Hello
	if h.Add(s.seal(0, 4, 1200, cryptoFrame(0, msg))) != Invalid {
		t.Fatal("authenticated reserved bits")
	}
}

func TestMaxHello(t *testing.T) {
	// Fill a transport parameter with opaque bytes to reach the exact
	// record limit without editing the TLS handshake.
	curves := []tls.CurveID{tls.X25519}
	padding := MaxHello - len(clientHello(t, serverName, curves...))
	params := appendNumber([]byte{27}, uint64(padding-3))
	params = append(params, make([]byte, padding-len(params))...)
	msg := makeHello(t, serverName, offered, curves, params)
	if len(msg) != MaxHello {
		t.Fatalf("ClientHello length %d", len(msg))
	}
	var h Hello
	s := newSealer(version2)
	for i := 0; i < MaxHello; i += 1024 {
		state := h.Add(s.seal(uint64(i/1024), 2, 1200, cryptoFrame(uint64(i), msg[i:i+1024])))
		if i+1024 < MaxHello && state != More {
			t.Fatalf("premature state %d at %d", state, i)
		}
	}
	checkHello(t, &h, serverName, offered)
}

func TestSparse(t *testing.T) {
	s := newSealer(version1)
	var h Hello
	b := s.seal(0, 4, 1200, cryptoFrame(MaxHello-1, []byte{1}))
	if h.Add(b) != More {
		t.Fatal("far offset")
	}
	pages := 0
	for _, p := range h.stream.pages {
		if p != nil {
			pages++
		}
	}
	if pages != 1 {
		t.Fatalf("one octet allocated %d pages", pages)
	}
	near := s.seal(0, 4, 1200, cryptoFrame(1, []byte{1}))
	allocs := func(data []byte) float64 {
		return testing.AllocsPerRun(100, func() {
			var stream Hello
			stream.Add(data)
		})
	}
	if allocs(b) != allocs(near) {
		t.Fatal("allocation count depends on offset")
	}
	for i := 1; i <= maxRanges; i++ {
		want := More
		if i == maxRanges {
			want = Invalid
		}
		if h.Add(s.seal(uint64(i), 4, 1200, cryptoFrame(uint64(2*i), []byte{1}))) != want {
			t.Fatalf("range limit at %d", i)
		}
	}
}

func FuzzHello(f *testing.F) {
	for _, data := range invalidSizes() {
		f.Add(data)
	}
	for _, ex := range examples() {
		f.Add(ex.data)
	}
	s := newSealer(version1)
	f.Add([]byte{6, 0, 4, 1, 0, 0, 1})
	msg := clientHello(f, serverName, tls.X25519)
	f.Add(cryptoFrame(0, msg))
	f.Add(s.seal(0, 2, 1200, cryptoFrame(0, msg)))
	large := clientHello(f, serverName)
	f.Add(s.seal(0, 2, 1200, cryptoFrame(0, large[:1100])))
	f.Add(s.seal(1, 2, 1200, cryptoFrame(1100, large[1100:])))
	f.Fuzz(func(t *testing.T, b []byte) {
		var h Hello
		state := h.Add(b)
		if state != More && h.Add(nil) != state {
			t.Fatal("unstable terminal state")
		}
		// Also exercise authenticated frames, which random edits to a
		// protected packet almost never reach.
		if len(b) < 1<<14-20 {
			var sealed Hello
			sealed.Add(s.seal(0, 4, 1200, b))
		}
	})
}
