package portmux

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"testing/synctest"

	"github.com/djylb/netx/httphead"
	"github.com/djylb/netx/proxyproto"
	"github.com/djylb/portmux/hostmatch"
	"github.com/djylb/portmux/internal/testutil"
)

// Java Edition protocol, Handshake and Server List Ping. The status
// handshake is followed by a separate request, outside the first frame.
var mcStatus = []byte("\x0a\x00\x2f\x04Play\x63\xdd\x01\x01\x00")
var mcLegacy = []byte("\xfe\x01\xfa\x00\x0b\x00M\x00C\x00|\x00P\x00i\x00n\x00g\x00H\x00o\x00s\x00t\x00\x0f\x4a\x00\x04\x00P\x00l\x00a\x00y\x00\x00\x63\xdd")

func mcFrame(version uint32, address string, state byte) []byte {
	b := binary.AppendUvarint([]byte{0}, uint64(version))
	b = binary.AppendUvarint(b, uint64(len(address)))
	b = append(b, address...)
	b = append(b, 0x63, 0xdd, state)
	return append(binary.AppendUvarint(nil, uint64(len(b))), b...)
}

func TestMinecraft(t *testing.T) {
	for _, tc := range []struct {
		data    []byte
		name    string
		version int32
		state   byte
		legacy  bool
	}{
		{mcStatus[:11], "play", 47, 1, false},
		{mcLegacy, "play", 74, 1, true},
		{mcFrame(0xffffffff, "Play.", 1), "play", -1, 1, false},
		{mcFrame(765, "Play.\x00FML3\x00", 2), "play", 765, 2, false},
		{mcFrame(766, "Play", 3), "play", 766, 3, false},
		{mcFrame(778, "Play.?_o=other&_id=value\x00FORGE", 2), "play", 778, 2, false},
		{mcFrame(778, "Play?"+strings.Repeat("a", 1019), 2), "play", 778, 2, false},
		{mcFrame(47, strings.Repeat("a", 247), 1), strings.Repeat("a", 247), 47, 1, false}, // FE 01
		{mcFrame(47, "play\x00"+strings.Repeat("\u754c", 250), 2), "play", 47, 2, false},
		{[]byte("\x8a\x80\x00\x80\x00\x2f\x01x\x63\xdd\x81\x80\x00"), "x", 47, 1, false},
	} {
		data := tc.data
		matchAll(t, Minecraft(tc.name), data, len(data), Match)
		matchAll(t, Minecraft(), data, len(data), Match)
		matchAll(t, Minecraft("other"), data, len(data), NoMatch)
		in := NewInput(nil, nil)
		in.SetBytes(data, true)
		h, r := in.MinecraftHandshake()
		if r != Match || h.ServerName != tc.name || h.ProtocolVersion != tc.version || h.NextState != tc.state || h.ServerPort != 25565 || h.Legacy != tc.legacy {
			t.Fatalf("%x: %+v %v", data, h, r)
		}
		if again, _ := in.MinecraftHandshake(); again != h {
			t.Fatal("handshake not shared")
		}
		in.SetBytes(data[:1], false)
		if h, r := in.MinecraftHandshake(); h != nil || r != NeedMore {
			t.Fatalf("reset: %+v %v", h, r)
		}
	}
}

func TestMinecraftNames(t *testing.T) {
	m := Minecraft("*.Zone.", "exact")
	for host, want := range map[string]Result{"A.Zone.": Match, "exact": Match, "zone": NoMatch, "a.b.zone": NoMatch, "a.zone\x00other": Match, "other\x00a.zone": NoMatch} {
		data := mcFrame(47, host, 1)
		matchAll(t, m, data, len(data), want)
	}
	for _, s := range []string{"*", "", ".zone", "*bad"} {
		if _, err := ParseMatcher(`Minecraft("`+s+`")`, nil); err == nil {
			t.Error(s)
		}
	}
}

func TestMinecraftReject(t *testing.T) {
	for _, s := range []string{
		"\x08\x00\x2f\x82", "\x09\x00\x2f\x80", "\x09\x00\x2f\x01x\x63\xdd\x81\x00",
		"\x09\x00\x2f\x03x\x00\xe0",
		"\x06", "\x08\x01", "\x07\x80", "\x07\x00\x80", "\x08\x00\x2f\x00",
		"\x08\x00\x2f\x03", "\x07\x00\x2f\x01@",
		"\x07\x00\x2f\x01x\x63\xdd\x04",
		"\x07\x00\x2f\x01x\x63\xdd\x81",
		"\x80\x80", "\x86\x80", "\x80\x08\x00\x2f",
		"\x0b\x00\x80\x80\x80\x80\x10",
		"\xfe\x01\xfa\x01",
	} {
		matchAll(t, Minecraft(), []byte(s), len(s), NoMatch)
	}
	for _, data := range [][]byte{
		mcFrame(47, strings.Repeat("x", 256), 2), mcFrame(778, strings.Repeat("x", 1025), 2),
		mcFrame(47, "x\x00\xc0\x80", 1), mcFrame(47, "x\x00\xe2", 1), mcFrame(47, "x\x00"+strings.Repeat("😀", 127), 2),
		mcFrame(47, "\x00x", 1), mcFrame(47, ".", 1), mcFrame(47, "x..", 1), mcFrame(47, "x?other", 1),
		mcFrame(47, "x:80", 2), mcFrame(47, "bad name", 2),
	} {
		in := NewInput(nil, nil)
		in.SetBytes(data, false)
		if got := Minecraft().Match(in); got != NoMatch {
			t.Fatalf("%x: %v", data, got)
		}
	}
}

func TestMinecraftShortPing(t *testing.T) {
	for _, n := range []int{1, 2} {
		in := NewInput(nil, nil)
		in.SetBytes(mcLegacy[:n], false)
		if Minecraft().Match(in) != NeedMore {
			t.Fatal("ambiguous prefix")
		}
		in.SetBytes(mcLegacy[:n], true)
		if Minecraft().Match(in) != Match || Minecraft("play").Match(in) != NoMatch || Domain().Match(in) != NoMatch || Domain("").Match(in) != NoMatch {
			t.Fatal("nameless ping")
		}
		c, err := Peek(&memConn{data: mcLegacy}, Minecraft(), WithMaxSniffBytes(n))
		_ = c.Close()
		if !errors.Is(err, ErrNoMatch) {
			t.Fatalf("limit %d: %v", n, err)
		}
	}
}

func TestMinecraftReplay(t *testing.T) {
	c, err := Peek(&memConn{data: mcStatus}, Minecraft("play"))
	defer func() { _ = c.Close() }()
	if err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(io.LimitReader(c, int64(len(mcStatus))))
	if err != nil || !bytes.Equal(b, mcStatus) || c.MinecraftHandshake().ServerName != "play" || c.RequestedName() != "play" {
		t.Fatalf("replay: %x %v", b, err)
	}
}

func TestMinecraftShared(t *testing.T) {
	for _, tc := range []struct {
		m      Matcher
		data   string
		reject int
	}{
		{TLS(), string(testutil.HelloRecord(nil)), 2},
		{HTTP1(), string(benchRequest), 2},
		{HTTP2(), httphead.HTTP2Preface, 2},
		{HTTP2Preface(), httphead.HTTP2Preface, 2},
		{SSH(), "SSH-", 2},
		{SOCKS4(), "\x04\x01", 1},
		{SOCKS5(), "\x05\x01\x00", 1},
		{PostgreSQL(), string(pgMessage(pgSSLRequest, "")), 1},
		{MQTT(), "\x10\x10\x00\x04MQTT\x04", 2},
		{OpenVPN(), "\x00\x0e\x38", 1},
		{XMPP(), "<stream:stream", 2},
		{RDP(), "\x03\x00\x00\x0b\x06\xe0\x00\x00\x00\x00\x00", 1},
		{DNS(), "\x00\x1d", 1},
	} {
		matchAll(t, Minecraft(), []byte(tc.data), tc.reject, NoMatch)
		in := NewInput(nil, nil)
		in.SetBytes(mcStatus, false)
		if got := tc.m.Match(in); got != NoMatch {
			t.Errorf("%s: %v", describe(tc.m), got)
		}
	}
}

func BenchmarkMinecraft(b *testing.B) {
	m := Minecraft("play")
	for name, data := range map[string][]byte{
		"status":  mcStatus,
		"legacy":  mcLegacy,
		"http":    benchRequest,
		"miss":    mcFrame(47, "Other", 2),
		"ipv6":    mcFrame(47, netip.IPv6Loopback().String(), 2),
		"invalid": mcFrame(47, "bad:host", 2),
	} {
		b.Run(name, func(b *testing.B) {
			in := NewInput(nil, nil)
			b.ReportAllocs()
			for b.Loop() {
				in.SetBytes(nil, false)
				in.SetBytes(data, false)
				m.Match(in)
			}
		})
	}
}

func FuzzMinecraft(f *testing.F) {
	for _, seed := range [][]byte{mcStatus, mcLegacy, mcLegacy[:2], mcFrame(47, "x\x00FML\x00", 2), mcFrame(778, "A.Zone.?_o=b", 3), mcFrame(47, strings.Repeat("a", 247), 1)} {
		f.Add(seed)
	}
	m := Minecraft("play", "*.zone")
	f.Fuzz(func(t *testing.T, b []byte) {
		whole, split := NewInput(nil, nil), NewInput(nil, nil)
		whole.SetBytes(b, false)
		want := m.Match(whole)
		h, r := whole.MinecraftHandshake()
		for i := 0; i <= len(b); i++ {
			split.SetBytes(b[:i], false)
			got := m.Match(split)
			if got == NeedMore && i < len(b) {
				continue
			}
			v, res := split.MinecraftHandshake()
			if got != want || res != r || r == Match && *h != *v {
				t.Fatalf("split at %d: %v %+v, want %v %+v", i, got, v, want, h)
			}
			break
		}
	})
}

func TestMinecraftMissAllocations(t *testing.T) {
	m := Minecraft("play")
	in := NewInput(nil, nil)
	for _, host := range []string{"Other", netip.IPv6Loopback().String(), "bad:host"} {
		b := mcFrame(47, host, 2)
		if n := testing.AllocsPerRun(100, func() {
			in.SetBytes(nil, false)
			in.SetBytes(b, false)
			m.Match(in)
		}); n != 0 {
			t.Errorf("%q: %v allocations", host, n)
		}
	}
}

func TestMinecraftLegacyFields(t *testing.T) {
	for _, i := range []int{4, 6, 27, 28, 29, 30, 31, 32, 33, 40, 41} {
		b := bytes.Clone(mcLegacy)
		b[i] = 0xff
		switch i {
		case 29:
			b[i] = 72
		case 28:
			b[i] = 8 // odd number of host bytes
		}
		matchAll(t, Minecraft(), b, i+1, NoMatch)
	}
}

func TestMinecraftAddressLiterals(t *testing.T) {
	v6 := netip.IPv6Loopback().String()
	v4 := netip.IPv4Unspecified().String()
	for _, host := range []string{v6, netip.AddrFrom16(netip.IPv4Unspecified().As16()).String(), netip.IPv6Unspecified().StringExpanded(), "[" + v6 + "]", "xn--bcher-kva", v4} {
		b := mcFrame(47, host, 1)
		matchAll(t, Minecraft(strings.Trim(host, "[]")), b, len(b), Match)
	}
}

func TestMinecraftMalformedLiteral(t *testing.T) {
	for _, host := range []string{"[", "]", "[:]", ":::", "a::b::c", "a::ff:", "::ffff:0.1", "::ffff:256.2.3.4", "::12345", "a:b:c:d:e:f:0:a::", "bad%zone"} {
		in := NewInput(nil, nil)
		in.SetBytes(mcFrame(47, host, 1), false)
		if Minecraft().Match(in) != NoMatch {
			t.Errorf("accepted %q", host)
		}
	}
}

func TestMinecraftPingDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, server := net.Pipe()
		defer func() { _ = client.Close() }()
		go func() { _, _ = client.Write(mcLegacy[:2]) }()
		c, err := Peek(server, Minecraft())
		defer func() { _ = c.Close() }()
		if err != nil || !c.MinecraftHandshake().Legacy || !bytes.Equal(c.Unread(), mcLegacy[:2]) {
			t.Fatalf("legacy ping: %v", err)
		}
	})
}

func TestMinecraftOpenVPNPrefix(t *testing.T) {
	// Protocol version 80 shares the three bytes of a reset header.
	data := mcFrame(80, "play", 2)
	matchAll(t, OpenVPN(), data, 3, Match)
	matchAll(t, Minecraft(), data, len(data), Match)
}

func TestMinecraftFinal(t *testing.T) {
	for _, b := range [][]byte{mcStatus[:11], mcLegacy, mcFrame(778, "Play\x00\u754c", 2)} {
		for i := range b {
			in := NewInput(nil, nil)
			in.SetBytes(b[:i], true)
			if r := Minecraft("play").Match(in); r != NoMatch {
				t.Fatalf("%x truncated at %d: %v", b, i, r)
			}
		}
	}
}

func TestMinecraftEvents(t *testing.T) {
	in := NewInput(nil, nil)
	in.SetBytes(mcStatus, false)
	h, r := in.MinecraftHandshake()
	p := in.parsed()
	ev := in.addresses().event("", nil, &p, nil)
	if r != Match || ev.MinecraftHandshake != h || ev.Name != "play" {
		t.Fatalf("event: %+v", ev)
	}
}

func TestMinecraftDomain(t *testing.T) {
	var hosts hostmatch.Map[*Route]
	target := new(Route)
	hosts.Set("play", target)
	for _, b := range [][]byte{mcStatus[:11], mcLegacy, mcFrame(778, "Play.?_o=other", 3), mcFrame(47, "Play.\x00FML\x00", 2)} {
		matchAll(t, Domain("play"), b, len(b), Match)
		matchAll(t, Domain(), b, len(b), Match)
		in := NewInput(nil, nil)
		in.SetBytes(b, false)
		if name, r := in.RequestedName(); name != "play" || r != Match {
			t.Fatalf("name: %q, %v", name, r)
		}
		if route, r := ResolveDomain(&hosts)(in); r != Match || route != target {
			t.Fatalf("domain: %v", r)
		}
		resolve := ResolveHosts(&hosts, func(in *Input, pattern string, v *Route) (*Route, bool) {
			h, r := in.MinecraftHandshake()
			return v, r == Match && h.ServerName == pattern
		})
		if route, r := resolve(in); r != Match || route != target {
			t.Fatalf("resolve: %v", r)
		}
		in.SetRequestedName("override")
		p := in.parsed()
		if _, r := resolve(in); r != NoMatch || p.requestedName() != "override" || Domain("override").Match(in) != Match {
			t.Fatal("explicit name lost")
		}
	}
}

func TestMinecraftBehindProxy(t *testing.T) {
	p := NewPeeker([]Matcher{
		TLS(), HTTP1(), HTTP2Preface(), SSH(),
		Minecraft("other"), Minecraft("play"), Minecraft(),
	}, WithProxyProtocol(func(_ string, _, _ net.Addr) proxyproto.Policy {
		return proxyproto.Required
	}))
	header := []byte("PROXY TCP4 " + memRemote.IP.String() + " " + memLocal.IP.String() + " 4321 443\r\n")
	for _, data := range [][]byte{mcStatus, mcLegacy, mcFrame(778, "Play.?_o=other", 2)} {
		c, index, err := p.Peek(&memConn{data: append(header, data...)})
		if err != nil {
			_ = c.Close()
			t.Fatal(err)
		}
		buf := make([]byte, len(data))
		_, err = io.ReadFull(c, buf)
		_ = c.Close()
		if index != 5 || c.RequestedName() != "play" || c.ProxyHeader() == nil || c.RemoteAddr().(*net.TCPAddr).Port != 4321 {
			t.Fatalf("index %d name %q remote %v", index, c.RequestedName(), c.RemoteAddr())
		}
		if err != nil || !bytes.Equal(buf, data) {
			t.Fatalf("replay %x: %v", buf, err)
		}
	}
}
