package portmux

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"net/http"
	"testing"

	"github.com/djylb/netx/httphead"
	"github.com/djylb/portmux/hostmatch"
	"github.com/djylb/portmux/internal/testutil"
)

const streamStart = "<stream:stream xmlns='jabber:client' xmlns:stream='" + streamNS + "'"
const stompStart = "CONNECT\naccept-version:1.1,1.2\nhost:Play.\n\n\x00"
const cameraLine = "OPTIONS rtsp://Play.:8554/cam%20one?x=1 RTSP/1.0\r\n"

func gitPacket(payload string) string {
	return fmt.Sprintf("%04x%s", 4+len(payload), payload)
}

func uaPacket(endpoint string) string {
	b := []byte("HELF")
	for _, n := range []int{32 + len(endpoint), 0, 8192, 8192, 0, 0, len(endpoint)} {
		b = binary.LittleEndian.AppendUint32(b, uint32(n))
	}
	return string(b) + endpoint
}

func TestOpeningNames(t *testing.T) {
	target := new(Route)
	var hosts hostmatch.Map[*Route]
	hosts.Set("play", target)
	for _, tc := range []struct {
		m     Matcher
		data  string
		named bool
	}{
		{XMPP(), streamStart + " to='Pl&#97;y.'>", true},
		{XMPP(), streamStart + " xmlns:x='urn:test' x:to='play'>", false},
		{XMPP(), streamStart + " to='user@play'>", false},
		{RTSP(), cameraLine, true}, {RTSP(), "OPTIONS * RTSP/2.0\r\n", false},
		{RTSP(), "DESCRIBE rtsps://play/live RTSP/2.0\r\n", true},
		{STOMP(), stompStart, true},
		{STOMP(), "STOMP\r\naccept-version:1.2\r\nhost:/jobs\r\n\r\n\x00", false},
		{Git(), gitPacket("git-upload-pack /repo\x00host=Play.:9418\x00\x00version=2\x00"), true},
		{Git(), gitPacket("git-receive-pack /repo\x00"), false},
		{Git(), gitPacket("git-upload-archive /repo\x00host=play\x00"), true},
		{OPCUA(), uaPacket("opc.tcp://Play.:4840/line"), true},
	} {
		b := []byte(tc.data)
		matchAll(t, tc.m, b, len(b), Match)
		in := NewInput(nil, nil)
		for i := range len(b) + 1 {
			in.SetBytes(b[:i], false)
			name, r := in.RequestedName()
			if i < len(b) && r != NeedMore {
				t.Fatalf("%s %d: %v", describe(tc.m), i, r)
			}
			if i == len(b) && (tc.named && (r != Match || name != "play") || !tc.named && (r != NoMatch || name != "")) {
				t.Fatalf("%q: %q %v", b, name, r)
			}
		}
		if rt, r := ResolveDomain(&hosts)(in); (r == Match && rt == target) != tc.named || (Domain().Match(in) == Match) != tc.named {
			t.Fatalf("domain %q", b)
		}
		if tc.named {
			matchAll(t, And(tc.m, Domain("play")), b, len(b), Match)
		}
		wire := append(b, "more"...)
		c, err := Peek(&memConn{data: wire}, tc.m)
		if err != nil {
			t.Fatal(err)
		}
		replay, err := io.ReadAll(io.LimitReader(c, int64(len(wire))))
		name := c.RequestedName()
		_ = c.Close()
		if err != nil || !bytes.Equal(replay, wire) || (name == "play") != tc.named {
			t.Fatalf("replay %q %q %v", replay, name, err)
		}
		in.SetRequestedName("replacement")
		if Domain("replacement").Match(in) != Match {
			t.Fatal("override")
		}
	}
}

func h2RequestBytes(t *testing.T, method string, types ...string) []byte {
	t.Helper()
	req, err := http.NewRequest(method, "http://play/svc/Call", nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range types {
		req.Header.Add("Content-Type", v)
	}
	return testutil.H2CBytes(t, req)
}

// Check every protocol against every opening in isolation. Also catch a
// false early Match that would take a connection before a longer signature.
func TestProtocolConfusion(t *testing.T) {
	cases := []struct {
		m        Matcher
		wire     string
		mcReject int
	}{
		{TLS(), string(testutil.HelloRecord(nil)), 2},
		{HTTP1(), string(benchRequest), 2},
		{HTTP2(), string(h2RequestBytes(t, "POST", "application/grpc")), 2},
		{HTTP2Preface(), httphead.HTTP2Preface, 2},
		{SSH(), "SSH-2.0-client\r\n", 2},
		{SOCKS4(), "\x04\x01\x00\x50\x00\x00\x00\x00\x00", 1},
		{SOCKS5(), "\x05\x01\x00", 1},
		{PostgreSQL(), string(pgMessage(pgSSLRequest, "")), 1},
		{MQTT(), "\x10\x10\x00\x04MQTT\x04", 2},
		{RDP(), "\x03\x00\x00\x0b\x06\xe0\x00\x00\x00\x00\x00", 1},
		{OpenVPN(), "\x00\x0e\x38" + string(make([]byte, 13)), 1},
		{DNS(), "\x00\x1d\x12\x34\x00\x20\x00\x01\x00\x00\x00\x00\x00\x00", 1},
		{Minecraft(), string(mcStatus), 0},
		{XMPP(), streamStart + ">", 2},
		{RTSP(), cameraLine, 2},
		{RESP(), "*1\r\n$4\r\nPING\r\n", 2},
		{AMQP(), "AMQP\x00\x00\x09\x01", 2},
		{STOMP(), stompStart, 2},
		{Git(), gitPacket("git-upload-pack /repo\x00"), 2},
		{OPCUA(), uaPacket("opc.tcp://play/"), 2},
	}
	for _, tc := range cases {
		data := []byte(tc.wire)
		if tc.mcReject > 0 {
			matchAll(t, Minecraft(), data, tc.mcReject, NoMatch)
		}
		for _, probe := range cases {
			in := NewInput(nil, nil)
			var got Result
			for i := range len(data) + 1 {
				in.SetBytes(data[:i], false)
				got = probe.m.Match(in)
				if got != NeedMore {
					break
				}
			}
			from, to := describe(tc.m), describe(probe.m)
			want := from == to || from == "HTTP2()" && to == "HTTP2Preface()"
			if (got == Match) != want {
				t.Errorf("%s on %s = %v", to, from, got)
			}
		}
	}
	for _, tc := range []struct {
		wire string
		http bool
	}{
		{"OPTIONS * HTTP/1.1\r\nHost: play\r\n\r\n", true},
		{"CONNECT play:443 HTTP/1.1\r\nHost: play:443\r\n\r\n", true},
		{"OPTIONS sip:play SIP/2.0\r\n\r\n", false},
	} {
		in := inputOf([]byte(tc.wire))
		if (HTTP1().Match(in) == Match) != tc.http || STOMP().Match(in) != NoMatch || RTSP().Match(in) != NoMatch {
			t.Errorf("ambiguous %q", tc.wire)
		}
	}
}

func TestGRPC(t *testing.T) {
	for _, tc := range []struct {
		method string
		types  []string
		want   Result
	}{
		{"POST", []string{"application/grpc"}, Match},
		{"POST", []string{"application/grpc+proto"}, Match},
		{"POST", []string{"Application/GRPC+json; charset=utf-8"}, Match},
		{"POST", []string{"application/grpc-web"}, NoMatch},
		{"POST", []string{"application/grpc+"}, NoMatch},
		{"POST", []string{"application/grpc, text/plain"}, NoMatch},
		{"POST", []string{"application/grpc", "application/grpc"}, NoMatch},
		{"GET", []string{"application/grpc"}, NoMatch},
		{"POST", nil, NoMatch},
	} {
		data := h2RequestBytes(t, tc.method, tc.types...)
		matchAll(t, HTTP2(GRPC()), data, len(data), tc.want)
	}
	if HTTP1(GRPC()).Match(inputOf([]byte("POST / HTTP/1.1\r\nContent-Type: application/grpc\r\n\r\n"))) != NoMatch {
		t.Error("HTTP/1 gRPC")
	}
}

func TestOpeningFields(t *testing.T) {
	for _, tc := range []struct {
		m     Matcher
		wire  string
		check func(*Input, *Conn) bool
	}{
		{RTSP(), cameraLine, func(in *Input, c *Conn) bool {
			h, r := in.RTSPRequest()
			return r == Match && h.Method == "OPTIONS" && h.Version == "RTSP/1.0" && h.Host == "play" && h.Path == "/cam one" && h.URI == "rtsp://Play.:8554/cam%20one?x=1" && *h == *c.RTSPRequest()
		}},
		{Git(), gitPacket("git-upload-pack /dir/repo\x00host=Play:9418\x00\x00version=2\x00"), func(in *Input, c *Conn) bool {
			h, r := in.GitRequest()
			return r == Match && h.Service == "git-upload-pack" && h.Path == "/dir/repo" && h.Host == "play" && *h == *c.GitRequest()
		}},
		{OPCUA(), uaPacket("opc.tcp://Play:4840/line"), func(in *Input, c *Conn) bool {
			h, r := in.OPCUAHello()
			return r == Match && h.EndpointURL == "opc.tcp://Play:4840/line" && h.Host == "play" && *h == *c.OPCUAHello()
		}},
		{STOMP(), "STOMP\nhost:/v\\ch\naccept-version:1.2\n\n\x00", func(in *Input, c *Conn) bool {
			h, r := in.STOMPConnect()
			return r == Match && h.Host == "/v:h" && h.Command == "STOMP" && c.RequestedName() == "" && *h == *c.STOMPConnect()
		}},
	} {
		data := []byte(tc.wire)
		in := inputOf(data)
		c, err := Peek(&memConn{data: data}, tc.m)
		if err != nil || !tc.check(in, c) {
			t.Errorf("%q: %v", data, err)
		}
		_ = c.Close()
		in.SetBytes(nil, false)
		if tc.m.Match(in) != NeedMore {
			t.Error("stale result")
		}
	}
}

func TestMessageFrames(t *testing.T) {
	for _, v := range []string{"\x00\x00\x09\x01", "\x00\x01\x00\x00", "\x02\x01\x00\x00", "\x03\x01\x00\x00"} {
		matchAll(t, AMQP(), []byte("AMQP"+v), 8, Match)
	}
	for _, s := range []string{"*1\r\n$4\r\nPING\r\n", "*3\r\n$3\r\nSET\r\n$0\r\n\r\n$5\r\nx\r\n\x00y\r\n"} {
		matchAll(t, RESP(), []byte(s+"*1"), len(s), Match)
	}
}

func TestInvalidOpenings(t *testing.T) {
	for _, tc := range []struct {
		m   Matcher
		bad []string
	}{
		{RTSP(), []string{"PLAY * RTSP/1.0\r\n", "DESCRIBE /a RTSP/1.0\r\n", "OPTIONS rtsp://play:65536/ RTSP/2.0\r\n", "OPTIONS * RTSP/1.1\r\n", "OPTIONS * RTSP/1.0\n", "PLAY rtsp://play/%xx RTSP/2.0\r\n"}},
		{STOMP(), []string{"CONNECT\n\n\x00", "CONNECT\nhost:play\n\n\x00", "STOMP\nhost:play\naccept-version:1.0\n\n\x00", "CONNECT\nhost:play\nhost:other\naccept-version:1.2\n\n\x00", "STOMP\nhost:bad\\v\naccept-version:1.1\n\n\x00", "CONNECT\nhost:play\naccept-version:1.2\n\nx\x00"}},
		{RESP(), []string{"PING\r\n", "*0\r\n", "*-1\r\n", "*01\r\n", "*2\r\n$4\r\nPING\r\n+OK\r\n", "*1\r\n$-1\r\n", "*1\r\n$0\r\n\r\n", "*1\r\n$3\r\nP X\r\n", "*1\n", "*1\r\n$4\r\nPING\n", "*9223372036854775808\r\n"}},
		{AMQP(), []string{"AMQP\x01\x01\x00\x00", "AMQP\x00\x00\x09\x02"}},
		{Git(), []string{"ffff", "0000", gitPacket("git-upload-archive"), gitPacket("git-upload-pack /repo"), gitPacket("git-upload-pack /repo\x00host=play\x00host=other\x00"), gitPacket("git-upload-pack /repo\x00host=\x00"), gitPacket("git-receive-pack /repo\x00\x00x"), gitPacket("git-upload-pack /repo\x00\x00\x00")}},
		{OPCUA(), []string{"HELA", "HELF\xff\xff\xff\xff", uaPacket("https://play/path"), uaPacket("opc.tcp:///path"), uaPacket("opc.tcp://play/%00")}},
	} {
		for _, raw := range tc.bad {
			in := NewInput(nil, nil)
			in.SetBytes([]byte(raw), false)
			if got := tc.m.Match(in); got != NoMatch {
				t.Errorf("%s on %q = %v", describe(tc.m), raw, got)
			}
		}
	}
	for _, i := range []int{4, 8, 13, 17, 28} {
		data := []byte(uaPacket("opc.tcp://play/"))
		data[i] ^= 1
		if i == 13 || i == 17 {
			data[i] = 0
		}
		if OPCUA().Match(inputOf(data)) != NoMatch {
			t.Errorf("HEL byte %d", i)
		}
	}
}

func FuzzOpenings(f *testing.F) {
	for _, s := range []string{streamStart + " to='play'>", cameraLine, stompStart, gitPacket("git-upload-pack /repo\x00host=play\x00"), uaPacket("opc.tcp://play/"), "*2\r\n$3\r\nGET\r\n$1\r\nx\r\n", "AMQP\x03\x01\x00\x00"} {
		f.Add([]byte(s), uint16(len(s)/2))
	}
	f.Fuzz(func(t *testing.T, b []byte, split uint16) {
		n := min(len(b), int(split))
		for _, m := range []Matcher{XMPP(), RTSP(), STOMP(), Git(), OPCUA(), RESP(), AMQP(), Domain()} {
			one, two := NewInput(nil, nil), NewInput(nil, nil)
			one.SetBytes(b, false)
			two.SetBytes(b[:n], false)
			want, first := m.Match(one), m.Match(two)
			two.SetBytes(b, false)
			if got := m.Match(two); got != want || first != NeedMore && first != want {
				t.Fatalf("%s cut %d: %v %v want %v", describe(m), n, first, got, want)
			}
			if want == Match {
				a, ar := one.RequestedName()
				z, zr := two.RequestedName()
				if a != z || ar != zr {
					t.Fatalf("name %q / %q", a, z)
				}
			}
		}
	})
}

func BenchmarkOpenings(b *testing.B) {
	for _, tc := range []struct {
		m    Matcher
		wire string
	}{
		{XMPP(), streamStart + " to='play'>"},
		{RTSP(), cameraLine},
		{RESP(), "*1\r\n$4\r\nPING\r\n"},
		{AMQP(), "AMQP\x03\x01\x00\x00"},
		{STOMP(), stompStart},
		{Git(), gitPacket("git-upload-pack /repo\x00host=play\x00")},
		{OPCUA(), uaPacket("opc.tcp://play/")},
	} {
		for _, data := range [][]byte{[]byte(tc.wire), benchRequest} {
			kind := "match"
			if data[0] == 'G' {
				kind = "http"
			}
			b.Run(describe(tc.m)+"/"+kind, func(b *testing.B) {
				in := NewInput(nil, nil)
				b.ReportAllocs()
				for b.Loop() {
					in.SetBytes(nil, false)
					in.SetBytes(data, false)
					tc.m.Match(in)
				}
			})
		}
	}
}

// Some clients leave the credentials of the URL in the request line.
func TestRTSPCredentials(t *testing.T) {
	in := NewInput(nil, nil)
	in.SetBytes([]byte("DESCRIBE rtsp://user:pa:ss@cam.example.com:554/live?channel=1 RTSP/1.0\r\n"), false)
	r, res := in.RTSPRequest()
	if res != Match || r.Host != "cam.example.com" || r.Path != "/live" {
		t.Fatalf("got %+v, %v", r, res)
	}
}
