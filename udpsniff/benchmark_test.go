package udpsniff

import "testing"

func BenchmarkDetect(b *testing.B) {
	cases := examples()
	for b.Loop() {
		for _, ex := range cases {
			if Detect(ex.data) != ex.want {
				b.Fatal("unexpected protocol")
			}
		}
	}
}

func BenchmarkHello(b *testing.B) {
	data := fromHex(clientV1)
	for b.Loop() {
		var h Hello
		if h.Add(data) != Done {
			b.Fatal("incomplete")
		}
	}
}
