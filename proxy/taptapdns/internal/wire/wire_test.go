package wire

import "testing"

func TestFrameRoundTrip(t *testing.T) {
	f := Frame{Session: 4242, Flags: FlagData, Seq: 7, Payload: []byte{0, 3, 'a', 'b', 'c'}}
	got, err := Parse(f.Marshal())
	if err != nil || got.Session != 4242 || got.Seq != 7 || string(got.Payload) != string(f.Payload) {
		t.Fatalf("round trip: %+v %v", got, err)
	}
	if !ValidPlaintext(f.Marshal()) {
		t.Fatal("ValidPlaintext rejected data frame")
	}
	hello := Frame{Session: 1, Flags: FlagHello, Payload: Hello{Nonce: 9}.Marshal()}
	if !ValidPlaintext(hello.Marshal()) {
		t.Fatal("ValidPlaintext rejected hello")
	}
	if ValidPlaintext([]byte{9, 9, 9, 9, 9, 9, 9}) {
		t.Fatal("ValidPlaintext accepted garbage")
	}
}

func TestBundle(t *testing.T) {
	payload, n := PackBundle([][]byte{[]byte("aaa"), []byte("bb"), []byte("cccc")}, 9)
	if n != 2 {
		t.Fatalf("packed %d, want 2", n)
	}
	pkts, err := UnpackBundle(payload)
	if err != nil || len(pkts) != 2 || string(pkts[0]) != "aaa" {
		t.Fatalf("unpack: %v %v", pkts, err)
	}
}

func TestDedup(t *testing.T) {
	var d Dedup
	if d.Seen(100) || !d.Seen(100) || d.Seen(101) || d.Seen(99) || !d.Seen(99) {
		t.Fatal("dedup basic failed")
	}
	// Wrap around 65535 -> 0.
	var w Dedup
	w.Seen(65534)
	w.Seen(65535)
	if w.Seen(0) || !w.Seen(0) || !w.Seen(65535) {
		t.Fatal("dedup wrap failed")
	}
}
