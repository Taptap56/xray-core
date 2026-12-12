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

func TestHelloV2RoundTrip(t *testing.T) {
	h := Hello{Nonce: 7, DownMTU: 905, FECData: 10, Workers: 255, Record: 65,
		Window: 1024, Workers16: 1024, EDNS: 1232}
	b := h.Marshal()
	if len(b) != HelloSizeV2 {
		t.Fatalf("v2 hello size %d", len(b))
	}
	got, err := ParseHello(b)
	if err != nil || got.Window != 1024 || got.Workers16 != 1024 || got.EDNS != 1232 {
		t.Fatalf("v2 hello round trip: %+v %v", got, err)
	}
	if !ValidPlaintext(Frame{Session: 1, Flags: FlagHello, Payload: b}.Marshal()) {
		t.Fatal("ValidPlaintext rejected v2 hello")
	}
	// v1 shape still parses (legacy client / fallback).
	v1 := Hello{Nonce: 7, DownMTU: 905, Workers: 32, Record: 65}.Marshal()
	if len(v1) != HelloSize {
		t.Fatalf("v1 hello size %d", len(v1))
	}
	got, err = ParseHello(v1)
	if err != nil || got.Window != 0 || got.Workers16 != 32 {
		t.Fatalf("v1 hello parse: %+v %v", got, err)
	}
	ack := HelloAck{Nonce: 7, DownMTU: 905, FECData: 10, Window: 1024, MaxHeld: 512}
	gotAck, err := ParseHelloAck(ack.Marshal())
	if err != nil || gotAck.Window != 1024 || gotAck.MaxHeld != 512 {
		t.Fatalf("v2 ack round trip: %+v %v", gotAck, err)
	}
	gotAck, err = ParseHelloAck(HelloAck{Nonce: 7, DownMTU: 905}.Marshal())
	if err != nil || gotAck.Window != 0 {
		t.Fatalf("v1 ack parse: %+v %v", gotAck, err)
	}
}
