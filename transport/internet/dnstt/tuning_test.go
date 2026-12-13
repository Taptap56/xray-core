package dnstt

import "testing"

func TestSplitTuning(t *testing.T) {
	base, tu := SplitTuning("1ft2;edns=1400;nodelay=0;resend=3;maxpolls=2;queue=32768;sessions=2;acknodelay=0;bogus=9;x")
	if base != "1ft2" {
		t.Fatalf("base %q", base)
	}
	want := Tuning{EDNS: 1400, NoDelay: 0, Interval: 10, Resend: 3, MaxPolls: 2, Queue: 32768, Sessions: 2, ACKNoDelay: 0}
	if tu != want {
		t.Fatalf("got %+v want %+v", tu, want)
	}
	base, tu = SplitTuning("txt")
	if base != "txt" || tu != DefaultTuning() {
		t.Fatalf("no tuning must be default: %q %+v", base, tu)
	}
	if DefaultTuning().ACKNoDelay != 1 {
		t.Fatalf("acknodelay default must be 1 (fix21): %+v", DefaultTuning())
	}
	// edns and mtu are separate knobs: edns = TH/TS answer
	// container size, mtu = KCP packet/segment size. Neither
	// overrides the other, in any order.
	_, tu = SplitTuning("th;mtu=1400")
	if tu.MTU != 1400 || tu.EDNS != DefaultTuning().EDNS {
		t.Fatalf("mtu alone must not touch edns: %+v", tu)
	}
	_, tu = SplitTuning("th;edns=1400")
	if tu.EDNS != 1400 || tu.MTU != 0 {
		t.Fatalf("edns alone must not touch mtu: %+v", tu)
	}
	_, tu = SplitTuning("th;edns=1400;mtu=1400;nodelay=0;interval=2;resend=6;maxpolls=8;queue=16384;sessions=10")
	if tu.EDNS != 1400 || tu.MTU != 1400 {
		t.Fatalf("edns+mtu together: %+v", tu)
	}
	_, tu = SplitTuning("th;mtu=900;edns=1400")
	if tu.MTU != 900 || tu.EDNS != 1400 {
		t.Fatalf("mtu then edns: %+v", tu)
	}
	_, tu = SplitTuning("th;edns=900;mtu=1400")
	if tu.EDNS != 900 || tu.MTU != 1400 {
		t.Fatalf("edns then mtu must not overwrite edns: %+v", tu)
	}
	_, tu = SplitTuning("th;mtu=99999")
	if tu.MTU != 4096 || tu.EDNS != DefaultTuning().EDNS {
		t.Fatalf("mtu clamp: %+v", tu)
	}
	if DefaultTuning().MTU != 0 {
		t.Fatalf("mtu default must be 0 (computed): %+v", DefaultTuning())
	}
	_, tu = SplitTuning("txt;edns=99999;interval=1;nodelay=7;acknodelay=7")
	if tu.EDNS != 4096 || tu.Interval != 5 || tu.NoDelay != 1 || tu.ACKNoDelay != 1 {
		t.Fatalf("clamp: %+v", tu)
	}
}
