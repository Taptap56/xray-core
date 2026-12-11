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
	_, tu = SplitTuning("txt;edns=99999;interval=1;nodelay=7;acknodelay=7")
	if tu.EDNS != 4096 || tu.Interval != 5 || tu.NoDelay != 1 || tu.ACKNoDelay != 1 {
		t.Fatalf("clamp: %+v", tu)
	}
}
