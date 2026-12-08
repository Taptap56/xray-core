package dnstt

import "testing"

func TestNewDialerWithSessions(t *testing.T) {
	pubkey := "0000000000000000000000000000000000000000000000000000000000000000"
	d, err := NewDialerWithSessions("ns.example.com", pubkey, "1.1.1.1:53", 4096, "txt", 4)
	if err != nil {
		t.Fatal(err)
	}
	if len(d.extras) != 3 {
		t.Fatalf("expected 3 extra sessions, got %d", len(d.extras))
	}
	if d.kcpWindow != 1024 {
		t.Fatalf("expected per-session window 1024, got %d", d.kcpWindow)
	}
	d, _ = NewDialerWithSessions("ns.example.com", pubkey, "1.1.1.1:53", 4096, "txt", 99)
	if len(d.extras) != MaxSessions-1 {
		t.Fatalf("sessions must clamp to %d, got extras %d", MaxSessions, len(d.extras))
	}
	d, _ = NewDialerWithSessions("ns.example.com", pubkey, "1.1.1.1:53", 4096, "txt", 1)
	if len(d.extras) != 0 || d.kcpWindow != 4096 {
		t.Fatalf("single session must keep full window, extras=%d window=%d", len(d.extras), d.kcpWindow)
	}
}
