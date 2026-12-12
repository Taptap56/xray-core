package taptapdns

import (
	"bytes"
	"testing"

	xnet "github.com/xtls/xray-core/common/net"
)

// TestUDPFrameRoundTrip: length-framed SOCKS5 UDP datagrams for
// IPv4, IPv6 and domain destinations (the server's native UDP
// ASSOCIATE framing).
func TestUDPFrameRoundTrip(t *testing.T) {
	cases := []struct {
		address xnet.Address
		port    uint16
		payload string
	}{
		{xnet.ParseAddress("203.0.113.7"), 53, "dns-query"},
		{xnet.ParseAddress("2001:db8::1"), 123, "ntp"},
		{xnet.DomainAddress("example.com"), 443, "quic-ish"},
		{xnet.ParseAddress("198.51.100.9"), 0, ""},
	}
	for _, tc := range cases {
		var buf bytes.Buffer
		if err := writeUDPFrame(&buf, tc.address, tc.port, []byte(tc.payload)); err != nil {
			t.Fatalf("write %v: %v", tc.address, err)
		}
		address, port, payload, err := readUDPFrame(&buf)
		if err != nil {
			t.Fatalf("read %v: %v", tc.address, err)
		}
		if address.String() != tc.address.String() || port != tc.port || string(payload) != tc.payload {
			t.Fatalf("round trip = %v:%d %q, want %v:%d %q",
				address, port, payload, tc.address, tc.port, tc.payload)
		}
	}
}

// TestUDPFrameRejectsOversized: oversized payloads are rejected on
// write and oversized frames on read, never truncated.
func TestUDPFrameRejectsOversized(t *testing.T) {
	var buf bytes.Buffer
	if err := writeUDPFrame(&buf, xnet.ParseAddress("203.0.113.7"), 53,
		make([]byte, MaxUDPPayload+1)); err == nil {
		t.Fatal("expected an error for oversized payload, got nil")
	}
	// Frame header claiming a huge datagram.
	if _, _, _, err := readUDPFrame(bytes.NewReader([]byte{0xFF, 0xFF})); err == nil {
		t.Fatal("expected an error for oversized frame, got nil")
	}
	// Truncated datagram.
	if _, _, _, err := readUDPFrame(bytes.NewReader([]byte{0x00, 0x05, 0x00, 0x00})); err == nil {
		t.Fatal("expected an error for truncated frame, got nil")
	}
}
