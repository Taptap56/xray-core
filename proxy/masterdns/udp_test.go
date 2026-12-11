package masterdns

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"net"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/transport"
)

func TestUDPFrameRoundTrip(t *testing.T) {
	cases := []struct {
		addr    xnet.Address
		port    uint16
		payload []byte
	}{
		{xnet.ParseAddress("8.8.8.8"), 53, []byte("dns-query")},
		{xnet.ParseAddress("2001:4860:4860::8888"), 53, []byte{0, 1, 2, 255}},
		{xnet.DomainAddress("example.com"), 3478, nil},
		{xnet.ParseAddress("203.0.113.7"), 27015, bytes.Repeat([]byte("g"), 1200)},
	}
	var wire bytes.Buffer
	for _, tc := range cases {
		if err := WriteUDPFrame(&wire, tc.addr, tc.port, tc.payload); err != nil {
			t.Fatal(err)
		}
	}
	for i, tc := range cases {
		frame, err := ReadUDPFrame(&wire)
		if err != nil {
			t.Fatalf("frame %d: %v", i, err)
		}
		if frame.Address.String() != tc.addr.String() || frame.Port != tc.port ||
			!bytes.Equal(frame.Payload, tc.payload) {
			t.Fatalf("frame %d = %v:%d %q, want %v:%d %q",
				i, frame.Address, frame.Port, frame.Payload, tc.addr, tc.port, tc.payload)
		}
	}
	if wire.Len() != 0 {
		t.Fatalf("%d trailing bytes", wire.Len())
	}
}

func TestUDPFrameRejectsOversized(t *testing.T) {
	var wire bytes.Buffer
	if err := WriteUDPFrame(&wire, xnet.ParseAddress("8.8.8.8"), 53,
		make([]byte, MaxUDPPayload+1)); err == nil {
		t.Fatal("expected write error for oversized payload")
	}
	// Hand-crafted header claiming an oversized payload.
	wire.Write([]byte{0x01, 8, 8, 8, 8, 0, 53, 0xFF, 0xFF})
	if _, err := ReadUDPFrame(&wire); err == nil {
		t.Fatal("expected read error for oversized payload")
	}
	// Unknown address type.
	wire.Reset()
	wire.Write([]byte{0x09, 0, 0})
	if _, err := ReadUDPFrame(&wire); err == nil {
		t.Fatal("expected read error for unknown address type")
	}
}

// chanReader/chanWriter adapt channels to buf.Reader/Writer for the
// link under test.
type chanReader struct{ ch chan buf.MultiBuffer }

func (r chanReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	mb, ok := <-r.ch
	if !ok {
		return nil, io.EOF
	}
	return mb, nil
}

type chanWriter struct{ ch chan buf.MultiBuffer }

func (w chanWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	w.ch <- mb
	return nil
}

// TestProcessUDPThroughFakeRelay runs processUDP against a fake
// SOCKS5 listener that, after CONNECT to 127.0.0.1:7301, plays the
// relay: hello, then echoes each frame back with source=destination.
func TestProcessUDPThroughFakeRelay(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
		greeting := make([]byte, 3)
		if _, err := io.ReadFull(conn, greeting); err != nil {
			return
		}
		_, _ = conn.Write([]byte{0x05, 0x00})
		req := make([]byte, 10) // CONNECT IPv4 127.0.0.1:7301
		if _, err := io.ReadFull(conn, req); err != nil {
			return
		}
		if req[1] != 0x01 || !bytes.Equal(req[4:8], []byte{127, 0, 0, 1}) ||
			req[8] != 0x1C || req[9] != 0x85 { // 7301 = 0x1C85
			t.Errorf("CONNECT request = %v, want 127.0.0.1:7301", req)
			return
		}
		_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		reader := bufio.NewReader(conn)
		hello, err := reader.ReadString('\n')
		if err != nil || hello != UDPHello {
			t.Errorf("hello = %q err=%v", hello, err)
			return
		}
		_, _ = io.WriteString(conn, UDPHelloReply)
		for {
			frame, err := ReadUDPFrame(reader)
			if err != nil {
				return
			}
			// Echo back as if from the destination itself.
			if err := WriteUDPFrame(conn, frame.Address, frame.Port, frame.Payload); err != nil {
				return
			}
		}
	}()

	in := make(chan buf.MultiBuffer, 1)
	out := make(chan buf.MultiBuffer, 1)
	link := &transport.Link{Reader: chanReader{in}, Writer: chanWriter{out}}
	c := &Client{policyManager: policy.DefaultManager{}, closeCh: make(chan struct{})}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	dest := xnet.UDPDestination(xnet.ParseAddress("8.8.8.8"), xnet.Port(53))
	go func() {
		done <- c.processUDPWithSocks(ctx, link, dest, ln.Addr().String(), xnet.TCPDestination(xnet.ParseAddress("127.0.0.1"), xnet.Port(UDPRelayPort)))
	}()

	// One packet with an explicit per-packet destination (different
	// from the link destination), one relying on the link default.
	b1 := buf.FromBytes([]byte("ping-1"))
	d1 := xnet.UDPDestination(xnet.ParseAddress("1.1.1.1"), xnet.Port(53))
	b1.UDP = &d1
	in <- buf.MultiBuffer{b1}
	in <- buf.MultiBuffer{buf.FromBytes([]byte("ping-2"))}

	want := []struct {
		src     string
		payload string
	}{
		{"1.1.1.1:53", "ping-1"},
		{"8.8.8.8:53", "ping-2"},
	}
	for _, w := range want {
		select {
		case mb := <-out:
			if len(mb) != 1 {
				t.Fatalf("reply buffers = %d, want 1", len(mb))
			}
			b := mb[0]
			if b.UDP == nil || b.UDP.NetAddr() != w.src || string(b.Bytes()) != w.payload {
				t.Fatalf("reply = %v %q, want %s %q", b.UDP, b.Bytes(), w.src, w.payload)
			}
			b.Release()
		case err := <-done:
			t.Fatalf("processUDP ended early: %v", err)
		case <-time.After(5 * time.Second):
			t.Fatalf("timeout waiting for reply %q", w.payload)
		}
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("processUDP did not stop after cancel")
	}
}

func TestParseRelayAddrAndParentDomain(t *testing.T) {
	for relay, want := range map[string]string{
		"43.156.35.203":      "43.156.35.203:7301",
		"43.156.35.203:7302": "43.156.35.203:7302",
		"ns1.example.com":    "ns1.example.com:7301",
		"[2001:db8::1]:7301": "[2001:db8::1]:7301",
	} {
		dest, err := parseRelayAddr(relay)
		if err != nil || dest.NetAddr() != want {
			t.Fatalf("parseRelayAddr(%q) = %v err=%v, want %s", relay, dest, err, want)
		}
	}
	for _, bad := range []string{"", ":7301", "1.2.3.4:0", "1.2.3.4:99999", "1.2.3.4:abc"} {
		if _, err := parseRelayAddr(bad); err == nil {
			t.Fatalf("parseRelayAddr(%q) expected error", bad)
		}
	}
	if got := parentDomain("mdns.taptapapp.my.id"); got != "taptapapp.my.id" {
		t.Fatalf("parentDomain = %q", got)
	}
	if got := parentDomain("localhost"); got != "" {
		t.Fatalf("parentDomain(localhost) = %q", got)
	}
}
