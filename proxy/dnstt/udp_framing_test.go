package dnstt

import (
	"bytes"
	"context"
	stdnet "net"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/transport"
)

func TestFramedPacketRoundTrip(t *testing.T) {
	for _, size := range []int{0, 1, 5, 1200, 4096, 8192, 65535} {
		payload := make([]byte, size)
		for i := range payload {
			payload[i] = byte(i % 251)
		}
		var wire bytes.Buffer
		if err := writeFramedPacket(&wire, payload); err != nil {
			t.Fatalf("size %d: write: %v", size, err)
		}
		if wire.Len() != size+2 {
			t.Fatalf("size %d: wire length %d, want %d", size, wire.Len(), size+2)
		}
		got, err := readFramedPacket(&wire)
		if err != nil {
			t.Fatalf("size %d: read: %v", size, err)
		}
		if !bytes.Equal(got.Bytes(), payload) {
			t.Fatalf("size %d: payload mismatch", size)
		}
	}
}

func TestFramedPacketBoundaries(t *testing.T) {
	// Two packets back to back must come back as two packets, in order.
	var wire bytes.Buffer
	first := []byte("first-packet")
	second := bytes.Repeat([]byte{0xAB}, 3000)
	if err := writeFramedPacket(&wire, first); err != nil {
		t.Fatal(err)
	}
	if err := writeFramedPacket(&wire, second); err != nil {
		t.Fatal(err)
	}
	gotFirst, err := readFramedPacket(&wire)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotFirst.Bytes(), first) {
		t.Fatal("first packet mismatch")
	}
	gotSecond, err := readFramedPacket(&wire)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotSecond.Bytes(), second) {
		t.Fatal("second packet mismatch")
	}
	if wire.Len() != 0 {
		t.Fatalf("%d bytes left unread", wire.Len())
	}
}

func TestFramedPacketOversizeAndTruncated(t *testing.T) {
	var wire bytes.Buffer
	if err := writeFramedPacket(&wire, make([]byte, 65536)); err == nil {
		t.Fatal("expected oversize packet to be rejected")
	}
	// Header promises 100 bytes, stream ends after 10.
	truncated := append([]byte{0, 100}, make([]byte, 10)...)
	if _, err := readFramedPacket(bytes.NewReader(truncated)); err == nil {
		t.Fatal("expected truncated payload to error")
	}
	// Header itself truncated.
	if _, err := readFramedPacket(bytes.NewReader([]byte{0})); err == nil {
		t.Fatal("expected truncated header to error")
	}
}

func TestProcessUDPStreamBothDirections(t *testing.T) {
	client, relay := stdnet.Pipe()
	defer relay.Close()

	up := &buf.MultiBufferContainer{}
	down := &buf.MultiBufferContainer{}
	link := &transport.Link{Reader: up, Writer: down}
	destination := net.UDPDestination(net.ParseAddress("43.163.110.196"), 36713)
	timeouts := policy.Timeout{
		ConnectionIdle: 10 * time.Second,
		UplinkOnly:     time.Second,
		DownlinkOnly:   time.Second,
	}

	done := make(chan error, 1)
	go func() {
		done <- processUDPStream(context.Background(), link, client, destination, timeouts)
	}()

	// Uplink: one datagram in, one framed packet on the wire.
	packet := bytes.Repeat([]byte{0x5A}, 1200)
	if err := up.WriteMultiBuffer(buf.MultiBuffer{buf.FromBytes(packet)}); err != nil {
		t.Fatal(err)
	}
	relay.SetReadDeadline(time.Now().Add(5 * time.Second))
	got, err := readFramedPacket(relay)
	if err != nil {
		t.Fatalf("relay read: %v", err)
	}
	if !bytes.Equal(got.Bytes(), packet) {
		t.Fatal("uplink packet mismatch")
	}

	// Downlink: framed packet on the wire, one datagram out.
	reply := []byte("hysteria2-reply")
	if err := writeFramedPacket(relay, reply); err != nil {
		t.Fatal(err)
	}
	mb, err := down.ReadMultiBuffer()
	if err != nil {
		t.Fatal(err)
	}
	if len(mb) != 1 || !bytes.Equal(mb[0].Bytes(), reply) {
		t.Fatal("downlink packet mismatch")
	}
	if mb[0].UDP == nil || mb[0].UDP.Port != 36713 {
		t.Fatal("downlink packet missing UDP destination")
	}
	buf.ReleaseMulti(mb)

	// Stream putus: closing the relay side ends the session.
	relay.Close()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("expected error after stream close")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("processUDPStream did not return after stream close")
	}
}
