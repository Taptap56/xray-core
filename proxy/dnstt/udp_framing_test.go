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
	"github.com/xtls/xray-core/transport/pipe"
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

func framingTestLink() (link *transport.Link, upWriter *pipe.Writer, downReader *pipe.Reader) {
	upReader, upW := pipe.New()
	downR, downWriter := pipe.New()
	return &transport.Link{Reader: upReader, Writer: downWriter}, upW, downR
}

func framingTimeouts() policy.Timeout {
	return policy.Timeout{
		ConnectionIdle: 10 * time.Second,
		UplinkOnly:     time.Second,
		DownlinkOnly:   time.Second,
	}
}

func TestProcessUDPStreamBothDirections(t *testing.T) {
	client, relay := stdnet.Pipe()
	defer relay.Close()

	link, upWriter, downReader := framingTestLink()
	destination := net.UDPDestination(net.ParseAddress("43.163.110.196"), 36713)

	done := make(chan error, 1)
	go func() {
		done <- processUDPStream(context.Background(), link, client, destination, framingTimeouts())
	}()

	// Uplink: one datagram in, one framed packet on the wire.
	packet := bytes.Repeat([]byte{0x5A}, 1200)
	if err := upWriter.WriteMultiBuffer(buf.MultiBuffer{buf.FromBytes(packet)}); err != nil {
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
	mb, err := downReader.ReadMultiBuffer()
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

// Fail-fast, downlink first: the DNSTT stream dies while the uplink
// is idle. The link writer (QUIC packet conn read side) must be
// closed and the link reader interrupted, so QUIC learns at once
// and no goroutine stays blocked.
func TestProcessUDPStreamFailFastDownlink(t *testing.T) {
	client, relay := stdnet.Pipe()
	link, upWriter, downReader := framingTestLink()
	destination := net.UDPDestination(net.ParseAddress("43.163.110.196"), 36713)

	done := make(chan error, 1)
	go func() {
		done <- processUDPStream(context.Background(), link, client, destination, framingTimeouts())
	}()

	relay.Close() // DNSTT stream dies, uplink idle
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("expected error after stream close")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("processUDPStream did not fail fast after stream close")
	}
	// Writer closed: QUIC side reads EOF/error, not a blackhole.
	if _, err := downReader.ReadMultiBuffer(); err == nil {
		t.Fatal("downlink reader should error after fail-fast teardown")
	}
	// Reader interrupted: uplink writes fail instead of queueing
	// into a dead session.
	if err := upWriter.WriteMultiBuffer(buf.MultiBuffer{buf.FromBytes([]byte("x"))}); err == nil {
		t.Fatal("uplink writer should error after fail-fast teardown")
	}
}

// Fail-fast, uplink first: the QUIC side goes away (uplink pipe
// closed) while the downlink is idle. The stream and the link
// writer must be closed so the relay session ends too.
func TestProcessUDPStreamFailFastUplink(t *testing.T) {
	client, relay := stdnet.Pipe()
	defer relay.Close()
	link, upWriter, downReader := framingTestLink()
	destination := net.UDPDestination(net.ParseAddress("43.163.110.196"), 36713)

	done := make(chan error, 1)
	go func() {
		done <- processUDPStream(context.Background(), link, client, destination, framingTimeouts())
	}()

	upWriter.Close() // QUIC packet conn closed
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("processUDPStream did not fail fast after uplink close")
	}
	if _, err := downReader.ReadMultiBuffer(); err == nil {
		t.Fatal("downlink reader should error after fail-fast teardown")
	}
	// Stream closed: relay side reads EOF.
	relay.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := readFramedPacket(relay); err == nil {
		t.Fatal("relay should see stream close after uplink fail-fast")
	}
}
