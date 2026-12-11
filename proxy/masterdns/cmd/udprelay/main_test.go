package main

import (
	"bufio"
	"io"
	"net"
	"testing"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/proxy/masterdns"
)

func TestResolveDestRefusesNonPublic(t *testing.T) {
	allowPrivate = false
	for _, ip := range []string{"127.0.0.1", "10.0.0.1", "192.168.1.1", "169.254.1.1", "::1", "fe80::1", "0.0.0.0"} {
		frame := masterdns.UDPFrame{Address: xnet.ParseAddress(ip), Port: 53}
		if _, err := resolveDest(frame); err == nil {
			t.Fatalf("expected refusal for %s", ip)
		}
	}
	frame := masterdns.UDPFrame{Address: xnet.ParseAddress("8.8.8.8"), Port: 53}
	dest, err := resolveDest(frame)
	if err != nil || dest.String() != "8.8.8.8:53" {
		t.Fatalf("public dest = %v err=%v", dest, err)
	}
	frame.Port = 0
	if _, err := resolveDest(frame); err == nil {
		t.Fatal("expected refusal for port 0")
	}
}

// TestRelayEcho is a full local round trip: TCP stream -> relay ->
// UDP echo server -> relay -> framed reply with the echo source.
// allowPrivate is on only here (loopback echo server).
func TestRelayEcho(t *testing.T) {
	allowPrivate = true
	defer func() { allowPrivate = false }()

	echo, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, src, err := echo.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = echo.WriteTo(buf[:n], src)
		}
	}()
	echoPort := uint16(echo.LocalAddr().(*net.UDPAddr).Port)

	// Some sandboxes (this VM) block UDP sendto entirely with EPERM;
	// the relay itself is exercised live on the VPS instead.
	probe, err := net.ListenPacket("udp", ":0")
	if err != nil {
		t.Skipf("udp socket unavailable: %v", err)
	}
	_, probeErr := probe.WriteTo([]byte("x"), echo.LocalAddr())
	probe.Close()
	if probeErr != nil {
		t.Skipf("udp sendto blocked in this environment: %v", probeErr)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		conn, err := ln.Accept()
		if err == nil {
			handle(conn)
		}
	}()

	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(conn, masterdns.UDPHello); err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(conn)
	reply, err := reader.ReadString('\n')
	if err != nil || reply != masterdns.UDPHelloReply {
		t.Fatalf("hello reply = %q err=%v", reply, err)
	}
	if err := masterdns.WriteUDPFrame(conn, xnet.ParseAddress("127.0.0.1"), echoPort, []byte("hello-udp")); err != nil {
		t.Fatal(err)
	}
	frame, err := masterdns.ReadUDPFrame(reader)
	if err != nil {
		t.Fatal(err)
	}
	if frame.Address.String() != "127.0.0.1" || frame.Port != echoPort || string(frame.Payload) != "hello-udp" {
		t.Fatalf("reply frame = %v:%d %q", frame.Address, frame.Port, frame.Payload)
	}
}
