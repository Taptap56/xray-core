package wireguard

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"io"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	adevice "github.com/amnezia-vpn/amneziawg-go/device"
	xnet "github.com/xtls/xray-core/common/net"
	xtun "github.com/xtls/xray-core/proxy/tun"
	"golang.org/x/crypto/curve25519"
)

func TestAmneziaIPC(t *testing.T) {
	if amneziaEnabled(nil) || amneziaEnabled(&AmneziaParams{}) {
		t.Fatal("empty params must not enable amnezia")
	}
	p := &AmneziaParams{Jc: 4, Jmin: 40, Jmax: 70, S1: 15, S2: 23, H1: 111111, H2: 222222, H3: 333333, H4: 444444}
	if !amneziaEnabled(p) {
		t.Fatal("set params must enable amnezia")
	}
	want := "jc=4\njmin=40\njmax=70\ns1=15\ns2=23\nh1=111111\nh2=222222\nh3=333333\nh4=444444\n"
	if got := amneziaIPC(p); got != want {
		t.Fatalf("amneziaIPC = %q, want %q", got, want)
	}
	if got := amneziaIPC(&AmneziaParams{Jc: 2}); got != "jc=2\n" {
		t.Fatalf("partial amneziaIPC = %q", got)
	}
}

// memPacketConn is an in-memory net.PacketConn pair end (UDP
// loopback is blocked in some sandboxes).
type memPacketConn struct {
	addr   *net.UDPAddr
	inbox  chan memDatagram
	peer   *memPacketConn
	closed chan struct{}
	once   sync.Once
}

type memDatagram struct {
	data []byte
	from net.Addr
}

func memPacketConnPair() (*memPacketConn, *memPacketConn) {
	a := &memPacketConn{addr: &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 51820},
		inbox: make(chan memDatagram, 1024), closed: make(chan struct{})}
	b := &memPacketConn{addr: &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 51821},
		inbox: make(chan memDatagram, 1024), closed: make(chan struct{})}
	a.peer, b.peer = b, a
	return a, b
}

func (c *memPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	select {
	case d := <-c.inbox:
		return copy(p, d.data), d.from, nil
	case <-c.closed:
		return 0, nil, net.ErrClosed
	}
}

func (c *memPacketConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	select {
	case c.peer.inbox <- memDatagram{data: append([]byte(nil), p...), from: c.addr}:
		return len(p), nil
	case <-c.closed:
		return 0, net.ErrClosed
	}
}

func (c *memPacketConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return nil
}

func (c *memPacketConn) LocalAddr() net.Addr              { return c.addr }
func (c *memPacketConn) SetDeadline(time.Time) error      { return nil }
func (c *memPacketConn) SetReadDeadline(time.Time) error  { return nil }
func (c *memPacketConn) SetWriteDeadline(time.Time) error { return nil }

type echoHandler struct{}

func (echoHandler) HandleConnection(conn net.Conn, destination xnet.Destination) {
	go func() {
		_, _ = io.Copy(conn, conn)
		_ = conn.Close()
	}()
}

var _ xtun.ConnectionHandler = echoHandler{}

func wgKeyPair(t *testing.T) (privHex, pubHex string) {
	t.Helper()
	var priv [32]byte
	if _, err := rand.Read(priv[:]); err != nil {
		t.Fatal(err)
	}
	priv[0] &= 248
	priv[31] &= 127
	priv[31] |= 64
	pub, err := curve25519.X25519(priv[:], curve25519.Basepoint)
	if err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(priv[:]), hex.EncodeToString(pub)
}

// TestAmneziaWGLoopback runs two amneziawg-go devices through the
// xray adapters (netstack TUN + UDP bind) with junk/magic-header
// parameters set, and echoes TCP through the tunnel.
func TestAmneziaWGLoopback(t *testing.T) {
	params := &AmneziaParams{Jc: 4, Jmin: 40, Jmax: 70, S1: 15, S2: 23,
		H1: 111111, H2: 222222, H3: 333333, H4: 444444}
	clientPriv, clientPub := wgKeyPair(t)
	serverPriv, serverPub := wgKeyPair(t)
	clientConn, serverConn := memPacketConnPair()

	makeSide := func(localIP string, handler xtun.ConnectionHandler, pktConn net.PacketConn) (*adevice.Device, *Net) {
		tunDev, tnet, err := CreateNetTUN(
			[]netip.Addr{netip.MustParseAddr(localIP)},
			[]netip.Addr{netip.MustParseAddr("1.1.1.1")}, 1420, handler)
		if err != nil {
			t.Fatal(err)
		}
		b := &bind{amnezia: true}
		b.ctx = context.Background()
		b.listenFunc = func(ctx context.Context) (net.PacketConn, error) { return pktConn, nil }
		logger := &adevice.Logger{
			Verbosef: func(format string, args ...any) { t.Logf(format, args...) },
			Errorf:   func(format string, args ...any) { t.Logf("ERR "+format, args...) },
		}
		dev := adevice.NewDevice(newAmneziaTun(tunDev), &amneziaBind{b: b}, logger)
		b.downFunc = dev.Down
		return dev, tnet
	}

	serverDev, _ := makeSide("10.0.0.2", echoHandler{}, serverConn)
	clientDev, clientNet := makeSide("10.0.0.1", nil, clientConn)
	defer serverDev.Close()
	defer clientDev.Close()

	ipc := func(priv, peerPub, endpoint, allowedIP string) string {
		return amneziaIPC(params) +
			"private_key=" + priv + "\n" +
			"public_key=" + peerPub + "\n" +
			"endpoint=" + endpoint + "\n" +
			"allowed_ip=" + allowedIP + "\n" +
			"persistent_keepalive_interval=1\n"
	}
	if err := serverDev.IpcSet(ipc(serverPriv, clientPub, "127.0.0.1:51820", "10.0.0.1/32")); err != nil {
		t.Fatalf("server IpcSet: %v", err)
	}
	if err := clientDev.IpcSet(ipc(clientPriv, serverPub, "127.0.0.1:51821", "10.0.0.2/32")); err != nil {
		t.Fatalf("client IpcSet: %v", err)
	}
	if err := serverDev.Up(); err != nil {
		t.Fatal(err)
	}
	if err := clientDev.Up(); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	conn, err := clientNet.DialContext(ctx, "tcp", "10.0.0.2:80")
	if err != nil {
		t.Fatalf("dial through amnezia tunnel: %v", err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("hello amnezia")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 13)
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("read echo: %v", err)
	}
	if string(buf) != "hello amnezia" {
		t.Fatalf("echo = %q", buf)
	}
}
