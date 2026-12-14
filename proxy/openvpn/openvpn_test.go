package openvpn

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	singopenvpn "github.com/sagernet/sing-openvpn"
	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/proxy/internal/quicdial"
	"github.com/xtls/xray-core/proxy/wireguard"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet/stat"
	"github.com/xtls/xray-core/transport/pipe"
)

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
	a := &memPacketConn{addr: &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 1194},
		inbox: make(chan memDatagram, 1024), closed: make(chan struct{})}
	b := &memPacketConn{addr: &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 1195},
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

var testClientConn net.PacketConn

type testDialer struct{}

func (testDialer) Dial(ctx context.Context, dest xnet.Destination) (stat.Connection, error) {
	udpAddr, err := net.ResolveUDPAddr("udp", dest.NetAddr())
	if err != nil {
		return nil, err
	}
	return &xnet.PacketConnWrapper{PacketConn: testClientConn, Dest: udpAddr}, nil
}

func (testDialer) DestIpAddress() net.IP                                        { return nil }
func (testDialer) SetOutboundGateway(ctx context.Context, ob *session.Outbound) {}

type echoHandler struct{}

func (echoHandler) HandleConnection(conn net.Conn, destination xnet.Destination) {
	go func() {
		_, _ = io.Copy(conn, conn)
		_ = conn.Close()
	}()
}

func staticKeyPEM(t *testing.T) string {
	t.Helper()
	key := make([]byte, 256)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	b.WriteString("-----BEGIN OpenVPN Static key V1-----\n")
	hexKey := hex.EncodeToString(key)
	for len(hexKey) > 32 {
		b.WriteString(hexKey[:32] + "\n")
		hexKey = hexKey[32:]
	}
	b.WriteString(hexKey + "\n-----END OpenVPN Static key V1-----\n")
	return b.String()
}

// TestOpenVPNStaticKeyLoopback runs a sing-openvpn static-key
// server on one end of an in-memory packet conn and the outbound
// on the other, then echoes TCP through the tunnel netstack.
func TestOpenVPNStaticKeyLoopback(t *testing.T) {
	keyPEM := staticKeyPEM(t)
	serverConn, clientConn := memPacketConnPair()
	testClientConn = clientConn

	server, err := singopenvpn.NewServer(singopenvpn.ServerOptions{
		Mode: singopenvpn.ModeStaticKey,
		Transport: singopenvpn.ServerTransportOptions{
			PacketConn:    serverConn,
			RemoteAddress: "127.0.0.1:1195",
			Protocol:      "udp",
		},
		DataChannel: singopenvpn.ServerDataChannelOptions{
			Cipher: "AES-256-CBC",
			Auth:   "SHA256",
		},
		Tunnel: singopenvpn.ServerTunnelOptions{
			LocalAddress: []netip.Prefix{netip.MustParsePrefix("10.8.0.1/32")},
			VPNGateway:   netip.MustParseAddr("10.8.0.2"),
		},
		StaticKey:    singopenvpn.Material{Content: []byte(keyPEM)},
		KeyDirection: 1,
	})
	if err != nil {
		t.Fatalf("server options: %v", err)
	}
	if err := server.Start(); err != nil {
		t.Fatalf("server start: %v", err)
	}
	defer server.Close()

	// Server-side netstack with an echo handler, bridged to the
	// tunnel data plane.
	dev, _, err := wireguard.CreateNetTUN(
		[]netip.Addr{netip.MustParseAddr("10.8.0.1")},
		[]netip.Addr{netip.MustParseAddr("1.1.1.1")}, 1500, echoHandler{})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { // stack -> tunnel
		bufs := make([][]byte, dev.BatchSize())
		for i := range bufs {
			bufs[i] = make([]byte, 65536)
		}
		sizes := make([]int, len(bufs))
		for {
			n, err := dev.Read(bufs, sizes, 0)
			if err != nil {
				return
			}
			for i := 0; i < n; i++ {
				_ = server.WriteDataPacket("127.0.0.1:1195", bufs[i][:sizes[i]])
			}
		}
	}()
	go func() { // tunnel -> stack
		for {
			packet, err := server.ReadDataPacket(ctx)
			if err != nil {
				return
			}
			if len(packet.Payload) > 0 {
				_, _ = dev.Write([][]byte{packet.Payload}, 0)
			}
		}
	}()

	params := fmt.Sprintf("mode=static_key;cipher=AES-256-CBC;auth=SHA256;key_direction=0;local_address=10.8.0.2/32;static_key=%s",
		base64.StdEncoding.EncodeToString([]byte(keyPEM)))
	client := &Client{
		config: &Config{
			Address: "127.0.0.1",
			Port:    1194,
			Params:  params,
		},
		params:        quicdial.ParseParams(params),
		policyManager: policy.DefaultManager{},
	}
	defer client.Close()

	reqReader, reqWriter := pipe.New(pipe.WithoutSizeLimit())
	respReader, respWriter := pipe.New(pipe.WithoutSizeLimit())
	target := xnet.TCPDestination(xnet.IPAddress(net.ParseIP("10.8.0.1")), xnet.Port(80))
	procCtx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{{Target: target}})
	done := make(chan error, 1)
	go func() {
		done <- client.Process(procCtx, &transport.Link{Reader: reqReader, Writer: respWriter}, testDialer{})
	}()

	b := buf.New()
	if _, err := b.WriteString("hello openvpn"); err != nil {
		t.Fatal(err)
	}
	if err := reqWriter.WriteMultiBuffer(buf.MultiBuffer{b}); err != nil {
		t.Fatal(err)
	}
	var got []byte
	deadline := time.Now().Add(20 * time.Second)
	for len(got) < 13 && time.Now().Before(deadline) {
		select {
		case err := <-done:
			t.Fatalf("process ended early: %v (got %q)", err, got)
		default:
		}
		mb, err := respReader.ReadMultiBuffer()
		if err != nil {
			t.Fatalf("read echo: %v (got %q)", err, got)
		}
		for _, bb := range mb {
			got = append(got, bb.Bytes()...)
			bb.Release()
		}
	}
	if string(got) != "hello openvpn" {
		t.Fatalf("echo = %q", got)
	}
}

func TestOpenVPNRejectsBadSettings(t *testing.T) {
	if _, err := NewClient(context.Background(), nil); err == nil {
		t.Fatal("expected error for nil config")
	}
	if _, err := NewClient(context.Background(), &Config{}); err == nil {
		t.Fatal("expected error for empty address")
	}
}

// TestOpenVPNTLSLoopback runs a sing-openvpn TLS server (CA +
// client cert + auth-user-pass + pushed local address) and the
// outbound in TLS mode, then echoes TCP through the tunnel.
func TestOpenVPNTLSLoopback(t *testing.T) {
	caPEM, caKey := makeCA(t)
	serverCertPEM, serverKeyPEM := makeCert(t, caPEM, caKey, "server", true)
	clientCertPEM, clientKeyPEM := makeCert(t, caPEM, caKey, "client", false)

	serverConn, clientConn := memPacketConnPair()
	testClientConn = clientConn

	server, err := singopenvpn.NewServer(singopenvpn.ServerOptions{
		Mode: singopenvpn.ModeTLS,
		Transport: singopenvpn.ServerTransportOptions{
			PacketConn: serverConn,
			Protocol:   "udp",
		},
		DataChannel: singopenvpn.ServerDataChannelOptions{
			Ciphers: []string{"AES-256-GCM"},
			Auth:    "SHA256",
		},
		TLS: singopenvpn.ServerTLSOptions{
			CertificateAuthority: singopenvpn.Material{Content: caPEM},
			Certificate:          singopenvpn.Material{Content: serverCertPEM},
			Key:                  singopenvpn.Material{Content: serverKeyPEM},
		},
		Authentication: singopenvpn.ServerAuthenticationOptions{
			Authenticator: func(ctx context.Context, username, password string) error {
				if username == "user1" && password == "pass1" {
					return nil
				}
				return fmt.Errorf("bad credentials")
			},
		},
		Tunnel: singopenvpn.ServerTunnelOptions{
			AddressPools: []netip.Prefix{netip.MustParsePrefix("10.8.0.0/24")},
			LocalAddress: []netip.Prefix{netip.MustParsePrefix("10.8.0.1/24")},
			VPNGateway:   netip.MustParseAddr("10.8.0.1"),
		},
		Push: singopenvpn.ServerPushOptions{
			Routes: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")},
			DNS:    []netip.Addr{netip.MustParseAddr("1.1.1.1")},
		},
	})
	if err != nil {
		t.Fatalf("server options: %v", err)
	}
	if err := server.Start(); err != nil {
		t.Fatalf("server start: %v", err)
	}
	defer server.Close()

	dev, _, err := wireguard.CreateNetTUN(
		[]netip.Addr{netip.MustParseAddr("10.8.0.1")},
		[]netip.Addr{netip.MustParseAddr("1.1.1.1")}, 1500, echoHandler{})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		bufs := make([][]byte, dev.BatchSize())
		for i := range bufs {
			bufs[i] = make([]byte, 65536)
		}
		sizes := make([]int, len(bufs))
		for {
			n, err := dev.Read(bufs, sizes, 0)
			if err != nil {
				return
			}
			for i := 0; i < n; i++ {
				_ = server.WriteDataPacketByDestination(bufs[i][:sizes[i]])
			}
		}
	}()
	go func() {
		for {
			packet, err := server.ReadDataPacket(ctx)
			if err != nil {
				return
			}
			if len(packet.Payload) > 0 {
				_, _ = dev.Write([][]byte{packet.Payload}, 0)
			}
		}
	}()

	b64 := base64.StdEncoding.EncodeToString
	params := fmt.Sprintf("ca=%s;cert=%s;key=%s;ciphers=AES-256-GCM;auth=SHA256",
		b64(caPEM), b64(clientCertPEM), b64(clientKeyPEM))
	client := &Client{
		config: &Config{
			Address:  "127.0.0.1",
			Port:     1194,
			Username: "user1",
			Password: "pass1",
			Params:   params,
		},
		params:        quicdial.ParseParams(params),
		policyManager: policy.DefaultManager{},
	}
	defer client.Close()

	reqReader, reqWriter := pipe.New(pipe.WithoutSizeLimit())
	respReader, respWriter := pipe.New(pipe.WithoutSizeLimit())
	target := xnet.TCPDestination(xnet.IPAddress(net.ParseIP("10.8.0.1")), xnet.Port(80))
	procCtx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{{Target: target}})
	done := make(chan error, 1)
	go func() {
		done <- client.Process(procCtx, &transport.Link{Reader: reqReader, Writer: respWriter}, testDialer{})
	}()

	b := buf.New()
	if _, err := b.WriteString("hello openvpn tls"); err != nil {
		t.Fatal(err)
	}
	if err := reqWriter.WriteMultiBuffer(buf.MultiBuffer{b}); err != nil {
		t.Fatal(err)
	}
	var got []byte
	deadline := time.Now().Add(25 * time.Second)
	for len(got) < 17 && time.Now().Before(deadline) {
		select {
		case err := <-done:
			t.Fatalf("process ended early: %v (got %q)", err, got)
		default:
		}
		mb, err := respReader.ReadMultiBuffer()
		if err != nil {
			t.Fatalf("read echo: %v (got %q)", err, got)
		}
		for _, bb := range mb {
			got = append(got, bb.Bytes()...)
			bb.Release()
		}
	}
	if string(got) != "hello openvpn tls" {
		t.Fatalf("echo = %q", got)
	}
}

func makeCA(t *testing.T) (certPEM []byte, key *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), key
}

func makeCert(t *testing.T, caPEM []byte, caKey *ecdsa.PrivateKey, cn string, server bool) (certPEM, keyPEM []byte) {
	t.Helper()
	caBlock, _ := pem.Decode(caPEM)
	caCert, err := x509.ParseCertificate(caBlock.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	usage := x509.ExtKeyUsageClientAuth
	if server {
		usage = x509.ExtKeyUsageServerAuth
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{usage},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
}
