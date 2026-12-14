package juicity

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	gotls "crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"io"
	"math/big"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/apernet/quic-go"
	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/proxy/internal/quicdial"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet/stat"
	"github.com/xtls/xray-core/transport/pipe"
)

const (
	testUUID     = "00112233-4455-6677-8899-aabbccddeeff"
	testPassword = "secret"
)

// testServer is a minimal TUIC v5 server: it verifies the auth
// token, echoes TCP streams, and echoes UDP Packet datagrams back
// fragment for fragment.
type testServer struct {
	t    *testing.T
	addr string
	pin  string
	auth chan bool
}

func startTestServer(t *testing.T) *testServer {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "tuic-test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	pin := sha256.Sum256(der)
	tlsConf := &gotls.Config{
		Certificates: []gotls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		NextProtos:   []string{"h3"},
	}
	// UDP loopback is blocked in some sandboxes (sendmsg EPERM),
	// so the QUIC connection runs over an in-memory PacketConn pair.
	serverConn, clientConn := memPacketConnPair()
	testClientConn = clientConn
	listener, err := quic.Listen(serverConn, tlsConf, &quic.Config{EnableDatagrams: true, MaxIncomingStreams: 1024, MaxIncomingUniStreams: 1024, MaxDatagramFrameSize: 65535})
	if err != nil {
		t.Fatal(err)
	}
	s := &testServer{addr: "127.0.0.1:443", pin: hex.EncodeToString(pin[:]), auth: make(chan bool, 4)}
	go func() {
		for {
			conn, err := listener.Accept(context.Background())
			if err != nil {
				return
			}
			go s.serve(conn)
		}
	}()
	t.Cleanup(func() { _ = listener.Close() })
	return s
}

func (s *testServer) serve(conn *quic.Conn) {
	go func() { // unidirectional: auth
		for {
			stream, err := conn.AcceptUniStream(context.Background())
			if err != nil {
				return
			}
			data, _ := io.ReadAll(stream)
			if len(data) == 50 && data[0] == version && data[1] == 0x00 {
				uuid, _ := quicdial.ParseUUID(testUUID)
				tlsState := conn.ConnectionState().TLS
				token, err := tlsState.ExportKeyingMaterial(string(uuid[:]), []byte(testPassword), 32)
				ok := err == nil && string(data[2:18]) == string(uuid[:]) && string(data[18:]) == string(token)
				s.auth <- ok
			}
		}
	}()
	for { // bidirectional: proxy header, then TCP echo or UDP frames
		stream, err := conn.AcceptStream(context.Background())
		if err != nil {
			return
		}
		go func() {
			network, dest, err := decodeHeader(stream)
			if err != nil {
				return
			}
			if network == networkTCP {
				_, _ = io.Copy(stream, stream)
				_ = stream.Close()
				return
			}
			// UDP: first frame header already consumed; echo frames.
			// The first datagram's length+payload follow, then full
			// frames. Echo each back with the same header.
			first := true
			for {
				if !first {
					_, dest, err = decodeHeader(stream)
					if err != nil {
						return
					}
				}
				first = false
				var lb [2]byte
				if _, err := io.ReadFull(stream, lb[:]); err != nil {
					return
				}
				payload := make([]byte, int(lb[0])<<8|int(lb[1]))
				if _, err := io.ReadFull(stream, payload); err != nil {
					return
				}
				frame := encodeHeader(nil, networkUDP, dest)
				frame = append(frame, lb[:]...)
				frame = append(frame, payload...)
				if _, err := stream.Write(frame); err != nil {
					return
				}
			}
		}()
	}
}

// testDialer is an internet.Dialer over plain UDP.
type testDialer struct{}

var testClientConn net.PacketConn

func (testDialer) Dial(ctx context.Context, dest xnet.Destination) (stat.Connection, error) {
	udpAddr, err := net.ResolveUDPAddr("udp", dest.NetAddr())
	if err != nil {
		return nil, err
	}
	return &xnet.PacketConnWrapper{PacketConn: testClientConn, Dest: udpAddr}, nil
}

// memPacketConn is an in-memory net.PacketConn: datagrams written
// to one end are read from the other.
type memPacketConn struct {
	addr   net.Addr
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
	a := &memPacketConn{addr: &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 443},
		inbox: make(chan memDatagram, 1024), closed: make(chan struct{})}
	b := &memPacketConn{addr: &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 12345},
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

func (testDialer) DestIpAddress() net.IP { return nil }

func (testDialer) SetOutboundGateway(ctx context.Context, ob *session.Outbound) {}

func newTestClient(t *testing.T, s *testServer, params string) *Client {
	t.Helper()
	host, portStr, err := net.SplitHostPort(s.addr)
	if err != nil {
		t.Fatal(err)
	}
	var port int
	if _, err := net.ResolveUDPAddr("udp", s.addr); err != nil {
		t.Fatal(err)
	}
	if _, err := scanPort(portStr, &port); err != nil {
		t.Fatal(err)
	}
	settings, err := quicdial.NewSettings("juicity", host, uint32(port), testUUID, testPassword,
		"localhost", s.pin, "bbr", nil, params)
	if err != nil {
		t.Fatal(err)
	}
	c := &Client{
		settings:      settings,
		policyManager: policy.DefaultManager{},
	}
	c.shared = &quicdial.SharedConn{Settings: settings, Version: version}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func scanPort(s string, port *int) (bool, error) {
	n := 0
	for _, ch := range s {
		if ch < '0' || ch > '9' {
			return false, io.ErrUnexpectedEOF
		}
		n = n*10 + int(ch-'0')
	}
	*port = n
	return true, nil
}

// processLink runs one Process call and returns the app-side pipes.
func processLink(c *Client, target xnet.Destination) (appReader buf.Reader, appWriter buf.Writer, done chan error) {
	reqReader, reqWriter := pipe.New(pipe.WithoutSizeLimit())
	respReader, respWriter := pipe.New(pipe.WithoutSizeLimit())
	ctx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{{Target: target}})
	done = make(chan error, 1)
	go func() {
		done <- c.Process(ctx, &transport.Link{Reader: reqReader, Writer: respWriter}, testDialer{})
	}()
	return respReader, reqWriter, done
}

func writeAll(t *testing.T, w buf.Writer, data []byte, udp *xnet.Destination) {
	t.Helper()
	b := buf.New()
	if _, err := b.Write(data); err != nil {
		t.Fatal(err)
	}
	b.UDP = udp
	if err := w.WriteMultiBuffer(buf.MultiBuffer{b}); err != nil {
		t.Fatal(err)
	}
}

func readExact(t *testing.T, r buf.Reader, n int) []byte {
	t.Helper()
	var out []byte
	deadline := time.Now().Add(10 * time.Second)
	for len(out) < n && time.Now().Before(deadline) {
		mb, err := r.ReadMultiBuffer()
		if err != nil {
			t.Fatalf("read: %v (got %d/%d bytes)", err, len(out), n)
		}
		for _, b := range mb {
			out = append(out, b.Bytes()...)
			b.Release()
		}
	}
	if len(out) < n {
		t.Fatalf("short read: %d/%d bytes", len(out), n)
	}
	return out[:n]
}

func TestJuicityLoopback(t *testing.T) {
	server := startTestServer(t)
	client := newTestClient(t, server, "")

	// TCP echo through a Connect stream.
	target := xnet.TCPDestination(xnet.IPAddress(net.ParseIP("127.0.0.1")), xnet.Port(80))
	reader, writer, _ := processLink(client, target)
	writeAll(t, writer, []byte("hello juicity"), nil)
	if got := readExact(t, reader, 13); string(got) != "hello juicity" {
		t.Fatalf("tcp echo = %q", got)
	}
	select {
	case ok := <-server.auth:
		if !ok {
			t.Fatal("server rejected the auth token")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("server never saw the auth command")
	}

	// UDP echo over stream frames.
	udpTarget := xnet.UDPDestination(xnet.IPAddress(net.ParseIP("127.0.0.1")), xnet.Port(53))
	ureader, uwriter, _ := processLink(client, udpTarget)
	payload := make([]byte, 3000)
	for i := range payload {
		payload[i] = byte(i)
	}
	writeAll(t, uwriter, payload, &udpTarget)
	got := readExact(t, ureader, len(payload))
	for i := range payload {
		if got[i] != payload[i] {
			t.Fatalf("udp echo differs at %d", i)
		}
	}
}

func TestJuicityRejectsBadSettings(t *testing.T) {
	if _, err := NewClient(context.Background(), nil); err == nil {
		t.Fatal("expected error for nil config")
	}
	if _, err := NewClient(context.Background(), &Config{Port: 443, Uuid: testUUID}); err == nil {
		t.Fatal("expected error for empty address")
	}
	if _, err := NewClient(context.Background(), &Config{Address: "example.com", Port: 443, Uuid: "nope"}); err == nil {
		t.Fatal("expected error for bad uuid")
	}
	if _, err := NewClient(context.Background(), &Config{Address: "example.com", Port: 443, Uuid: testUUID, Congestion: "brutal"}); err == nil {
		t.Fatal("expected error for bad congestion")
	}
}
