package dnstt

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"testing"
	"time"
)

// TestTLSPacketConnRoundTrip proves a DoT transport carries a DNS
// message to a TLS endpoint and returns the response: a local TLS
// server echoes each length-prefixed message back, and the packet
// conn delivers it through ReadFrom.
func TestTLSPacketConnRoundTrip(t *testing.T) {
	ln := newTestTLSListener(t)
	defer ln.Close()

	dialTLS := func(ctx context.Context, network, addr string) (net.Conn, error) {
		d := &tls.Dialer{Config: &tls.Config{InsecureSkipVerify: true}} // test server only
		return d.DialContext(ctx, network, addr)
	}
	pconn, err := NewTLSPacketConn(ln.Addr().String(), dialTLS)
	if err != nil {
		t.Fatalf("NewTLSPacketConn: %v", err)
	}
	defer pconn.Close()

	if _, err := pconn.WriteTo([]byte("dns-query-bytes"), DummyAddr{}); err != nil {
		t.Fatalf("WriteTo: %v", err)
	}
	type result struct {
		buf []byte
		err error
	}
	ch := make(chan result, 1)
	go func() {
		buf := make([]byte, 1024)
		n, _, err := pconn.ReadFrom(buf)
		ch <- result{buf[:n], err}
	}()
	select {
	case r := <-ch:
		if r.err != nil {
			t.Fatalf("ReadFrom: %v", r.err)
		}
		if string(r.buf) != "dns-query-bytes" {
			t.Fatalf("ReadFrom: got %q, want %q", r.buf, "dns-query-bytes")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("ReadFrom: no reply within 5s")
	}
	// Close must return promptly (the redial loop exits; a second
	// Close is safe).
	if err := pconn.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}

// TestTLSPacketConnRefused proves a DoT dial to a dead endpoint
// fails fast at construction (the first dial happens outside the
// redial goroutine, so permanent errors surface to the caller).
func TestTLSPacketConnRefused(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()

	dialTLS := func(ctx context.Context, network, a string) (net.Conn, error) {
		d := &tls.Dialer{Config: &tls.Config{InsecureSkipVerify: true}}
		return d.DialContext(ctx, network, a)
	}
	if _, err := NewTLSPacketConn(addr, dialTLS); err == nil {
		t.Fatal("NewTLSPacketConn to a dead endpoint: expected error, got nil")
	}
}

// newTestTLSListener returns a TLS listener with a self-signed cert
// that echoes every length-prefixed message back to its sender.
func newTestTLSListener(t *testing.T) net.Listener {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				for {
					var length uint16
					if err := binary.Read(c, binary.BigEndian, &length); err != nil {
						return
					}
					p := make([]byte, int(length))
					if _, err := io.ReadFull(c, p); err != nil {
						return
					}
					if err := binary.Write(c, binary.BigEndian, length); err != nil {
						return
					}
					if _, err := c.Write(p); err != nil {
						return
					}
				}
			}(conn)
		}
	}()
	return ln
}
