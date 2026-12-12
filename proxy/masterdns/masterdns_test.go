package masterdns

import (
	"context"
	"io"
	"net"
	"testing"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
)

// TestNewClientRejectsBadSettings proves the handler validates its
// settings before any network I/O or feature lookup. (A valid config
// still needs a policy.Manager feature to construct, which only a
// full core provides.)
func TestNewClientRejectsBadSettings(t *testing.T) {
	if _, err := NewClient(context.Background(), nil); err == nil {
		t.Fatal("expected an error for nil config, got nil")
	}
	if _, err := NewClient(context.Background(), &Config{Key: "k", Method: 2}); err == nil {
		t.Fatal("expected an error for empty domain, got nil")
	}
	if _, err := NewClient(context.Background(), &Config{Domain: "mdns.example.com", Method: 2}); err == nil {
		t.Fatal("expected an error for empty key, got nil")
	}
	if _, err := NewClient(context.Background(), &Config{Domain: "mdns.example.com", Key: "k", Method: 6}); err == nil {
		t.Fatal("expected an error for method 6, got nil")
	}
	if _, err := NewClient(context.Background(), &Config{
		Domain: "mdns.example.com", Key: "k", Method: 2,
		Resolvers: []string{"not-an-ip"},
	}); err == nil {
		t.Fatal("expected an error for an invalid resolver, got nil")
	}
}

// TestBuildClientConfigDefaults checks the in-process mapping:
// ephemeral loopback SOCKS5, no file-writing features, no fd-control
// socket, INFO logger, fast-startup MTU settings, default resolvers.
func TestBuildClientConfigDefaults(t *testing.T) {
	cfg, err := buildClientConfig(&Config{Domain: "mdns.example.com", Key: "k", Method: 2})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ProtocolType != "SOCKS5" || cfg.ListenIP != "127.0.0.1" || cfg.ListenPort != 0 {
		t.Fatalf("unexpected listen config: %s %s:%d", cfg.ProtocolType, cfg.ListenIP, cfg.ListenPort)
	}
	if cfg.LocalDNSEnabled || cfg.AutoSaveRankedResolvers || cfg.SaveMTUServersToFile ||
		cfg.InteractiveStatsEnabled || cfg.LocalDNSCachePersist || cfg.SOCKS5Auth {
		t.Fatal("file-writing / interactive features must stay off in-process")
	}
	if cfg.FDControlUnixSocket != "" {
		t.Fatal("FDControlUnixSocket must be empty (app bypasses TUN)")
	}
	if cfg.LogLevel != "INFO" {
		t.Fatalf("unexpected log level %q", cfg.LogLevel)
	}
	// fix23 fast startup: no burst tests, 1s MTU probe.
	if cfg.MicroBurstTestEnabled || cfg.RecheckBurstTestEnabled {
		t.Fatal("burst tests must be off for fast startup")
	}
	if cfg.MTUTestTimeout != 1.0 || cfg.MTUTestRetries != 2 {
		t.Fatalf("unexpected MTU settings: timeout=%v retries=%d",
			cfg.MTUTestTimeout, cfg.MTUTestRetries)
	}
	// fix25 download defaults: no ACK packing, no duplication
	// (setup keeps 2), download MTU cap 1200, ARQ window stays
	// at the upstream 600.
	if cfg.MaxPacketsPerBatch != 1 || cfg.PacketDuplicationCount != 1 ||
		cfg.SetupPacketDuplicationCount != 2 || cfg.MaxDownloadMTU != 1200 {
		t.Fatalf("unexpected fix25 defaults: batch=%d dup=%d setupdup=%d maxdown=%d",
			cfg.MaxPacketsPerBatch, cfg.PacketDuplicationCount,
			cfg.SetupPacketDuplicationCount, cfg.MaxDownloadMTU)
	}
	if cfg.ARQWindowSize != 600 {
		t.Fatalf("ARQ window must stay 600, got %d", cfg.ARQWindowSize)
	}
	if cfg.RecordType != 65 {
		t.Fatalf("record type must default to 65 (1FT2), got %d", cfg.RecordType)
	}
	if len(cfg.Domains) != 1 || cfg.Domains[0] != "mdns.example.com" {
		t.Fatalf("unexpected domains %v", cfg.Domains)
	}
	if cfg.DataEncryptionMethod != 2 {
		t.Fatalf("unexpected method %d", cfg.DataEncryptionMethod)
	}
	wantResolvers := []string{"1.1.1.1", "1.0.0.1", "8.8.8.8"}
	if len(cfg.Resolvers) != len(wantResolvers) {
		t.Fatalf("unexpected default resolvers %+v", cfg.Resolvers)
	}
	for i, want := range wantResolvers {
		if cfg.Resolvers[i].IP != want || cfg.Resolvers[i].Port != 53 {
			t.Fatalf("default resolver %d = %+v, want %s:53", i, cfg.Resolvers[i], want)
		}
	}
	if cfg.TunnelProcessWorkers < 1 {
		t.Fatal("finalize must derive TunnelProcessWorkers (default config has 0)")
	}
}

// TestSocks5ConnectHandshake exercises the hand-written SOCKS5
// CONNECT against a fake listener for domain and IPv4 destinations,
// and a failure reply.
func TestSocks5ConnectHandshake(t *testing.T) {
	serve := func(t *testing.T, replyCode byte) (addr string, reqCh chan []byte) {
		t.Helper()
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { ln.Close() })
		reqCh = make(chan []byte, 1)
		go func() {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
			greeting := make([]byte, 3)
			if _, err := io.ReadFull(conn, greeting); err != nil {
				return
			}
			_, _ = conn.Write([]byte{0x05, 0x00})
			head := make([]byte, 4)
			if _, err := io.ReadFull(conn, head); err != nil {
				return
			}
			rest := make([]byte, 0, 32)
			switch head[3] {
			case 0x01:
				rest = make([]byte, 4+2)
			case 0x03:
				l := make([]byte, 1)
				if _, err := io.ReadFull(conn, l); err != nil {
					return
				}
				rest = append([]byte{l[0]}, make([]byte, int(l[0])+2)...)
				if _, err := io.ReadFull(conn, rest[1:]); err != nil {
					return
				}
				reqCh <- append(head, rest...)
				_, _ = conn.Write([]byte{0x05, replyCode, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
				return
			}
			if _, err := io.ReadFull(conn, rest); err != nil {
				return
			}
			reqCh <- append(head, rest...)
			_, _ = conn.Write([]byte{0x05, replyCode, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		}()
		return ln.Addr().String(), reqCh
	}

	// Domain destination.
	addr, reqCh := serve(t, 0x00)
	conn, err := dialSOCKS5(context.Background(), addr,
		xnet.TCPDestination(xnet.DomainAddress("example.com"), xnet.Port(443)))
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	req := <-reqCh
	want := append([]byte{0x05, 0x01, 0x00, 0x03, 11}, []byte("example.com")...)
	want = append(want, 0x01, 0xbb)
	if string(req) != string(want) {
		t.Fatalf("domain CONNECT = %v, want %v", req, want)
	}

	// IPv4 destination.
	addr, reqCh = serve(t, 0x00)
	conn, err = dialSOCKS5(context.Background(), addr,
		xnet.TCPDestination(xnet.ParseAddress("203.0.113.7"), xnet.Port(80)))
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	req = <-reqCh
	want = []byte{0x05, 0x01, 0x00, 0x01, 203, 0, 113, 7, 0, 80}
	if string(req) != string(want) {
		t.Fatalf("ipv4 CONNECT = %v, want %v", req, want)
	}

	// Failure reply must surface as an error.
	addr, _ = serve(t, 0x05)
	if _, err := dialSOCKS5(context.Background(), addr,
		xnet.TCPDestination(xnet.DomainAddress("example.com"), xnet.Port(443))); err == nil {
		t.Fatal("expected an error for SOCKS5 reply code 5, got nil")
	}
}
