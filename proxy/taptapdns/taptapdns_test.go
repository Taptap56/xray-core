package taptapdns

import (
	"context"
	"strings"
	"testing"

	tdclient "github.com/xtls/xray-core/proxy/taptapdns/internal/client"
)

// TestNewClientRejectsBadSettings proves the handler validates its
// settings before any network I/O or feature lookup. (A valid
// config still needs a policy.Manager feature to construct, which
// only a full core provides.)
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
		Domain: "mdns.example.com", Key: "k", Method: 2, RecordType: 1,
	}); err == nil {
		t.Fatal("expected an error for record_type 1, got nil")
	}
	if _, err := NewClient(context.Background(), &Config{
		Domain: "mdns.example.com", Key: "k", Method: 2,
		Resolvers: []string{"not-an-ip"},
	}); err == nil {
		t.Fatal("expected an error for an invalid resolver, got nil")
	}
}

// TestBuildClientConfigDefaults checks the in-process mapping:
// engine defaults spelled out, MethodSet always true (method 0 is
// really NONE), record type defaulting to 65 (1FT2), default
// resolver quartet, no Protect (app bypasses its own TUN).
func TestBuildClientConfigDefaults(t *testing.T) {
	cfg, err := buildClientConfig(&Config{Domain: "mdns.example.com", Key: "k", Method: 2})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Domain != "mdns.example.com" || cfg.Method != 2 || !cfg.MethodSet {
		t.Fatalf("unexpected identity mapping: %+v", cfg)
	}
	if cfg.RecordType != 65 {
		t.Fatalf("record type must default to 65 (1FT2), got %d", cfg.RecordType)
	}
	wantResolvers := []string{"1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4"}
	if len(cfg.Resolvers) != len(wantResolvers) {
		t.Fatalf("unexpected default resolvers %v", cfg.Resolvers)
	}
	for i, want := range wantResolvers {
		if cfg.Resolvers[i] != want {
			t.Fatalf("default resolver %d = %q, want %q", i, cfg.Resolvers[i], want)
		}
	}
	// fix33: fix30 basis — sync workers 256, sticky, async off,
	// hold 10, window 512, FEC off.
	if cfg.Workers != 256 || cfg.FECData != 10 || cfg.FECParity != 0 || !cfg.FECSet ||
		cfg.Window != 512 || cfg.KCPInterval != 10 || cfg.KCPResend != 2 ||
		cfg.DownMTU != 905 || cfg.ReorderHoldMs != 10 || cfg.ReorderMaxPending != 4096 ||
		cfg.ResolverMode != tdclient.ResolverSticky || !cfg.BlockQUIC ||
		cfg.Async || cfg.Sockets != 4 || cfg.PollMult != 3 || cfg.Burst != 256 ||
		cfg.Dup != 1 || cfg.EDNSSize != 1232 {
		t.Fatalf("unexpected engine defaults: %s", tuningSummary(cfg))
	}
	if cfg.Protect != nil {
		t.Fatal("Protect must stay nil (app bypasses TUN)")
	}
	if !strings.Contains(tuningSummary(cfg), "workers=256 fec=10:0") {
		t.Fatalf("summary = %q", tuningSummary(cfg))
	}

	// Method 0 stays NONE, record types pass through.
	cfg, err = buildClientConfig(&Config{Domain: "mdns.example.com", Key: "k", Method: 0, RecordType: 64})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Method != 0 || !cfg.MethodSet || cfg.RecordType != 64 {
		t.Fatalf("method/record mapping = %d/%v/%d", cfg.Method, cfg.MethodSet, cfg.RecordType)
	}
}

// TestTuningAllKeys: every documented key lands on its field.
func TestTuningAllKeys(t *testing.T) {
	cfg, err := buildClientConfig(&Config{
		Domain: "mdns.example.com", Key: "k", Method: 2,
		Tuning: "workers=48;fecdata=20;fecparity=4;window=512;interval=5;" +
			"resend=0;downmtu=1000;upmtu=110;hold=25;balanced=0;blockquic=0;" +
			"async=0;sockets=8;pollmult=4;burst=512;dupq=2;edns=1400;nodelay=0;polls=64;pending=8192",
	})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Workers != 48 || cfg.FECData != 20 || cfg.FECParity != 4 ||
		cfg.Window != 512 || cfg.KCPInterval != 5 || cfg.KCPResend != 0 ||
		cfg.DownMTU != 1000 || cfg.UpMTU != 110 || cfg.ReorderHoldMs != 25 ||
		cfg.ResolverMode != tdclient.ResolverSticky || cfg.BlockQUIC ||
		cfg.Async || cfg.Sockets != 8 || cfg.PollMult != 4 || cfg.Burst != 512 ||
		cfg.Dup != 2 || cfg.EDNSSize != 1400 || cfg.KCPNoDelay != 0 ||
		cfg.MaxPolls != 64 || cfg.ReorderMaxPending != 8192 {
		t.Fatalf("all-keys = %s", tuningSummary(cfg))
	}
}

// TestTuningClampsAndIgnoresGarbage: out-of-range values clamp,
// unknown keys / unparsable values / stray separators are ignored,
// and the config still builds.
func TestTuningClampsAndIgnoresGarbage(t *testing.T) {
	cfg, err := buildClientConfig(&Config{
		Domain: "mdns.example.com", Key: "k", Method: 2,
		Tuning: "workers=999;fecdata=0;fecparity=999;window=1;interval=0;" +
			"resend=99;downmtu=99999;upmtu=1;hold=999;balanced=7;blockquic=7;" +
			"unknown=3;workers=abc;;=5;window;=; hold = 30 ",
	})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Workers != 999 { // workers=abc ignored, earlier value stands
		t.Fatalf("workers = %d, want 999 (garbage ignored)", cfg.Workers)
	}
	if cfg.FECData != 1 || cfg.FECParity != 64 || cfg.Window != 16 ||
		cfg.KCPInterval != 1 || cfg.KCPResend != 10 || cfg.DownMTU != 1400 ||
		cfg.UpMTU != 50 || cfg.ResolverMode != tdclient.ResolverBalanced ||
		!cfg.BlockQUIC {
		t.Fatalf("clamped = %s", tuningSummary(cfg))
	}
	// Last valid hold wins, whitespace tolerated.
	if cfg.ReorderHoldMs != 30 {
		t.Fatalf("hold = %d, want 30", cfg.ReorderHoldMs)
	}
}

// TestTuningOldMasterDnsString: a leftover MasterDnsVPN tuning
// string from a migrated entry must not error; its keys are
// unknown here and ignored (except "workers", which is a real
// TaptapDNS key and applies at its literal value).
func TestTuningOldMasterDnsString(t *testing.T) {
	cfg, err := buildClientConfig(&Config{
		Domain: "mdns.example.com", Key: "k", Method: 2,
		Tuning: "batch=1;dup=1;setupdup=2;maxdown=1200;mindown=100;maxup=150;" +
			"ping=0.05;nackdelay=0.03;nackrep=0.4;strategy=9;microburst=0",
	})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Workers != 256 || cfg.FECData != 10 || cfg.FECParity != 0 ||
		cfg.Window != 512 || cfg.DownMTU != 905 || !cfg.BlockQUIC {
		t.Fatalf("old tuning leaked into config: %s", tuningSummary(cfg))
	}
}
