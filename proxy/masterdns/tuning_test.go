package masterdns

import (
	"strings"
	"testing"
)

func buildWithTuning(t *testing.T, tuning string) (cfg struct {
	Batch, Dup, SetupDup, MaxDown, MinDown, MaxUp, Workers int
	Ping, RTO, NackDelay, NackRep                          float64
	NackGap, Strategy                                      int
	MicroBurst                                             bool
	Summary                                                string
}) {
	t.Helper()
	c, err := buildClientConfig(&Config{
		Domain: "mdns.example.com", Key: "k", Method: 2, Tuning: tuning,
	})
	if err != nil {
		t.Fatalf("buildClientConfig(tuning=%q): %v", tuning, err)
	}
	cfg.Batch = c.MaxPacketsPerBatch
	cfg.Dup = c.PacketDuplicationCount
	cfg.SetupDup = c.SetupPacketDuplicationCount
	cfg.MaxDown = c.MaxDownloadMTU
	cfg.MinDown = c.MinDownloadMTU
	cfg.MaxUp = c.MaxUploadMTU
	cfg.Workers = c.RX_TX_Workers
	cfg.Ping = c.PingAggressiveIntervalSeconds
	cfg.RTO = c.ARQInitialRTOSeconds
	cfg.NackDelay = c.ARQDataNackInitialDelaySeconds
	cfg.NackRep = c.ARQDataNackRepeatSeconds
	cfg.NackGap = c.ARQDataNackMaxGap
	cfg.Strategy = c.ResolverBalancingStrategy
	cfg.MicroBurst = c.MicroBurstTestEnabled
	cfg.Summary = tuningSummary(c)
	return cfg
}

// TestTuningEmptyIsFix25Defaults: no tuning string keeps the
// fix25 download defaults (and the untouched upstream values).
func TestTuningEmptyIsFix25Defaults(t *testing.T) {
	cfg := buildWithTuning(t, "")
	if cfg.Batch != 1 || cfg.Dup != 1 || cfg.SetupDup != 2 || cfg.MaxDown != 1200 {
		t.Fatalf("defaults = %+v", cfg)
	}
	if cfg.MinDown != 100 || cfg.MaxUp != 150 || cfg.Workers != 4 ||
		cfg.Ping != 0.1 || cfg.NackGap != 16 || cfg.RTO != 1.0 ||
		cfg.Strategy != 9 || cfg.MicroBurst {
		t.Fatalf("untouched defaults changed: %+v", cfg)
	}
	if cfg.NackDelay != 0.03 || cfg.NackRep != 0.4 {
		t.Fatalf("nack defaults = %v/%v, want fix26 0.03/0.4", cfg.NackDelay, cfg.NackRep)
	}
	if !strings.Contains(cfg.Summary, "nackdelay=0.03 nackrep=0.4") {
		t.Fatalf("summary = %q", cfg.Summary)
	}
	if !strings.Contains(cfg.Summary, "batch=1 dup=1 setupdup=2 maxdown=1200") {
		t.Fatalf("summary = %q", cfg.Summary)
	}
}

// TestTuningAllKeys: every documented key lands on its field.
func TestTuningAllKeys(t *testing.T) {
	cfg := buildWithTuning(t,
		"batch=2;dup=2;setupdup=3;maxdown=900;mindown=200;maxup=120;"+
			"workers=6;ping=0.25;nackgap=32;nackdelay=0.05;nackrep=0.8;rto=0.5;strategy=0;microburst=1")
	if cfg.Batch != 2 || cfg.Dup != 2 || cfg.SetupDup != 3 ||
		cfg.MaxDown != 900 || cfg.MinDown != 200 || cfg.MaxUp != 120 ||
		cfg.Workers != 6 || cfg.Ping != 0.25 || cfg.NackGap != 32 ||
		cfg.NackDelay != 0.05 || cfg.NackRep != 0.8 || cfg.RTO != 0.5 || cfg.Strategy != 0 || !cfg.MicroBurst {
		t.Fatalf("all-keys = %+v", cfg)
	}
}

// TestTuningClampsAndIgnoresGarbage: out-of-range values clamp,
// unknown keys / unparsable values / stray separators are
// ignored, and the tunnel config still builds.
func TestTuningClampsAndIgnoresGarbage(t *testing.T) {
	cfg := buildWithTuning(t,
		"batch=99;dup=0;setupdup=99;maxdown=99999;mindown=1;maxup=999;"+
			"workers=1;ping=5;nackgap=-3;nackdelay=5;nackrep=0.01;rto=0.01;strategy=42;microburst=7;"+
			"unknown=3;batch=abc;;=5;dup;=; ping = 0.2 ")
	if cfg.Batch != 8 { // batch=abc ignored, earlier clamp stands
		t.Fatalf("batch = %d, want 8 (clamped, garbage ignored)", cfg.Batch)
	}
	if cfg.Dup != 1 || cfg.SetupDup != 6 || cfg.MaxDown != 1200 ||
		cfg.MinDown != 40 || cfg.MaxUp != 150 || cfg.Workers != 2 ||
		cfg.NackGap != 0 || cfg.NackDelay != 1.0 || cfg.NackRep != 0.05 || cfg.RTO != 0.1 || cfg.Strategy != 9 ||
		!cfg.MicroBurst {
		t.Fatalf("clamped = %+v", cfg)
	}
	// Last valid ping wins, whitespace tolerated.
	if cfg.Ping != 0.2 {
		t.Fatalf("ping = %v, want 0.2", cfg.Ping)
	}
}

// TestTuningMinDownAboveMaxDown: an inconsistent pair is
// reconciled instead of failing finalize.
func TestTuningMinDownAboveMaxDown(t *testing.T) {
	cfg := buildWithTuning(t, "mindown=400;maxdown=300")
	if cfg.MaxDown != 300 || cfg.MinDown != 300 {
		t.Fatalf("mindown/maxdown = %d/%d, want 300/300", cfg.MinDown, cfg.MaxDown)
	}
}

// TestTuningSetupDupRaisedToDup: finalize raises setupdup to at
// least dup; the summary must show the effective value.
func TestTuningSetupDupRaisedToDup(t *testing.T) {
	cfg := buildWithTuning(t, "dup=5;setupdup=1")
	if cfg.SetupDup != 5 {
		t.Fatalf("setupdup = %d, want 5 (finalize floor = dup)", cfg.SetupDup)
	}
	if !strings.Contains(cfg.Summary, "setupdup=5") {
		t.Fatalf("summary = %q", cfg.Summary)
	}
}
