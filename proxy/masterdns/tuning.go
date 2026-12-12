package masterdns

import (
	"fmt"
	"strconv"
	"strings"

	mdconfig "github.com/xtls/xray-core/proxy/masterdns/internal/config"
)

// Per-entry MasterDnsVPN client tuning (fix25): the outbound's
// "tuning" string is "key=value;key=value", e.g.
// "batch=1;dup=1;maxdown=1200". Empty means the fix25 download
// defaults set in buildClientConfig. Values are clamped to the
// ranges below; unknown keys and unparsable values are ignored,
// so a typo can never stop the tunnel from starting. The final
// config still passes through the vendored finalize step, which
// applies its own safety clamps on top (e.g. setupdup is raised
// to at least dup there).
//
// Keys (range -> client config field):
//
//	batch      1-8       MaxPacketsPerBatch (ACKs packed per query)
//	dup        1-5       PacketDuplicationCount
//	setupdup   1-6       SetupPacketDuplicationCount
//	maxdown    100-1200  MaxDownloadMTU
//	mindown    40-400    MinDownloadMTU
//	maxup      38-150    MaxUploadMTU
//	workers    2-8       RX_TX_Workers
//	ping       0.05-1.0  PingAggressiveIntervalSeconds (decimal ok)
//	nackgap    0-64      ARQDataNackMaxGap
//	nackdelay  0.01-1.0  ARQDataNackInitialDelaySeconds (decimal ok)
//	nackrep    0.05-2.0  ARQDataNackRepeatSeconds (decimal ok)
//	rto        0.1-2.0   ARQInitialRTOSeconds (decimal ok)
//	strategy   0-9       ResolverBalancingStrategy
//	microburst 0/1       MicroBurstTestEnabled
func applyTuning(cfg *mdconfig.ClientConfig, tuning string) {
	for _, part := range strings.Split(tuning, ";") {
		key, value, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok {
			continue
		}
		key = strings.ToLower(strings.TrimSpace(key))
		value = strings.TrimSpace(value)
		if key == "" || value == "" {
			continue
		}
		switch key {
		case "batch":
			setClampedInt(&cfg.MaxPacketsPerBatch, value, 1, 8)
		case "dup":
			setClampedInt(&cfg.PacketDuplicationCount, value, 1, 5)
		case "setupdup":
			setClampedInt(&cfg.SetupPacketDuplicationCount, value, 1, 6)
		case "maxdown":
			setClampedInt(&cfg.MaxDownloadMTU, value, 100, 1200)
		case "mindown":
			setClampedInt(&cfg.MinDownloadMTU, value, 40, 400)
		case "maxup":
			setClampedInt(&cfg.MaxUploadMTU, value, 38, 150)
		case "workers":
			setClampedInt(&cfg.RX_TX_Workers, value, 2, 8)
		case "ping":
			setClampedFloat(&cfg.PingAggressiveIntervalSeconds, value, 0.05, 1.0)
		case "nackgap":
			setClampedInt(&cfg.ARQDataNackMaxGap, value, 0, 64)
		case "nackdelay":
			setClampedFloat(&cfg.ARQDataNackInitialDelaySeconds, value, 0.01, 1.0)
		case "nackrep":
			setClampedFloat(&cfg.ARQDataNackRepeatSeconds, value, 0.05, 2.0)
		case "rto":
			setClampedFloat(&cfg.ARQInitialRTOSeconds, value, 0.1, 2.0)
		case "strategy":
			setClampedInt(&cfg.ResolverBalancingStrategy, value, 0, 9)
		case "microburst":
			var v int
			if setClampedInt(&v, value, 0, 1) {
				cfg.MicroBurstTestEnabled = v == 1
			}
		}
	}
	// finalize rejects MinDownloadMTU > MaxDownloadMTU; keep the
	// pair consistent instead of failing the whole outbound when
	// e.g. only mindown=400 is set against a small maxdown.
	if cfg.MinDownloadMTU > cfg.MaxDownloadMTU {
		cfg.MinDownloadMTU = cfg.MaxDownloadMTU
	}
	if cfg.MinUploadMTU > cfg.MaxUploadMTU {
		cfg.MinUploadMTU = cfg.MaxUploadMTU
	}
}

// setClampedInt parses value as an int and stores it clamped to
// [lo, hi]. It reports whether the value parsed at all; an
// unparsable value leaves dst untouched.
func setClampedInt(dst *int, value string, lo, hi int) bool {
	v, err := strconv.Atoi(value)
	if err != nil {
		return false
	}
	if v < lo {
		v = lo
	}
	if v > hi {
		v = hi
	}
	*dst = v
	return true
}

// setClampedFloat is setClampedInt for decimal values (ping/rto).
func setClampedFloat(dst *float64, value string, lo, hi float64) bool {
	v, err := strconv.ParseFloat(value, 64)
	if err != nil {
		return false
	}
	if v < lo {
		v = lo
	}
	if v > hi {
		v = hi
	}
	*dst = v
	return true
}

// tuningSummary renders the effective (post-finalize) tuning
// values for the start log. It never includes the key.
func tuningSummary(cfg mdconfig.ClientConfig) string {
	microburst := 0
	if cfg.MicroBurstTestEnabled {
		microburst = 1
	}
	return fmt.Sprintf(
		"batch=%d dup=%d setupdup=%d maxdown=%d mindown=%d maxup=%d workers=%d ping=%g nackgap=%d nackdelay=%g nackrep=%g rto=%g strategy=%d microburst=%d record=%d",
		cfg.MaxPacketsPerBatch,
		cfg.PacketDuplicationCount,
		cfg.SetupPacketDuplicationCount,
		cfg.MaxDownloadMTU,
		cfg.MinDownloadMTU,
		cfg.MaxUploadMTU,
		cfg.RX_TX_Workers,
		cfg.PingAggressiveIntervalSeconds,
		cfg.ARQDataNackMaxGap,
		cfg.ARQDataNackInitialDelaySeconds,
		cfg.ARQDataNackRepeatSeconds,
		cfg.ARQInitialRTOSeconds,
		cfg.ResolverBalancingStrategy,
		microburst,
		cfg.RecordType,
	)
}
