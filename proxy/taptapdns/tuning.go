package taptapdns

import (
	"fmt"
	"strconv"
	"strings"

	tdclient "github.com/xtls/xray-core/proxy/taptapdns/internal/client"
)

// Per-entry TaptapDNS client tuning: the outbound's "tuning" string
// is "key=value;key=value", e.g. "workers=256;fecparity=0;window=512".
// Empty means the engine defaults (see buildClientConfig). Values
// are clamped to the ranges below; unknown keys and unparsable
// values are ignored, so a typo — or a leftover MasterDnsVPN tuning
// string from a migrated entry (batch/dup/maxdown/ping/...) — can
// never stop the tunnel from starting. Note the one overlapping
// key: "workers" meant 2-8 RX/TX workers in MasterDnsVPN but means
// parallel DNS query workers here (default 256); a migrated
// "workers=6" would run, just slower than default.
//
// Keys (range -> client config field):
//
//	workers    1-512    Workers (parallel query workers, default 256)
//	fecdata    1-128    FECData (proposal; server decides)
//	fecparity  0-64     FECParity (0 = no FEC)
//	window     16-8192  Window (KCP window, packets)
//	interval   1-100    KCPInterval (ms)
//	resend     0-10     KCPResend (0 disables fast retransmit)
//	downmtu    100-1400 DownMTU (requested; server caps by EDNS)
//	edns       512-4096 EDNSSize (advertised UDP size, default 1232;
//	                    server fix30 caps responses at 1400)
//	acknodelay 0/1      ACKNoDelay (default 1, same as fix40)
//	nodelay    0/1      KCPNoDelay (default 1)
//	queue      256-65536 QueueSize up/down packet queue (default 16384)
//	upmtu      50-500   UpMTU (cap only; larger than the query-name
//	                    budget is ignored by the engine)
//	hold       1-200    ReorderHoldMs (response resequencer gap, ms)
//	pending    16-65536 ReorderMaxPending (resequencer cap, default 4096)
//	polls      0-512    MaxPolls (inflight polls while active, 0 = workers/2)
//	balanced   0/1      ResolverMode (0 sticky primary, 1 balanced)
//	blockquic  0/1      BlockQUIC (drop UDP/443, default 1)
func applyTuning(cfg *tdclient.Config, tuning string) {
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
		case "workers":
			setClampedInt(&cfg.Workers, value, 1, 512)
		case "fecdata":
			setClampedInt(&cfg.FECData, value, 1, 128)
		case "fecparity":
			setClampedInt(&cfg.FECParity, value, 0, 64)
		case "window":
			setClampedInt(&cfg.Window, value, 16, 8192)
		case "interval":
			setClampedInt(&cfg.KCPInterval, value, 1, 100)
		case "resend":
			var v int
			if setClampedInt(&v, value, 0, 10) {
				cfg.KCPResend = v
				cfg.KCPResendSet = true
			}
		case "downmtu":
			setClampedInt(&cfg.DownMTU, value, 100, 1400)
		case "upmtu":
			setClampedInt(&cfg.UpMTU, value, 50, 500)
		case "hold":
			setClampedInt(&cfg.ReorderHoldMs, value, 1, 200)
		case "pending":
			setClampedInt(&cfg.ReorderMaxPending, value, 16, 65536)
		case "polls":
			setClampedInt(&cfg.MaxPolls, value, 0, 512)
		case "balanced":
			var v int
			if setClampedInt(&v, value, 0, 1) {
				if v == 1 {
					cfg.ResolverMode = tdclient.ResolverBalanced
				} else {
					cfg.ResolverMode = tdclient.ResolverSticky
				}
			}
		case "edns":
			var v int
			if setClampedInt(&v, value, 512, 4096) {
				cfg.EDNSSize = uint16(v)
			}
		case "acknodelay":
			var v int
			if setClampedInt(&v, value, 0, 1) {
				cfg.ACKNoDelay = v == 1
				cfg.ACKNoDelaySet = true
			}
		case "nodelay":
			var v int
			if setClampedInt(&v, value, 0, 1) {
				cfg.KCPNoDelay = v
				cfg.KCPNoDelaySet = true
			}
		case "queue":
			setClampedInt(&cfg.QueueSize, value, 256, 65536)
		case "blockquic":
			var v int
			if setClampedInt(&v, value, 0, 1) {
				cfg.BlockQUIC = v == 1
				cfg.BlockQUICSet = true
			}
		}
	}
	// Reed-Solomon shard count must stay within a byte; the server
	// has the final say, but never propose an unencodable pair.
	if cfg.FECData+cfg.FECParity > 255 {
		cfg.FECParity = 255 - cfg.FECData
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

// tuningSummary renders the effective tuning values for the start
// log. It never includes the key.
func tuningSummary(cfg tdclient.Config) string {
	balanced := 0
	if cfg.ResolverMode == tdclient.ResolverBalanced {
		balanced = 1
	}
	blockquic := 0
	if cfg.BlockQUIC {
		blockquic = 1
	}
	acknodelay := 0
	if cfg.ACKNoDelay {
		acknodelay = 1
	}
	return fmt.Sprintf(
		"workers=%d fec=%d:%d window=%d interval=%d resend=%d downmtu=%d upmtu=%d hold=%d pending=%d polls=%d balanced=%d blockquic=%d edns=%d acknodelay=%d nodelay=%d queue=%d record=%d",
		cfg.Workers, cfg.FECData, cfg.FECParity, cfg.Window,
		cfg.KCPInterval, cfg.KCPResend, cfg.DownMTU, cfg.UpMTU,
		cfg.ReorderHoldMs, cfg.ReorderMaxPending, cfg.MaxPolls, balanced, blockquic, cfg.EDNSSize, acknodelay, cfg.KCPNoDelay, cfg.QueueSize, cfg.RecordType,
	)
}
