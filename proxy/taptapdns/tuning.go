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
//	workers    1-4096   Workers (parallel synchronous query
//	                    workers, default 256; async: max in flight)
//	fecdata    1-128    FECData (proposal; server decides)
//	fecparity  0-64     FECParity (0 = no FEC)
//	window     16-8192  Window (KCP window proposal, negotiated in
//	                    hello; server caps, default 512)
//	interval   1-100    KCPInterval (ms)
//	resend     0-10     KCPResend (0 disables fast retransmit)
//	nodelay    0/1      KCPNoDelay (default 1)
//	downmtu    100-1400 DownMTU (requested; server caps honestly)
//	upmtu      50-500   UpMTU (cap only; larger than the query-name
//	                    budget is ignored by the engine)
//	hold       0-200    ReorderHoldMs (resequencer gap, ms; default 10, 0 = dedup only)
//	pending    16-65536 ReorderMaxPending (resequencer cap, default 4096)
//	polls      0-4096   MaxPolls (inflight polls, 0 = workers)
//	balanced   0/1      ResolverMode (0 sticky, 1 balanced, default 0)
//	blockquic  0/1      BlockQUIC (drop UDP/443, default 1)
//	async      0/1      Async token-clock pipeline (default 0 = fix30 workers; 1 = fix31 experiment)
//	sockets    1-16     Sockets (async-only UDP sockets, default 4)
//	pollmult   1-8      PollMult (async-only poll tokens per data response, default 3)
//	burst      16-4096  Burst (async-only poll-token bucket cap, default 256)
//	dupq       1-3      Dup (send each query to N resolvers, default 1)
//	edns       512-4096 EDNSSize (advertised EDNS UDP size, default 1232)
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
			setClampedInt(&cfg.Workers, value, 1, 4096)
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
			if setClampedInt(&cfg.ReorderHoldMs, value, 0, 200) {
				cfg.ReorderHoldSet = true
			}
		case "pending":
			setClampedInt(&cfg.ReorderMaxPending, value, 16, 65536)
		case "polls":
			setClampedInt(&cfg.MaxPolls, value, 0, 4096)
		case "balanced":
			var v int
			if setClampedInt(&v, value, 0, 1) {
				cfg.ResolverModeSet = true
				if v == 1 {
					cfg.ResolverMode = tdclient.ResolverBalanced
				} else {
					cfg.ResolverMode = tdclient.ResolverSticky
				}
			}
		case "async":
			var v int
			if setClampedInt(&v, value, 0, 1) {
				cfg.Async = v == 1
				cfg.AsyncSet = true
			}
		case "sockets":
			setClampedInt(&cfg.Sockets, value, 1, 16)
		case "pollmult":
			setClampedInt(&cfg.PollMult, value, 1, 8)
		case "burst":
			setClampedInt(&cfg.Burst, value, 16, 4096)
		case "dupq":
			setClampedInt(&cfg.Dup, value, 1, 3)
		case "edns":
			var v int
			if setClampedInt(&v, value, 512, 4096) {
				cfg.EDNSSize = uint16(v)
			}
		case "nodelay":
			var v int
			if setClampedInt(&v, value, 0, 1) {
				cfg.KCPNoDelay = v
				cfg.KCPNoDelaySet = true
			}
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
	async := 0
	if cfg.Async {
		async = 1
	}
	return fmt.Sprintf(
		"workers=%d fec=%d:%d window=%d interval=%d resend=%d nodelay=%d downmtu=%d upmtu=%d hold=%d pending=%d polls=%d balanced=%d blockquic=%d async=%d sockets=%d pollmult=%d burst=%d dupq=%d edns=%d record=%d",
		cfg.Workers, cfg.FECData, cfg.FECParity, cfg.Window,
		cfg.KCPInterval, cfg.KCPResend, cfg.KCPNoDelay, cfg.DownMTU, cfg.UpMTU,
		cfg.ReorderHoldMs, cfg.ReorderMaxPending, cfg.MaxPolls, balanced, blockquic,
		async, cfg.Sockets, cfg.PollMult, cfg.Burst, cfg.Dup, cfg.EDNSSize, cfg.RecordType,
	)
}
