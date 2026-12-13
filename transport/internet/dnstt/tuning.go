package dnstt

import (
	"strconv"
	"strings"
	"sync"
)

// v7-fix19: optional per-entry tuning, carried after the record type
// as "<type>;key=value;key=value" (for example "1ft2;edns=1400;nodelay=0").
// Unknown keys and unparsable values are ignored, so an entry without
// tuning behaves exactly like fix18. The values are process-wide: the
// last Dialer created wins (normally only one entry is active).
//
//	edns      advertised EDNS UDP payload size (512..4096, default 1232).
//	          A server started with -mtu N rejects (FORMERR) a client
//	          advertising less than N.
//	nodelay   KCP nodelay mode, 0 or 1 (default 1). 1 = min RTO 30 ms,
//	          0 = min RTO 100 ms.
//	interval  KCP update interval in ms (5..100, default 10).
//	resend    KCP fast retransmit after N duplicate ACKs (0..10, default 2).
//	maxpolls  max polls sent after one response (1..16, default 4; capped
//	          at 2 when several resolvers are fanned out).
//	queue     packet queue size (1024..65536, default 16384). The KCP
//	          window is limited to half of it.
//	sessions  parallel DNSTT sessions for non-SSH outbounds (1..8,
//	          default 4).
//	mtu       one knob for both directions: download = advertised
//	          EDNS size (like edns, 512..4096), upload = KCP segment
//	          MTU, capped at what the tunnel domain's DNS name can
//	          carry (~130 bytes; a bigger value cannot fit a query
//	          name, so it is clamped there, never breaks upload).
//	          mtu=1400 is the usual setting. An explicit edns key
//	          after mtu overrides the download side only.
//	acknodelay
//	          1 = ACK every incoming KCP packet immediately instead
//	          of waiting for the next flush (default 1, v7-fix21);
//	          0 = fix20 behaviour. ACKs compete with upload data
//	          for query slots, so immediate ACKs clock the peer's
//	          window sooner at the cost of more, smaller queries.
type Tuning struct {
	EDNS       int
	NoDelay    int
	Interval   int
	Resend     int
	MaxPolls   int
	Queue      int
	Sessions   int // 0 = caller's default
	ACKNoDelay int
	MTU        int // 0 = computed from domain (fix36 behaviour)
}

// DefaultTuning is the fix18 behaviour plus acknodelay=1 (fix21).
func DefaultTuning() Tuning {
	return Tuning{
		EDNS:       ednsUDPPayloadSize,
		NoDelay:    1,
		Interval:   10,
		Resend:     2,
		MaxPolls:   maxPollsSingle,
		Queue:      QueueSize,
		ACKNoDelay: 1,
	}
}

func clampInt(n, lo, hi int) int {
	if n < lo {
		return lo
	}
	if n > hi {
		return hi
	}
	return n
}

// SplitTuning separates the record type from its optional tuning.
func SplitTuning(s string) (string, Tuning) {
	t := DefaultTuning()
	parts := strings.Split(s, ";")
	base := strings.TrimSpace(parts[0])
	for _, kv := range parts[1:] {
		k, v, ok := strings.Cut(strings.TrimSpace(kv), "=")
		if !ok {
			continue
		}
		n, err := strconv.Atoi(strings.TrimSpace(v))
		if err != nil {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "edns":
			t.EDNS = clampInt(n, 512, 4096)
		case "nodelay":
			if n == 0 || n == 1 {
				t.NoDelay = n
			}
		case "interval":
			t.Interval = clampInt(n, 5, 100)
		case "resend":
			t.Resend = clampInt(n, 0, 10)
		case "maxpolls":
			t.MaxPolls = clampInt(n, 1, 16)
		case "queue":
			t.Queue = clampInt(n, 1024, 65536)
		case "sessions":
			t.Sessions = clampInt(n, 1, MaxSessions)
		case "mtu":
			t.MTU = clampInt(n, 80, 4096)
			t.EDNS = clampInt(n, 512, 4096)
		case "acknodelay":
			if n == 0 || n == 1 {
				t.ACKNoDelay = n
			}
		}
	}
	return base, t
}

var (
	tuneMu   sync.RWMutex
	curTuned = DefaultTuning()
)

// ApplyTuning makes t the active tuning.
func ApplyTuning(t Tuning) {
	tuneMu.Lock()
	curTuned = t
	tuneMu.Unlock()
}

func currentTuning() Tuning {
	tuneMu.RLock()
	defer tuneMu.RUnlock()
	return curTuned
}

// queueSize is the packet queue capacity in effect.
func queueSize() int { return currentTuning().Queue }
