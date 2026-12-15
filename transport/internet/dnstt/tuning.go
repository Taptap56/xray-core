package dnstt

import (
	"strconv"
	"strings"
	"sync"
	"time"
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
//	acknodelay
//	          1 = ACK every incoming KCP packet immediately instead
//	          of waiting for the next flush (default 1, v7-fix21);
//	          0 = fix20 behaviour. ACKs compete with upload data
//	          for query slots, so immediate ACKs clock the peer's
//	          window sooner at the cost of more, smaller queries.
//	lanes     (r4, Hysteria2-under-DNSTT only) parallel DNSTT sessions
//	          that carry ONE QUIC connection's datagrams (1..4, 0/1 =
//	          single framed stream like r3). The entry's KCP window is
//	          the TOTAL budget, split per lane. Ignored by TCP outbounds.
//	qms       (r4, Hysteria2-under-DNSTT only) sojourn target in ms of
//	          the datagram queue in front of each framed stream
//	          (20..1000, 0 = 100). A datagram that waited longer is
//	          dropped so QUIC sees loss instead of unbounded delay.
type Tuning struct {
	EDNS       int
	NoDelay    int
	Interval   int
	Resend     int
	MaxPolls   int
	Queue      int
	Sessions   int // 0 = caller's default
	ACKNoDelay int
	Lanes      int // r4: 0 = 1 lane (legacy single framed stream)
	QueueMS    int // r4: 0 = 100 ms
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
		case "acknodelay":
			if n == 0 || n == 1 {
				t.ACKNoDelay = n
			}
		case "lanes":
			t.Lanes = clampInt(n, 1, MaxLanes)
		case "qms":
			t.QueueMS = clampInt(n, 20, 1000)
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

// MaxLanes bounds the parallel framed-stream lanes of one QUIC connection.
const MaxLanes = 4

// CurrentTuning returns the active tuning (read-only copy) for callers
// outside this package (proxy/dnstt UDP framing).
func CurrentTuning() Tuning { return currentTuning() }

// LaneCount is the number of UDP-framing lanes in effect (>= 1).
func (t Tuning) LaneCount() int {
	if t.Lanes < 1 {
		return 1
	}
	return t.Lanes
}

// QueueTarget is the datagram sojourn target in effect.
func (t Tuning) QueueTarget() time.Duration {
	if t.QueueMS <= 0 {
		return 100 * time.Millisecond
	}
	return time.Duration(t.QueueMS) * time.Millisecond
}

// queueSize is the packet queue capacity in effect.
func queueSize() int { return currentTuning().Queue }
