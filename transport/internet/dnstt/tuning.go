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
//	edns      advertised EDNS UDP payload size (512..4096, default 1232):
//	          the size of the TH/TS answer container. A server started
//	          with -mtu N rejects (FORMERR) a client advertising less
//	          than N. Separate from mtu; neither overrides the other.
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
//	mtu       KCP segment MTU (80..4096), the packet size carried
//	          inside the DNS answers/queries. Separate from edns
//	          (the answer container size): edns=1400;mtu=1400 sets
//	          both, in any order, neither overrides the other.
//	          Upload segments are capped at what the tunnel domain's
//	          DNS name can carry (~130 bytes; a bigger value cannot
//	          fit a query name, so it is clamped there, never breaks
//	          upload). Absent = computed from the domain (fix36).
//	acknodelay
//	          1 = ACK every incoming KCP packet immediately instead
//	          of waiting for the next flush (default 1, v7-fix21);
//	          0 = fix20 behaviour. ACKs compete with upload data
//	          for query slots, so immediate ACKs clock the peer's
//	          window sooner at the cost of more, smaller queries.
//
// Tomato Tunnel tricks (dudul19/luci-app-tomato-tunnel, fix36-tomato).
// All default to the old behaviour; each is opt-in per entry:
//
//	sockets   UDP sockets per session (1..8, default 1). Queries of
//	          one session spread round-robin over that many source
//	          ports, so a carrier limiting each UDP flow sees
//	          several flows. The server tells clients apart by the
//	          ClientID in the query name, not the source port.
//	          UDP resolver only; DoH/DoT ignore it.
//	earlyretrans
//	          KCP early retransmit, 0 or 1 (default 1 = stock).
//	          0 stops resending a segment merely because a later
//	          one was ACKed first — with sockets>1 answers reorder
//	          and those resends are wasted. Pair with sockets.
//	inflight  adaptive in-flight query limiter, Tomato style.
//	          0/absent = off (old behaviour). 1 = on with max cap
//	          512; any other value is the max cap (32..2048). The
//	          cap starts at 64, grows while answers come back and
//	          shrinks x0.85 when >5% of a window's queries go
//	          unanswered, so a resolver dropping queries makes
//	          the client brake instead of flooding harder.
//	          fix37: answers are matched to queries by DNS ID
//	          (duplicates from fanned-out resolvers and late
//	          answers no longer distort the count) and the
//	          expiry follows the measured RTT, 1.6 s at least.
//	pollactive
//	          fix37: cap, in ms (200..10000), of the idle poll
//	          back-off while the session has carried traffic in
//	          the last 30 s; 0/absent = off (old behaviour: the
//	          back-off doubles from 0.5 s up to 10 s). Live video
//	          fetches data the server only has after a wait (a
//	          blocking playlist reload, a segment still being
//	          produced) and that data waits for the next poll, so
//	          with a long back-off it arrives seconds late and
//	          the player spins. 1000 keeps a poll almost always
//	          waiting at the server; after 30 s idle the long
//	          back-off returns, so an idle tunnel stays quiet.
//	sockbuf   UDP socket read buffer in KiB (64..16384, default 0
//	          = system default). Write buffer is a quarter of it.
//	          Tomato uses 4096 read / 1024 write: bursts of answers
//	          are not dropped by the kernel before being read.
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
	// Tomato tricks; defaults = old behaviour.
	Sockets      int // 1 = single UDP socket per session
	EarlyRetrans int // 1 = stock early retransmit on
	Inflight     int // 0 = limiter off; else max in-flight cap
	SockBuf      int // KiB read buffer; 0 = system default
	PollActive   int // ms cap of the poll back-off while active; 0 = off
}

// DefaultTuning is the fix18 behaviour plus acknodelay=1 (fix21).
func DefaultTuning() Tuning {
	return Tuning{
		EDNS:         ednsUDPPayloadSize,
		NoDelay:      1,
		Interval:     10,
		Resend:       2,
		MaxPolls:     maxPollsSingle,
		Queue:        QueueSize,
		ACKNoDelay:   1,
		Sockets:      1,
		EarlyRetrans: 1,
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
			// Packet/segment size only. EDNS (answer container)
			// is the separate edns key; do not touch it here.
			t.MTU = clampInt(n, 80, 4096)
		case "acknodelay":
			if n == 0 || n == 1 {
				t.ACKNoDelay = n
			}
		case "sockets":
			t.Sockets = clampInt(n, 1, 8)
		case "earlyretrans":
			if n == 0 || n == 1 {
				t.EarlyRetrans = n
			}
		case "inflight":
			// 0 = off, 1 = on with Tomato's max cap 512,
			// anything else is the max cap itself.
			if n == 1 {
				t.Inflight = 512
			} else if n > 1 {
				t.Inflight = clampInt(n, 32, 2048)
			} else {
				t.Inflight = 0
			}
		case "pollactive":
			if n <= 0 {
				t.PollActive = 0
			} else {
				t.PollActive = clampInt(n, 200, 10000)
			}
		case "sockbuf":
			if n <= 0 {
				t.SockBuf = 0
			} else {
				t.SockBuf = clampInt(n, 64, 16384)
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
