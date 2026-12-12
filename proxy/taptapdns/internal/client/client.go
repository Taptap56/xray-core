// Package client is the embeddable TaptapDNS client: a KCP+smux
// session carried over DNS queries to public resolvers, with a SOCKS5
// server at the far end (see package server).
//
// Typical use:
//
//	sess, err := client.Dial(ctx, client.Config{
//		Domain: "mdns.example.id", Key: "...", Method: crypto.MethodChaCha20,
//		Resolvers: []string{"1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4"},
//		RecordType: dnsx.TypeHTTPS,
//	})
//	conn, err := sess.DialContext(ctx, "tcp", "example.com:443")
//	// or: sess.ServeSOCKS(listener) for a local SOCKS5 proxy.
package client

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtaci/kcp-go/v5"
	"github.com/xtaci/smux"

	"github.com/xtls/xray-core/proxy/taptapdns/internal/crypto"
	"github.com/xtls/xray-core/proxy/taptapdns/internal/dnsx"
	"github.com/xtls/xray-core/proxy/taptapdns/internal/socks5"
	"github.com/xtls/xray-core/proxy/taptapdns/internal/wire"
)

// ResolverMode selects how queries are spread over resolvers.
type ResolverMode int

const (
	// ResolverSticky pins the session to the fastest resolver found at
	// hello time (avoids cross-resolver reordering into KCP), failing
	// over only when it stops answering.
	ResolverSticky ResolverMode = iota
	// ResolverBalanced round-robins queries over all healthy resolvers
	// for maximum aggregate qps, at some reorder cost.
	ResolverBalanced
)

type Config struct {
	Domain string // tunnel zone, e.g. "mdns.taptapapp.my.id"
	Key    string // shared symmetric key (same string as MasterDnsVPN)
	Method int    // crypto.Method* (default ChaCha20 when MethodSet false)

	// MethodSet distinguishes Method=0 (NONE) from unset. If false,
	// Method defaults to ChaCha20.
	MethodSet bool

	Resolvers    []string // default 1.1.1.1, 1.0.0.1, 8.8.8.8, 8.8.4.4
	ResolverMode ResolverMode
	// ResolverModeSet distinguishes sticky (0) from unset; unset
	// defaults to balanced (fix31: dedup makes cross-resolver
	// reorder safe, and one resolver caps aggregate qps).
	ResolverModeSet bool
	RecordType      uint16 // dnsx.TypeHTTPS (1FT2, default), TypeSVCB (1F), TypeTXT

	Workers int // async: max queries in flight / poll target (default 1024; sim: 256 starves pull, cycle >> RTT); legacy: parallel query workers

	// Async pipeline (fix31, default on): a few UDP sockets, a
	// fire-and-forget sendLoop and separate recvLoops. Query
	// generation is token-clocked like DNSTT: each data response
	// enqueues PollMult poll tokens (burst-capped), ACK/data
	// queries are sent immediately on top, and a lost query locks
	// nothing. Async=false keeps the fix30 synchronous worker
	// pool as a fallback (tuning async=0).
	Async    bool
	AsyncSet bool
	Sockets  int // UDP sockets for the async pipeline (default 4)
	PollMult int // poll tokens per data response (default 3)
	Burst    int // poll-token bucket cap (default 256)
	Dup      int // send each query to this many resolvers (default 1)

	// FEC proposal; the server's answer is authoritative (both KCP
	// ends must agree). Default 10 data : 0 parity (fix30: parity
	// measured slower even at 1% loss; KCP retransmit + resequencer
	// already cover the pull path). Set FECParity>0
	// (and FECSet) to propose no FEC. Overhead at 10:2 is 20% extra
	// packets (2 parity per 10 data) in each direction.
	FECData   int
	FECParity int
	FECSet    bool

	UpMTU   int // max KCP packet bytes client->server; 0 = fit query name
	DownMTU int // requested max KCP packet bytes server->client; 0 = 905

	Window            int // KCP window proposal, packets (default 512, fix32 Q3: above BDP at XL RTT; negotiated, server caps)
	KCPNoDelay        int
	KCPNoDelaySet     bool
	KCPInterval       int // KCP update interval ms (default 10)
	KCPResend         int // KCP fast-retransmit dup-ACK threshold (default 2; 0 disables fast retransmit)
	KCPResendSet      bool
	ACKNoDelay        bool // default true
	ACKNoDelaySet     bool
	ReorderHoldMs     int // response resequencer gap hold (default 0 = dedup only, fix31)
	ReorderHoldSet    bool
	ReorderMaxPending int           // resequencer pending cap before gap skip (default 4096)
	MaxPolls          int           // max inflight poll queries (0 = Workers; legacy default Workers/2)
	QueryTimeout      time.Duration // per-query response wait (default 2s)
	EDNSSize          uint16        // default 1232
	BlockQUIC         bool          // drop UDP/443 in SOCKS UDP relay (default true)
	BlockQUICSet      bool

	// Protect, if set, is called with each UDP socket's fd before use
	// (Android VpnService.protect when embedding in v2rayNG).
	Protect func(fd uintptr) error

	// DialPacketConn, if set, creates the UDP sockets instead of
	// net.ListenUDP. Embedding/test hook (virtual-network sims);
	// resolvers are still addressed as IP:port.
	DialPacketConn func() (net.PacketConn, error)

	Logger *log.Logger
}

func (c *Config) applyDefaults() error {
	c.Domain = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(c.Domain)), ".")
	if c.Domain == "" || c.Key == "" {
		return errors.New("taptapdns client: Domain and Key are required")
	}
	if !c.MethodSet && c.Method == 0 {
		c.Method = crypto.MethodChaCha20
	}
	if len(c.Resolvers) == 0 {
		c.Resolvers = []string{"1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4"}
	}
	for i, r := range c.Resolvers {
		if _, _, err := net.SplitHostPort(r); err != nil {
			c.Resolvers[i] = net.JoinHostPort(r, "53")
		}
	}
	if c.RecordType == 0 {
		c.RecordType = dnsx.TypeHTTPS
	}
	if c.Workers <= 0 {
		c.Workers = 1024
	}
	if !c.ResolverModeSet {
		c.ResolverMode = ResolverBalanced
	}
	if !c.AsyncSet {
		c.Async = true
	}
	if c.Sockets <= 0 {
		c.Sockets = 4
	}
	if c.PollMult <= 0 {
		c.PollMult = 3
	}
	if c.Burst <= 0 {
		c.Burst = 256
	}
	if c.Dup <= 0 {
		c.Dup = 1
	}
	if !c.FECSet && c.FECData == 0 && c.FECParity == 0 {
		c.FECData, c.FECParity = 10, 0
	}
	if c.DownMTU <= 0 {
		c.DownMTU = 905
	}
	if c.Window <= 0 {
		c.Window = 512
	}
	if !c.KCPNoDelaySet {
		c.KCPNoDelay = 1
	}
	if c.KCPInterval <= 0 {
		c.KCPInterval = 10
	}
	if !c.KCPResendSet && c.KCPResend == 0 {
		c.KCPResend = 2
	}
	if !c.ACKNoDelaySet {
		c.ACKNoDelay = true
	}
	if !c.ReorderHoldSet && c.ReorderHoldMs == 0 {
		// fix31 live retest: hold2 let resolver reorder spread
		// through as KCP dup-ACK/fast-retransmit waste; hold5
		// was best in sim (1220/97/836) and calmer live.
		c.ReorderHoldMs = 5
	}
	if c.ReorderHoldMs < 0 {
		c.ReorderHoldMs = 0
	}
	if c.ReorderMaxPending <= 0 {
		c.ReorderMaxPending = 4096
	}
	if c.QueryTimeout <= 0 {
		c.QueryTimeout = 2 * time.Second
	}
	if c.EDNSSize == 0 {
		c.EDNSSize = 1232
	}
	if !c.BlockQUICSet {
		c.BlockQUIC = true
	}
	return nil
}

// Stats is a point-in-time counter snapshot.
type Stats struct {
	QueriesSent     uint64
	Responses       uint64
	Pongs           uint64
	DataFramesUp    uint64
	DataFramesDn    uint64
	QueryTimeouts   uint64
	QueryErrors     uint64
	DupResponses    uint64
	Reordered       uint64
	DownBytes       uint64
	DownPackets     uint64
	UpBytes         uint64
	KCPRetrans      uint64
	KCPFastRetrans  uint64
	KCPEarlyRetrans uint64
	KCPLost         uint64
	KCPRepeat       uint64
	DroppedUp       uint64
	DroppedDown     uint64
	Restarts        uint64
	Inflight        int64
	Window          int
	PrimaryResolver string
	SessionID       uint16
	UpMTU           int
	DownMTU         int
	FECData         int
	FECParity       int
}

type resolverState struct {
	addr     string
	udpAddr  *net.UDPAddr
	errors   atomic.Int32 // consecutive
	downTill atomic.Int64 // unix nano
	rttEMA   atomic.Int64 // ns

	// fix31 live retest: per-resolver AIMD inflight limit. The
	// token clock alone floods a fast resolver (pong cycle at
	// RTT, bulk-hold 0) until it rate-limits, and a blackholing
	// resolver (Google from the VPS: hello never answers) eats
	// half the balanced queries. Limit starts modest, grows
	// slowly on success, halves on error/timeout; repeated
	// failure parks the resolver briefly.
	inflight  atomic.Int32
	limit     atomic.Int32
	successes atomic.Uint64
	lastCut   atomic.Int64 // unix nano of last AIMD cut (fix32 P4)
	lastOk    atomic.Int64 // unix nano of last success (EMA probe)
}

const (
	resolverLimitInit = 128
	resolverLimitMin  = 8
	resolverLimitMax  = 384
)

func (r *resolverState) healthy() bool {
	return time.Now().UnixNano() >= r.downTill.Load()
}

func (r *resolverState) ok(rtt time.Duration) {
	r.errors.Store(0)
	r.downTill.Store(0)
	r.lastOk.Store(time.Now().UnixNano())
	for {
		old := r.rttEMA.Load()
		next := int64(rtt)
		if old > 0 {
			next = old*3/4 + int64(rtt)/4
		}
		if r.rttEMA.CompareAndSwap(old, next) {
			break
		}
	}
}

func (r *resolverState) fail() {
	if r.errors.Add(1) >= 3 {
		r.downTill.Store(time.Now().Add(15 * time.Second).UnixNano())
		r.errors.Store(0)
	}
}

// aimdOK grows the inflight limit (about +1 per 4 successes;
// fix32 live VPS: +1/8 could not offset even once-per-RTT cuts
// under continuous resolver rcode shedding, limits floored).
func (r *resolverState) aimdOK() {
	r.errors.Store(0)
	r.downTill.Store(0)
	r.lastOk.Store(time.Now().UnixNano())
	if r.successes.Add(1)%4 == 0 {
		for {
			lim := r.limit.Load()
			if lim >= resolverLimitMax {
				return
			}
			if r.limit.CompareAndSwap(lim, lim+1) {
				return
			}
		}
	}
}

// aimdFail cuts the inflight limit: hard (halve) on an explicit
// rcode error (rate-limit shedding), soft (7/8) on a timeout
// expiry (ordinary loss must not collapse the limit at XL RTT,
// where BDP needs a large inflight). A resolver that keeps
// failing (blackhole) is parked so balanced mode stops feeding
// it, then probed again after the park expires.
func (r *resolverState) aimdFail(hard bool) {
	// fix32 P4: at most one cut (and one error count) per RTT.
	// A burst loss expiring 20 queries at once used to cut the
	// limit to ~7% and park the resolver; recovery (+1/8
	// successes) could not keep up, so resolvers parked in turn.
	interval := r.rttEMA.Load()
	if interval < int64(50*time.Millisecond) {
		interval = int64(120 * time.Millisecond)
	}
	if interval > int64(time.Second) {
		interval = int64(time.Second)
	}
	now := time.Now().UnixNano()
	for {
		last := r.lastCut.Load()
		if now-last < interval {
			return
		}
		if r.lastCut.CompareAndSwap(last, now) {
			break
		}
	}
	for {
		lim := r.limit.Load()
		// Gentle cuts (fix32): halving once per RTT still
		// collapsed limits to the floor within a second under
		// continuous rcode shedding on the live VPS path.
		next := max(16, lim*15/16)
		if hard {
			next = max(resolverLimitMin, lim*7/8)
		}
		if next == lim || r.limit.CompareAndSwap(lim, next) {
			break
		}
	}
	parkAfter := int32(32)
	if hard {
		parkAfter = 16
	}
	if r.errors.Add(1) >= parkAfter {
		r.downTill.Store(time.Now().Add(10 * time.Second).UnixNano())
		r.errors.Store(0)
	}
}

func (r *resolverState) hasSlot() bool {
	return r.healthy() && r.inflight.Load() < max(resolverLimitMin, r.limit.Load())
}

type outEntry struct {
	t time.Time
	r *resolverState
}

type generation struct {
	id       uint16
	nonce    uint32
	codec    *crypto.Codec
	upBudget int // max bundle payload bytes per query
	upMTU    int
	downMTU  int
	fecData  int
	fecPar   int

	upQueue   chan []byte
	downQueue chan []byte
	seq       atomic.Uint32
	reorderMu sync.Mutex
	dedup     wire.Dedup
	seqInit   bool
	nextSeq   uint16
	pending   map[uint16]wire.Frame
	gapSince  time.Time

	inflightPolls atomic.Int32
	lastActivity  atomic.Int64 // unix nano of last data frame either way

	// fix31 async pipeline state.
	window  int
	sockets []net.PacketConn
	tokens  chan struct{}
	sockRR  atomic.Uint32
	outMu   sync.Mutex
	outFIFO []outEntry // FIFO-matched to responses (approx RTT)
	outHead int

	lastResponse atomic.Int64 // unix nano, async stall detection
	creditGauge  atomic.Int32 // sendLoop poll credit, for stats log

	pconn   *packetConn
	kcp     *kcp.UDPSession
	smux    *smux.Session
	ctx     context.Context
	cancel  context.CancelFunc
	bye     chan struct{}
	byeOnce sync.Once
	wg      sync.WaitGroup
}

func (g *generation) signalBye() { g.byeOnce.Do(func() { close(g.bye) }) }

func (g *generation) active(window time.Duration) bool {
	return time.Since(time.Unix(0, g.lastActivity.Load())) < window
}

type Session struct {
	cfg       Config
	codec     *crypto.Codec
	resolvers []*resolverState
	primary   atomic.Int32
	rrCounter atomic.Uint32

	ctx    context.Context
	cancel context.CancelFunc
	gen    atomic.Pointer[generation]

	stats struct {
		queries, responses, pongs, dataUp, dataDn atomic.Uint64
		timeouts, qerrors, dups, dropUp, dropDn   atomic.Uint64
		reordered                                 atomic.Uint64
		downBytes, downPackets, upBytes           atomic.Uint64
		restarts                                  atomic.Uint64
	}
}

func (s *Session) logf(format string, args ...any) {
	if s.cfg.Logger != nil {
		s.cfg.Logger.Printf(format, args...)
	}
}

// Dial establishes a TaptapDNS session: hello race over resolvers,
// then KCP+smux over the query/response pull channel. The session
// auto-restarts (new session id, existing streams die) if the server
// forgets it, e.g. after a server restart.
func Dial(ctx context.Context, cfg Config) (*Session, error) {
	if err := cfg.applyDefaults(); err != nil {
		return nil, err
	}
	codec, err := crypto.NewCodec(cfg.Method, cfg.Key)
	if err != nil {
		return nil, err
	}
	s := &Session{cfg: cfg, codec: codec}
	for _, r := range cfg.Resolvers {
		rs := &resolverState{addr: r}
		rs.limit.Store(resolverLimitInit)
		if ua, err := net.ResolveUDPAddr("udp", r); err == nil {
			rs.udpAddr = ua
		}
		s.resolvers = append(s.resolvers, rs)
	}
	s.ctx, s.cancel = context.WithCancel(context.Background())
	gen, err := s.hello(ctx)
	if err != nil {
		s.cancel()
		return nil, err
	}
	s.install(gen)
	go s.monitor()
	return s, nil
}

func (s *Session) install(gen *generation) {
	s.gen.Store(gen)
	if s.cfg.Async {
		for _, sock := range gen.sockets {
			gen.wg.Add(1)
			go s.recvLoop(gen, sock)
		}
		gen.wg.Add(1)
		go s.sendLoop(gen)
		gen.wg.Add(1)
		go s.reorderFlusher(gen)
		// Seed the token clock so the first download ramps fast.
		gen.lastResponse.Store(time.Now().UnixNano())
		for i := 0; i < 16; i++ {
			gen.tokens <- struct{}{}
		}
	} else {
		dataJobs := make(chan queryJob, s.cfg.Workers*2)
		pollJobs := make(chan queryJob, s.cfg.Workers*2)
		gen.wg.Add(1)
		go s.dispatch(gen, dataJobs, pollJobs)
		gen.wg.Add(1)
		go s.reorderFlusher(gen)
		for i := 0; i < s.cfg.Workers; i++ {
			gen.wg.Add(1)
			go s.worker(gen, dataJobs, pollJobs)
		}
	}
	if s.cfg.Logger != nil {
		gen.wg.Add(1)
		go s.statsLoop(gen)
	}
	s.logf("taptapdns: session %d up via %s record=%s method=%s upMTU=%d downMTU=%d fec=%d:%d workers=%d window=%d async=%v balanced=%v",
		gen.id, s.resolvers[s.primary.Load()].addr, dnsx.RecordTypeName(s.cfg.RecordType),
		crypto.MethodName(s.cfg.Method), gen.upMTU, gen.downMTU, gen.fecData, gen.fecPar, s.cfg.Workers,
		gen.window, s.cfg.Async, s.cfg.ResolverMode == ResolverBalanced)
}

func (s *Session) monitor() {
	for {
		gen := s.gen.Load()
		select {
		case <-s.ctx.Done():
			return
		case <-gen.bye:
		}
		s.stats.restarts.Add(1)
		s.logf("taptapdns: server forgot session %d, restarting", gen.id)
		gen.cancel()
		if gen.smux != nil {
			gen.smux.Close()
		}
		if gen.kcp != nil {
			gen.kcp.Close()
		}
		backoff := time.Second
		for {
			select {
			case <-s.ctx.Done():
				return
			case <-time.After(backoff):
			}
			ctx, cancel := context.WithTimeout(s.ctx, 20*time.Second)
			ng, err := s.hello(ctx)
			cancel()
			if err == nil {
				s.install(ng)
				break
			}
			s.logf("taptapdns: re-hello failed: %v", err)
			if backoff < 15*time.Second {
				backoff *= 2
			}
		}
	}
}

func randUint16() uint16 {
	var b [2]byte
	rand.Read(b[:])
	v := binary.BigEndian.Uint16(b[:])
	if v == 0 {
		v = 1
	}
	return v
}

func randUint32() uint32 {
	var b [4]byte
	rand.Read(b[:])
	return binary.BigEndian.Uint32(b[:])
}

// hello races all resolvers; the first valid HelloAck wins and becomes
// the sticky primary. Retries rounds until ctx expires.
func (s *Session) hello(ctx context.Context) (*generation, error) {
	sessionID := randUint16()
	nonce := randUint32()
	hello := wire.Hello{
		Nonce:     nonce,
		DownMTU:   uint16(s.cfg.DownMTU),
		FECData:   byte(s.cfg.FECData),
		FECPar:    byte(s.cfg.FECParity),
		Workers:   byte(min(s.cfg.Workers, 255)),
		Record:    s.cfg.RecordType,
		Window:    uint16(min(s.cfg.Window, 65535)),
		Workers16: uint16(min(s.cfg.Workers, 65535)),
		EDNS:      s.cfg.EDNSSize,
	}
	buildHelloQuery := func(h wire.Hello) ([]byte, error) {
		frame := wire.Frame{Session: sessionID, Flags: wire.FlagHello, Seq: 0, Payload: h.Marshal()}
		ciphertext, err := s.codec.Encrypt(frame.Marshal())
		if err != nil {
			return nil, err
		}
		query, _, err := dnsx.BuildQuery(s.cfg.Domain, ciphertext, s.cfg.RecordType, s.cfg.EDNSSize)
		return query, err
	}
	query, err := buildHelloQuery(hello)
	if err != nil {
		return nil, err
	}

	type result struct {
		resolver int
		ack      wire.HelloAck
		rtt      time.Duration
	}
	var lastErr error
	for round := 0; ; round++ {
		if round == 3 && hello.Window > 0 {
			// A pre-fix31 server refuses the v2 hello outright;
			// fall back to the v1 shape (window stays server-side).
			s.logf("taptapdns: hello v2 unanswered, falling back to v1 hello")
			hello.Window, hello.Workers16, hello.EDNS = 0, 0, 0
			if q, err := buildHelloQuery(hello); err == nil {
				query = q
			}
		}
		results := make(chan result, len(s.resolvers))
		for i, r := range s.resolvers {
			go func(i int, r *resolverState) {
				start := time.Now()
				respFrame, err := s.exchange(ctx, r, query, 4*time.Second)
				if err != nil {
					results <- result{resolver: i, rtt: -1}
					return
				}
				if respFrame.Session != sessionID || respFrame.Flags&wire.FlagHelloAck == 0 {
					results <- result{resolver: i, rtt: -1}
					return
				}
				ack, err := wire.ParseHelloAck(respFrame.Payload)
				if err != nil || ack.Nonce != nonce {
					results <- result{resolver: i, rtt: -1}
					return
				}
				results <- result{resolver: i, ack: ack, rtt: time.Since(start)}
			}(i, r)
		}
		// Collect until first success or all failed. Hello queries
		// have distinct DNS IDs per socket exchange; the query bytes
		// are shared but each exchange rewrites the ID.
		var winner *result
		for n := 0; n < len(s.resolvers); n++ {
			select {
			case res := <-results:
				if res.rtt >= 0 {
					winner = &res
					n = len(s.resolvers) // break outer collect
				}
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		if winner != nil {
			s.primary.Store(int32(winner.resolver))
			s.resolvers[winner.resolver].ok(winner.rtt)
			// fix32 P3: give the other resolvers a grace window
			// (1.5x winner RTT, floored) to prove they are alive
			// before balanced mode feeds them. A resolver that
			// never answered hello may be blackholing; park it
			// 60s instead of letting it eat balanced queries.
			answered := map[int]bool{winner.resolver: true}
			grace := winner.rtt * 3 / 2
			if grace < 300*time.Millisecond {
				grace = 300 * time.Millisecond
			}
			if grace > 2*time.Second {
				grace = 2 * time.Second
			}
			deadline := time.NewTimer(grace)
		graceWait:
			for len(answered) < len(s.resolvers) {
				select {
				case res := <-results:
					if res.rtt >= 0 {
						answered[res.resolver] = true
						s.resolvers[res.resolver].ok(res.rtt)
					}
				case <-deadline.C:
					break graceWait
				case <-ctx.Done():
					deadline.Stop()
					return nil, ctx.Err()
				}
			}
			deadline.Stop()
			for i, r := range s.resolvers {
				if !answered[i] {
					r.downTill.Store(time.Now().Add(60 * time.Second).UnixNano())
					s.logf("taptapdns: resolver %s silent at hello, parked 60s", r.addr)
				}
			}
			return s.newGeneration(sessionID, nonce, winner.ack)
		}
		lastErr = errors.New("no resolver answered hello")
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("taptapdns hello: %w (last: %v)", ctx.Err(), lastErr)
		case <-time.After(time.Second):
		}
	}
}

func (s *Session) newGeneration(sessionID uint16, nonce uint32, ack wire.HelloAck) (*generation, error) {
	upBudget := dnsx.MaxUpCipherBytes(s.cfg.Domain) - crypto.Overhead(s.cfg.Method) - wire.HeaderSize
	upMTU := upBudget - 2 // bundle length prefix
	if s.cfg.UpMTU > 0 && s.cfg.UpMTU < upMTU {
		upMTU = s.cfg.UpMTU
	}
	fecData, fecPar := int(ack.FECData), int(ack.FECPar)
	kcpMTU := upMTU
	if fecPar > 0 {
		kcpMTU -= 8 // kcp-go FEC header (6) + size (2)
	}
	if kcpMTU < 50 {
		return nil, fmt.Errorf("taptapdns: domain too long, up MTU %d unusable", upMTU)
	}
	gen := &generation{
		id: sessionID, nonce: nonce, codec: s.codec,
		upBudget: upBudget, upMTU: upMTU, downMTU: int(ack.DownMTU),
		fecData: fecData, fecPar: fecPar,
		pending:   make(map[uint16]wire.Frame),
		upQueue:   make(chan []byte, 16384),
		downQueue: make(chan []byte, 16384),
		bye:       make(chan struct{}),
	}
	gen.ctx, gen.cancel = context.WithCancel(s.ctx)
	gen.lastActivity.Store(time.Now().UnixNano())
	gen.pconn = &packetConn{gen: gen, sess: s, closed: make(chan struct{})}
	gen.window = s.cfg.Window
	if ack.Window > 0 {
		gen.window = int(ack.Window)
	}
	if s.cfg.Async {
		gen.tokens = make(chan struct{}, s.cfg.Burst)
		for i := 0; i < s.cfg.Sockets; i++ {
			sock, err := s.listenUDP()
			if err != nil {
				for _, sk := range gen.sockets {
					sk.Close()
				}
				gen.cancel()
				return nil, err
			}
			gen.sockets = append(gen.sockets, sock)
		}
	}

	kcpConn, err := kcp.NewConn4(uint32(sessionID), dummyAddr{}, nil, fecData, fecPar, false, gen.pconn)
	if err != nil {
		gen.cancel()
		return nil, err
	}
	kcpConn.SetMtu(kcpMTU)
	// Upload segments are ~9x smaller than download segments, so the
	// send window needs many more packets for the same byte BDP.
	kcpConn.SetWindowSize(max(1024, gen.window), gen.window)
	kcpConn.SetNoDelay(s.cfg.KCPNoDelay, s.cfg.KCPInterval, s.cfg.KCPResend, 1)
	kcpConn.SetACKNoDelay(s.cfg.ACKNoDelay)
	kcpConn.SetStreamMode(true)
	kcpConn.SetWriteDelay(false)
	gen.kcp = kcpConn

	smuxCfg := smux.DefaultConfig()
	smuxCfg.Version = 2
	smuxCfg.KeepAliveInterval = 15 * time.Second
	smuxCfg.KeepAliveTimeout = 60 * time.Second
	smuxCfg.MaxReceiveBuffer = 4 << 20
	smuxCfg.MaxStreamBuffer = 1 << 20
	smuxSess, err := smux.Client(kcpConn, smuxCfg)
	if err != nil {
		gen.cancel()
		kcpConn.Close()
		return nil, err
	}
	gen.smux = smuxSess
	return gen, nil
}

// exchange sends one DNS query on a fresh socket and waits for the
// matching response frame (decrypted). Used for hello.
func (s *Session) exchange(ctx context.Context, r *resolverState, query []byte, timeout time.Duration) (wire.Frame, error) {
	sock, err := s.listenUDP()
	if err != nil {
		return wire.Frame{}, err
	}
	defer sock.Close()
	return s.exchangeOn(ctx, sock, r, query, timeout)
}

func (s *Session) listenUDP() (net.PacketConn, error) {
	if s.cfg.DialPacketConn != nil {
		return s.cfg.DialPacketConn()
	}
	// Bind udp4 when all resolvers are IPv4: an unbound "udp" socket
	// may land on IPv6 and fail to reach IPv4 resolvers on some
	// systems (observed: sendto operation not permitted).
	network := "udp4"
	for _, r := range s.resolvers {
		host, _, err := net.SplitHostPort(r.addr)
		if err == nil {
			if ip := net.ParseIP(host); ip != nil && ip.To4() == nil {
				network = "udp"
			}
		}
	}
	conn, err := net.ListenUDP(network, nil)
	if err != nil {
		return nil, err
	}
	if s.cfg.Protect != nil {
		raw, err := conn.SyscallConn()
		if err == nil {
			var perr error
			raw.Control(func(fd uintptr) { perr = s.cfg.Protect(fd) })
			if perr != nil {
				conn.Close()
				return nil, perr
			}
		}
	}
	// Generous buffers: many workers share the path, responses are ~1.2KB.
	conn.SetReadBuffer(1 << 20)
	conn.SetWriteBuffer(1 << 20)
	return conn, nil
}

// exchangeOn sends query (rewriting its DNS ID) via resolver r on sock
// and waits for the response with the same ID.
func (s *Session) exchangeOn(ctx context.Context, sock net.PacketConn, r *resolverState, query []byte, timeout time.Duration) (wire.Frame, error) {
	raddr := r.udpAddr
	if raddr == nil {
		var err error
		raddr, err = net.ResolveUDPAddr("udp", r.addr)
		if err != nil {
			return wire.Frame{}, err
		}
	}
	q := append([]byte(nil), query...)
	id := uint16(s.rrCounter.Add(1) * 2654435761 >> 16)
	if id == 0 {
		id = 1
	}
	binary.BigEndian.PutUint16(q[0:2], id)
	if _, err := sock.WriteTo(q, raddr); err != nil {
		return wire.Frame{}, err
	}
	s.stats.queries.Add(1)
	deadline := time.Now().Add(timeout)
	buf := make([]byte, 4096)
	for {
		sock.SetReadDeadline(deadline)
		n, _, err := sock.ReadFrom(buf)
		if err != nil {
			return wire.Frame{}, err
		}
		rid, rcode, ciphertext, err := dnsx.ParseResponse(buf[:n])
		if err != nil || rid != id {
			continue // stale response on this socket
		}
		if rcode != 0 || ciphertext == nil {
			return wire.Frame{}, fmt.Errorf("dns rcode %d / nodata", rcode)
		}
		plain, err := s.codec.Decrypt(ciphertext)
		if err != nil {
			return wire.Frame{}, err
		}
		return wire.Parse(plain)
	}
}

// pickResolverSlot returns a resolver with AIMD slot available, or
// nil when every resolver is at its limit / parked (polls wait;
// data queries use pickResolver and may exceed the limit).
func (s *Session) pickResolverSlot() *resolverState {
	start := int(s.rrCounter.Add(1))
	// fix32 P3: in balanced mode only use resolvers whose RTT
	// EMA is within 1.3x of the best (+10ms); a much slower
	// resolver mostly adds reorder. A resolver with no success
	// for 30s may probe with one query (inflight 0) so a stale
	// EMA cannot exclude it forever.
	var bestEMA int64
	if s.cfg.ResolverMode == ResolverBalanced {
		for _, r := range s.resolvers {
			if r.healthy() {
				if ema := r.rttEMA.Load(); ema > 0 && (bestEMA == 0 || ema < bestEMA) {
					bestEMA = ema
				}
			}
		}
	}
	var best *resolverState
	bestLoad := float64(1 << 30)
	for i := 0; i < len(s.resolvers); i++ {
		r := s.resolvers[(start+i)%len(s.resolvers)]
		if !r.hasSlot() {
			continue
		}
		if bestEMA > 0 {
			if ema := r.rttEMA.Load(); ema > bestEMA*13/10+int64(10*time.Millisecond) {
				probe := r.inflight.Load() == 0 &&
					time.Since(time.Unix(0, r.lastOk.Load())) > 30*time.Second
				if !probe {
					continue
				}
			}
		}
		load := float64(r.inflight.Load()) / float64(max(resolverLimitMin, r.limit.Load()))
		if load < bestLoad {
			best, bestLoad = r, load
		}
	}
	return best
}

func (s *Session) pickResolver() *resolverState {
	if s.cfg.ResolverMode == ResolverBalanced {
		if r := s.pickResolverSlot(); r != nil {
			return r
		}
		start := int(s.rrCounter.Add(1))
		var best *resolverState
		bestInflight := int32(1 << 30)
		for i := 0; i < len(s.resolvers); i++ {
			r := s.resolvers[(start+i)%len(s.resolvers)]
			if r.healthy() && r.inflight.Load() < bestInflight {
				best, bestInflight = r, r.inflight.Load()
			}
		}
		if best != nil {
			return best
		}
		return s.resolvers[start%len(s.resolvers)]
	}
	primary := s.resolvers[s.primary.Load()]
	if primary.healthy() {
		return primary
	}
	for i, r := range s.resolvers {
		if r.healthy() {
			s.primary.Store(int32(i))
			s.logf("taptapdns: primary resolver failed over to %s", r.addr)
			return r
		}
	}
	return primary
}

type queryJob struct {
	query  []byte
	isPoll bool
}

// dispatch is the single frame builder for a generation: it pulls KCP
// packets from the up queue (or decides to poll), assigns frame seqs
// in packet order, and hands queries to the worker pool. Serializing
// frame creation keeps seq order == KCP packet order, which the
// server's resequencer relies on.
func (s *Session) dispatch(gen *generation, dataJobs, pollJobs chan<- queryJob) {
	defer gen.wg.Done()
	for {
		if gen.ctx.Err() != nil {
			return
		}
		active := gen.active(2 * time.Second)
		wait := 50 * time.Millisecond
		if active {
			wait = 0 // poll immediately; server long-poll paces us
		}
		var first []byte
		select {
		case first = <-gen.upQueue:
		default:
			select {
			case first = <-gen.upQueue:
			case <-time.After(wait):
			case <-gen.ctx.Done():
				return
			}
		}

		var payload []byte
		var flags byte
		if first != nil {
			packets := [][]byte{first}
			size := wire.BundleSize(len(first))
		drain:
			for size < gen.upBudget {
				select {
				case pkt := <-gen.upQueue:
					if size+wire.BundleSize(len(pkt)) > gen.upBudget {
						select {
						case gen.upQueue <- pkt:
						default:
							s.stats.dropUp.Add(1)
						}
						break drain
					}
					packets = append(packets, pkt)
					size += wire.BundleSize(len(pkt))
				default:
					break drain
				}
			}
			payload, _ = wire.PackBundle(packets, gen.upBudget)
			flags = wire.FlagData
			gen.lastActivity.Store(time.Now().UnixNano())
			s.stats.dataUp.Add(1)
		} else {
			maxPolls := int32(2)
			if active {
				// Keep half the workers free to carry ACK/data
				// immediately; held polls must not starve the
				// ACK clock (that was a retransmit storm).
				maxPolls = int32(max(2, s.cfg.Workers/2))
				if s.cfg.MaxPolls > 0 {
					maxPolls = int32(s.cfg.MaxPolls)
				}
			}
			if gen.inflightPolls.Add(1) > maxPolls {
				gen.inflightPolls.Add(-1)
				select {
				case <-time.After(3 * time.Millisecond):
				case <-gen.ctx.Done():
					return
				}
				continue
			}
			flags = wire.FlagPoll
		}

		frame := wire.Frame{
			Session: gen.id,
			Flags:   flags,
			Seq:     uint16(gen.seq.Add(1)),
			Payload: payload,
		}
		ciphertext, err := s.codec.Encrypt(frame.Marshal())
		if err != nil {
			if flags == wire.FlagPoll {
				gen.inflightPolls.Add(-1)
			}
			continue
		}
		query, _, err := dnsx.BuildQuery(s.cfg.Domain, ciphertext, s.cfg.RecordType, s.cfg.EDNSSize)
		if err != nil {
			s.logf("taptapdns: build query: %v", err)
			if flags == wire.FlagPoll {
				gen.inflightPolls.Add(-1)
			}
			continue
		}
		job := queryJob{query: query, isPoll: flags == wire.FlagPoll}
		ch := dataJobs
		if job.isPoll {
			ch = pollJobs
		}
		select {
		case ch <- job:
		case <-gen.ctx.Done():
			return
		}
	}
}

// worker is one parallel query slot: it exchanges dispatched queries
// with a resolver and feeds responses to the resequencer. When
// nothing is queued the dispatcher polls; the server long-polls poll
// queries, so idle qps stays low while the first down byte still
// returns immediately. Under load all workers run continuously.
func (s *Session) worker(gen *generation, dataJobs, pollJobs <-chan queryJob) {
	defer gen.wg.Done()
	sock, err := s.listenUDP()
	if err != nil {
		s.logf("taptapdns: worker socket: %v", err)
		return
	}
	defer sock.Close()

	for {
		var job queryJob
		select {
		case job = <-dataJobs: // data/ACK first
		default:
			select {
			case job = <-dataJobs:
			case job = <-pollJobs:
			case <-gen.ctx.Done():
				return
			}
		}
		resolver := s.pickResolver()
		start := time.Now()
		resp, err := s.exchangeOn(gen.ctx, sock, resolver, job.query, s.cfg.QueryTimeout)
		if job.isPoll {
			gen.inflightPolls.Add(-1)
		}
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				s.stats.timeouts.Add(1)
			} else {
				s.stats.qerrors.Add(1)
			}
			resolver.fail()
			continue
		}
		resolver.ok(time.Since(start))
		s.stats.responses.Add(1)
		s.handleResponse(gen, resp)
	}
}

// ---- fix31 async pipeline ----
//
// The fix30 client ran 256 synchronous workers: each query slot was
// locked for a full resolver round trip (~120 ms on XL), dispatch
// chose data XOR poll, polls were capped at workers/2, and the
// dispatcher slept 3 ms at the cap. DNSTT and MasterDnsVPN instead
// fire queries asynchronously and let responses clock new queries.
// This pipeline mirrors that: sendLoop never waits for a response,
// recvLoops decrypt/dedup and feed KCP directly (no DNS-ID
// matching — the encrypted frame seq is the identity), each data
// response enqueues PollMult poll tokens, ACK/data queries go out
// immediately on top of the token clock, and a lost query only
// loses its token.

func (g *generation) inflight() int {
	g.outMu.Lock()
	defer g.outMu.Unlock()
	return len(g.outFIFO) - g.outHead
}

func (g *generation) outPush(r *resolverState) {
	r.inflight.Add(1)
	g.outMu.Lock()
	g.outFIFO = append(g.outFIFO, outEntry{t: time.Now(), r: r})
	g.outMu.Unlock()
}

// outPop FIFO-matches one response to the oldest outstanding query
// and returns it (approximate RTT / resolver attribution).
func (g *generation) outPop() (outEntry, bool) {
	g.outMu.Lock()
	defer g.outMu.Unlock()
	if g.outHead >= len(g.outFIFO) {
		return outEntry{}, false
	}
	e := g.outFIFO[g.outHead]
	g.outHead++
	if g.outHead > 4096 && g.outHead*2 >= len(g.outFIFO) {
		g.outFIFO = append([]outEntry(nil), g.outFIFO[g.outHead:]...)
		g.outHead = 0
	}
	return e, true
}

// outExpire drops queries older than timeout (assumed lost),
// penalizing their resolvers, and returns how many expired.
func (g *generation) outExpire(timeout time.Duration) int {
	cutoff := time.Now().Add(-timeout)
	g.outMu.Lock()
	var expired []outEntry
	for g.outHead < len(g.outFIFO) && g.outFIFO[g.outHead].t.Before(cutoff) {
		expired = append(expired, g.outFIFO[g.outHead])
		g.outHead++
	}
	if g.outHead > 4096 && g.outHead*2 >= len(g.outFIFO) {
		g.outFIFO = append([]outEntry(nil), g.outFIFO[g.outHead:]...)
		g.outHead = 0
	}
	g.outMu.Unlock()
	for _, e := range expired {
		if e.r != nil {
			e.r.inflight.Add(-1)
			e.r.aimdFail(false)
		}
	}
	return len(expired)
}

// sendFrame encrypts and fires one frame (Dup copies to distinct
// resolvers). It never waits for a response. Poll frames need an
// AIMD slot on some resolver; false means every resolver is at its
// limit or parked and the caller should keep its token and wait.
// Data/ACK frames always go out (least-loaded resolver).
func (s *Session) sendFrame(gen *generation, flags byte, payload []byte) bool {
	if flags == wire.FlagPoll && s.pickResolverSlot() == nil {
		return false
	}
	frame := wire.Frame{Session: gen.id, Flags: flags, Seq: uint16(gen.seq.Add(1)), Payload: payload}
	ciphertext, err := s.codec.Encrypt(frame.Marshal())
	if err != nil {
		return true
	}
	query, _, err := dnsx.BuildQuery(s.cfg.Domain, ciphertext, s.cfg.RecordType, s.cfg.EDNSSize)
	if err != nil {
		s.logf("taptapdns: build query: %v", err)
		return true
	}
	used := make(map[*resolverState]bool, s.cfg.Dup)
	for i := 0; i < s.cfg.Dup; i++ {
		resolver := s.pickResolver()
		if used[resolver] && len(s.resolvers) > 1 {
			// Next healthy resolver instead of a same-path copy.
			for _, r := range s.resolvers {
				if !used[r] && r.healthy() {
					resolver = r
					break
				}
			}
		}
		used[resolver] = true
		sock := gen.sockets[int(gen.sockRR.Add(1))%len(gen.sockets)]
		q := query
		if i > 0 {
			q = append([]byte(nil), query...)
			binary.BigEndian.PutUint16(q[0:2], uint16(s.rrCounter.Add(1)*2654435761>>16))
		}
		if _, err := sock.WriteTo(q, resolver.udpAddr); err != nil {
			s.stats.qerrors.Add(1)
			resolver.aimdFail(true)
			continue
		}
		s.stats.queries.Add(1)
		gen.outPush(resolver)
	}
	return true
}

// sendData bundles first + whatever else is queued and fires it.
func (s *Session) sendData(gen *generation, first []byte) {
	packets := [][]byte{first}
	size := wire.BundleSize(len(first))
drain:
	for size < gen.upBudget {
		select {
		case pkt := <-gen.upQueue:
			if size+wire.BundleSize(len(pkt)) > gen.upBudget {
				select {
				case gen.upQueue <- pkt:
				default:
					s.stats.dropUp.Add(1)
				}
				break drain
			}
			packets = append(packets, pkt)
			size += wire.BundleSize(len(pkt))
		default:
			break drain
		}
	}
	payload, _ := wire.PackBundle(packets, gen.upBudget)
	gen.lastActivity.Store(time.Now().UnixNano())
	s.stats.dataUp.Add(1)
	s.sendFrame(gen, wire.FlagData, payload)
}

func (s *Session) sendLoop(gen *generation) {
	defer gen.wg.Done()
	defer func() {
		for _, sock := range gen.sockets {
			sock.Close()
		}
	}()
	credit := 0
	lastExpire := time.Now()
	var lastSeed, lastIdlePoll time.Time
	// fix32 P4: outstanding expiry = clamp(3x slowest resolver
	// srtt, 1.5s, 4s). Fixed 1.5s judged healthy responses lost
	// when loaded RTT passed it (fix30 loaded ping 1.9s).
	expireAfter := func() time.Duration {
		var srtt int64
		for _, r := range s.resolvers {
			if ema := r.rttEMA.Load(); ema > srtt {
				srtt = ema
			}
		}
		d := 3 * time.Duration(srtt)
		if d < 1500*time.Millisecond {
			d = 1500 * time.Millisecond
		}
		if d > 4*time.Second {
			d = 4 * time.Second
		}
		return d
	}
	// fix32 P2: expired queries return their poll token while
	// the session is active, so loss cannot extinguish the
	// poll population (the fix31 collapse).
	expire := func() {
		if n := gen.outExpire(expireAfter()); n > 0 {
			s.stats.timeouts.Add(uint64(n))
			if gen.active(2 * time.Second) {
				credit = min(s.cfg.Burst, credit+n)
			}
		}
	}
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	for {
		if gen.ctx.Err() != nil {
			return
		}
		gen.creditGauge.Store(int32(credit))
		if time.Since(lastExpire) > 20*time.Millisecond {
			lastExpire = time.Now()
			expire()
		}
		// Drain tokens into local credit; credit+tokens together
		// never exceed Burst (seeds below respect the same cap).
	drainTokens:
		for credit < s.cfg.Burst {
			select {
			case <-gen.tokens:
				credit++
			default:
				break drainTokens
			}
		}
		// ACK/data first, always, on top of the token clock. At
		// the global inflight cap, coalesce briefly so ACKs
		// bundle into fewer queries, then send regardless:
		// data must not wait for poll slots.
		select {
		case first := <-gen.upQueue:
			if !gen.active(2 * time.Second) {
				credit = min(s.cfg.Burst, credit+16) // idle->active ramp
			}
			if gen.inflight() >= s.cfg.Workers {
				select {
				case <-time.After(2 * time.Millisecond):
				case <-gen.ctx.Done():
					return
				}
			}
			s.sendData(gen, first)
			continue
		default:
		}
		maxPolls := s.cfg.Workers
		if s.cfg.MaxPolls > 0 {
			maxPolls = s.cfg.MaxPolls
		}
		if credit > 0 && len(gen.upQueue) == 0 && gen.inflight() < maxPolls && gen.inflight() < s.cfg.Workers {
			if s.sendFrame(gen, wire.FlagPoll, nil) {
				credit--
				continue
			}
			// Every resolver at its AIMD limit / parked: keep
			// the token and wait for a response instead of
			// flooding the fastest resolver.
			select {
			case <-time.After(3 * time.Millisecond):
			case <-gen.ctx.Done():
				return
			}
			continue
		}
		// Wait for work: up packet, token, or the maintenance tick.
		select {
		case first := <-gen.upQueue:
			if !gen.active(2 * time.Second) {
				credit = min(s.cfg.Burst, credit+16)
			}
			s.sendData(gen, first)
		case <-gen.tokens:
			credit = min(s.cfg.Burst, credit+1)
		case <-tick.C:
			expire()
			inflight := gen.inflight()
			now := time.Now()
			switch {
			case !gen.active(2*time.Second) && inflight < 2 &&
				now.Sub(lastIdlePoll) > 200*time.Millisecond:
				// Idle: keep 2 long-polls parked at the server
				// so the first down byte returns immediately.
				// Rate-limited: per-tick refill at low RTT was
				// a 100+ qps pong flood (live retest).
				if s.sendFrame(gen, wire.FlagPoll, nil) {
					lastIdlePoll = now
				}
			case gen.active(2*time.Second) && inflight == 0 && credit == 0 &&
				now.Sub(lastSeed) > 300*time.Millisecond &&
				now.UnixNano()-gen.lastResponse.Load() > int64(300*time.Millisecond):
				// Stall breaker: data was flowing, every token
				// died with lost queries; re-seed the clock.
				// Spaced + response-gated: the old per-tick
				// +16 at low RTT self-sustained a pong flood
				// that starved data (live retest).
				lastSeed = now
				credit = min(s.cfg.Burst, credit+8)
			}
		case <-gen.ctx.Done():
			return
		}
	}
}

func (s *Session) recvLoop(gen *generation, sock net.PacketConn) {
	defer gen.wg.Done()
	buf := make([]byte, 4096)
	for {
		n, src, err := sock.ReadFrom(buf)
		if err != nil {
			if gen.ctx.Err() != nil {
				return
			}
			s.stats.qerrors.Add(1)
			continue
		}
		_, rcode, ciphertext, err := dnsx.ParseResponse(buf[:n])
		if err != nil {
			continue
		}
		entry, _ := gen.outPop()
		gen.lastResponse.Store(time.Now().UnixNano())
		// Attribute to the answering resolver by source address;
		// FIFO entry is only an approximation under reorder.
		var srcResolver *resolverState
		if src != nil {
			for _, r := range s.resolvers {
				if r.udpAddr != nil && r.udpAddr.String() == src.String() {
					srcResolver = r
					break
				}
			}
		}
		if srcResolver == nil {
			srcResolver = entry.r
		}
		if rcode != 0 || ciphertext == nil {
			// Rate-limit / SERVFAIL: no token back, AIMD cut on
			// that resolver so the clock slows instead of
			// hammering a resolver that is shedding us.
			s.stats.qerrors.Add(1)
			if srcResolver != nil {
				srcResolver.inflight.Add(-1)
				srcResolver.aimdFail(true)
			}
			// fix32 P2: an rcode-shed query also returns its
			// poll token; AIMD, not token death, paces us.
			if gen.tokens != nil && gen.active(2*time.Second) {
				select {
				case gen.tokens <- struct{}{}:
				default:
				}
			}
			continue
		}
		plain, err := s.codec.Decrypt(ciphertext)
		if err != nil {
			continue // not ours / corrupted; dedup+KCP never see it
		}
		resp, err := wire.Parse(plain)
		if err != nil {
			continue
		}
		if srcResolver != nil {
			srcResolver.inflight.Add(-1)
			srcResolver.aimdOK()
			if !entry.t.IsZero() {
				srcResolver.ok(time.Since(entry.t))
			}
		}
		s.stats.responses.Add(1)
		s.handleResponse(gen, resp)
	}
}

// handleResponse dedups and resequences response frames before
// feeding KCP. Parallel queries through a resolver return noticeably
// out of order (~20% late arrivals measured via 1.1.1.1); feeding
// that straight into KCP triggers duplicate ACKs and fast-retransmit
// waste. Frames are delivered in server seq order, holding a gap at
// most reorderHold (or reorderMaxPending frames) before skipping it
// (a truly lost response must not stall the stream).

func (s *Session) reorderHold() time.Duration {
	return time.Duration(s.cfg.ReorderHoldMs) * time.Millisecond
}

func (s *Session) handleResponse(gen *generation, resp wire.Frame) {
	if resp.Session != gen.id {
		return
	}
	if resp.Flags&wire.FlagBye != 0 {
		gen.signalBye()
		return
	}
	gen.reorderMu.Lock()
	defer gen.reorderMu.Unlock()
	if gen.dedup.Seen(resp.Seq) {
		s.stats.dups.Add(1)
		return
	}
	if s.cfg.ReorderHoldMs <= 0 {
		// fix31 default: dedup only. The resequencer's 10 ms gap
		// hold taxed every reorder burst (61% of up frames arrived
		// reordered on XL) while KCP already tolerates reorder;
		// DNSTT/MasterDnsVPN feed their reliability layer directly.
		if gen.seqInit && resp.Seq != gen.nextSeq {
			s.stats.reordered.Add(1)
		}
		gen.seqInit = true
		gen.nextSeq = resp.Seq + 1
		s.deliverResponse(gen, resp)
		return
	}
	if !gen.seqInit {
		gen.seqInit = true
		gen.nextSeq = resp.Seq
	}
	if int16(resp.Seq-gen.nextSeq) < 0 {
		// Late frame from before a skipped gap: deliver as-is.
		s.stats.reordered.Add(1)
		s.deliverResponse(gen, resp)
		return
	}
	if resp.Seq != gen.nextSeq {
		s.stats.reordered.Add(1)
	}
	gen.pending[resp.Seq] = resp
	if gen.gapSince.IsZero() && gen.pending[gen.nextSeq].Session == 0 {
		gen.gapSince = time.Now()
	}
	s.flushReorderLocked(gen, false)
}

func (s *Session) flushReorderLocked(gen *generation, force bool) {
	for len(gen.pending) > 0 {
		frame, ok := gen.pending[gen.nextSeq]
		if !ok {
			if force || len(gen.pending) > s.cfg.ReorderMaxPending ||
				(!gen.gapSince.IsZero() && time.Since(gen.gapSince) > s.reorderHold()) {
				// Skip the gap to the oldest pending seq.
				var minSeq uint16
				first := true
				for seq := range gen.pending {
					if first || int16(seq-gen.nextSeq) < int16(minSeq-gen.nextSeq) {
						minSeq = seq
						first = false
					}
				}
				gen.nextSeq = minSeq
				gen.gapSince = time.Time{}
				continue
			}
			return
		}
		delete(gen.pending, gen.nextSeq)
		gen.nextSeq++
		gen.gapSince = time.Time{}
		s.deliverResponse(gen, frame)
	}
}

// reorderFlusher periodically forces aged gaps through.
func (s *Session) reorderFlusher(gen *generation) {
	defer gen.wg.Done()
	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-gen.ctx.Done():
			return
		case <-ticker.C:
			gen.reorderMu.Lock()
			if len(gen.pending) > 0 && !gen.gapSince.IsZero() &&
				time.Since(gen.gapSince) > s.reorderHold() {
				s.flushReorderLocked(gen, true)
			}
			gen.reorderMu.Unlock()
		}
	}
}

func (s *Session) deliverResponse(gen *generation, resp wire.Frame) {
	if resp.Flags&wire.FlagPong != 0 {
		// fix32 P2 (only together with server P1): a pong now
		// means a poll was held the full long-poll and still
		// found no data, so returning one token merely keeps
		// the poll population alive instead of letting it die
		// (fix31: pong = no token + BulkHold=0 instant pongs
		// extinguished the population to 0.13 Mbps on XL).
		// Population stays bounded by Workers/AIMD/burst.
		s.stats.pongs.Add(1)
		// Only while data is flowing: an unconditional pong
		// token keeps ~100+ polls cycling at long-poll rate
		// forever (live VPS: 500 qps idle flood, resolver
		// shedding). Idle population must die to the 2 parked
		// long-polls; the stall breaker reseeds on activity.
		if gen.tokens != nil && gen.active(2*time.Second) {
			select {
			case gen.tokens <- struct{}{}:
			default:
			}
		}
		return
	}
	if resp.Flags&wire.FlagData != 0 && len(resp.Payload) > 0 {
		packets, err := wire.UnpackBundle(resp.Payload)
		if err != nil {
			return
		}
		if gen.tokens != nil {
			// PUSH bundles clock PollMult new polls; ACK-only
			// bundles replace their own query (1 token).
			// KCP header cmd at [4]: 81=PUSH, 82=ACK (FEC
			// shifts it; then clock as PUSH anyway).
			tokens := 1
			// fix32 P2/Q3: PollMult multiplication only while
			// inflight is below the poll target; at target a
			// data response merely replaces its own query, so
			// the population cannot run away to the caps.
			pollTarget := s.cfg.Workers
			if s.cfg.MaxPolls > 0 {
				pollTarget = s.cfg.MaxPolls
			}
			if gen.inflight() < pollTarget {
				if gen.fecPar > 0 {
					tokens = s.cfg.PollMult
				}
				for _, pkt := range packets {
					if len(pkt) > 4 && pkt[4] == 81 {
						tokens = s.cfg.PollMult
						break
					}
				}
			}
			for i := 0; i < tokens; i++ {
				select {
				case gen.tokens <- struct{}{}:
				default: // burst cap
				}
			}
		}
		gen.lastActivity.Store(time.Now().UnixNano())
		s.stats.dataDn.Add(1)
		for _, p := range packets {
			s.stats.downBytes.Add(uint64(len(p)))
			s.stats.downPackets.Add(1)
			select {
			case gen.downQueue <- append([]byte(nil), p...):
			default:
				s.stats.dropDn.Add(1)
			}
		}
	}
}

// packetConn adapts the query/response pull channel to net.PacketConn
// for kcp-go. WriteTo queues a KCP packet for the next query;
// ReadFrom returns KCP packets pulled down in responses.
type packetConn struct {
	gen    *generation
	sess   *Session
	closed chan struct{}
	once   sync.Once
}

type dummyAddr struct{}

func (dummyAddr) Network() string { return "taptapdns" }
func (dummyAddr) String() string  { return "taptapdns" }

func (c *packetConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	c.sess.stats.upBytes.Add(uint64(len(p)))
	select {
	case c.gen.upQueue <- append([]byte(nil), p...):
	default:
		c.sess.stats.dropUp.Add(1) // KCP retransmits
	}
	return len(p), nil
}

func (c *packetConn) ReadFrom(p []byte) (int, net.Addr, error) {
	select {
	case pkt := <-c.gen.downQueue:
		return copy(p, pkt), dummyAddr{}, nil
	case <-c.closed:
		return 0, nil, net.ErrClosed
	}
}

func (c *packetConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return nil
}
func (c *packetConn) LocalAddr() net.Addr                { return dummyAddr{} }
func (c *packetConn) SetDeadline(t time.Time) error      { return nil }
func (c *packetConn) SetReadDeadline(t time.Time) error  { return nil }
func (c *packetConn) SetWriteDeadline(t time.Time) error { return nil }

// DialContext opens a TCP connection through the tunnel (SOCKS5
// CONNECT at the server). This is the outbound API for embedding.
func (s *Session) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if network != "tcp" && network != "tcp4" && network != "tcp6" {
		return nil, fmt.Errorf("taptapdns: unsupported network %q", network)
	}
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return nil, err
	}
	stream, err := s.openStream(ctx)
	if err != nil {
		return nil, err
	}
	if deadline, ok := ctx.Deadline(); ok {
		stream.SetDeadline(deadline)
		defer stream.SetDeadline(time.Time{})
	}
	if _, err := socks5.Handshake(stream, socks5.CmdConnect, host, uint16(port)); err != nil {
		stream.Close()
		return nil, err
	}
	return stream, nil
}

func (s *Session) openStream(ctx context.Context) (net.Conn, error) {
	gen := s.gen.Load()
	if gen == nil || gen.smux == nil {
		return nil, errors.New("taptapdns: not connected")
	}
	type res struct {
		c   net.Conn
		err error
	}
	ch := make(chan res, 1)
	go func() {
		c, err := gen.smux.OpenStream()
		ch <- res{c, err}
	}()
	select {
	case r := <-ch:
		return r.c, r.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// ServeSOCKS serves a local SOCKS5 proxy (CONNECT + UDP ASSOCIATE)
// on listener until it is closed.
func (s *Session) ServeSOCKS(l net.Listener) error {
	for {
		conn, err := l.Accept()
		if err != nil {
			return err
		}
		go s.handleSOCKS(conn)
	}
}

// ListenSOCKS is ServeSOCKS on a fresh TCP listener.
func (s *Session) ListenSOCKS(addr string) error {
	l, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	defer l.Close()
	return s.ServeSOCKS(l)
}

func (s *Session) handleSOCKS(conn net.Conn) {
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(30 * time.Second))
	if !socks5.ReadGreeting(conn) {
		return
	}
	req, err := socks5.ReadRequest(conn)
	if err != nil {
		return
	}
	switch req.Cmd {
	case socks5.CmdConnect:
		ctx, cancel := context.WithTimeout(s.ctx, 30*time.Second)
		upstream, err := s.DialContext(ctx, "tcp", req.Addr())
		cancel()
		if err != nil {
			socks5.WriteReply(conn, socks5.RepHostUnreachable, nil)
			return
		}
		defer upstream.Close()
		conn.SetDeadline(time.Time{})
		if err := socks5.WriteReply(conn, socks5.RepSuccess, nil); err != nil {
			return
		}
		relay(conn, upstream)
	case socks5.CmdUDPAssociate:
		s.handleUDPAssociate(conn)
	default:
		socks5.WriteReply(conn, socks5.RepCmdNotSupported, nil)
	}
}

// DialUDP opens a SOCKS5 UDP ASSOCIATE association at the server and
// returns the underlying stream. Datagrams on the stream are framed
// as [length 2B BE][SOCKS5 UDP datagram] in both directions (the
// same framing handleUDPAssociate uses for a local SOCKS5 listener).
// The xray-core outbound uses it to carry general UDP without a
// local UDP socket or a server-side relay.
func (s *Session) DialUDP(ctx context.Context) (net.Conn, error) {
	stream, err := s.openStream(ctx)
	if err != nil {
		return nil, err
	}
	if deadline, ok := ctx.Deadline(); ok {
		stream.SetDeadline(deadline)
		defer stream.SetDeadline(time.Time{})
	}
	if _, err := socks5.Handshake(stream, socks5.CmdUDPAssociate, "0.0.0.0", 0); err != nil {
		stream.Close()
		return nil, err
	}
	return stream, nil
}

// handleUDPAssociate relays SOCKS5 UDP datagrams over one smux stream
// (length-prefixed), the UDP-over-TCP relay proven in fix23. QUIC
// (UDP/443) is dropped by default so browsers fall back to TCP.
func (s *Session) handleUDPAssociate(control net.Conn) {
	udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		socks5.WriteReply(control, socks5.RepGeneralFailure, nil)
		return
	}
	defer udp.Close()
	ctx, cancel := context.WithTimeout(s.ctx, 30*time.Second)
	stream, err := s.openStream(ctx)
	cancel()
	if err != nil {
		socks5.WriteReply(control, socks5.RepHostUnreachable, nil)
		return
	}
	defer stream.Close()
	if _, err := socks5.Handshake(stream, socks5.CmdUDPAssociate, "0.0.0.0", 0); err != nil {
		socks5.WriteReply(control, socks5.RepHostUnreachable, nil)
		return
	}
	control.SetDeadline(time.Time{})
	if err := socks5.WriteReply(control, socks5.RepSuccess, udp.LocalAddr()); err != nil {
		return
	}
	done := make(chan struct{})
	var once sync.Once
	closeDone := func() { once.Do(func() { close(done) }) }
	// Control connection closing ends the association.
	go func() {
		io.Copy(io.Discard, control)
		closeDone()
	}()
	var clientAddr atomic.Pointer[net.UDPAddr]
	go func() { // stream -> local UDP
		defer closeDone()
		var lb [2]byte
		buf := make([]byte, 65536)
		for {
			if _, err := io.ReadFull(stream, lb[:]); err != nil {
				return
			}
			n := int(binary.BigEndian.Uint16(lb[:]))
			if n > len(buf) {
				return
			}
			if _, err := io.ReadFull(stream, buf[:n]); err != nil {
				return
			}
			if ca := clientAddr.Load(); ca != nil {
				udp.WriteToUDP(buf[:n], ca)
			}
		}
	}()
	go func() { // local UDP -> stream
		defer closeDone()
		buf := make([]byte, 65536)
		var lb [2]byte
		for {
			n, addr, err := udp.ReadFromUDP(buf)
			if err != nil {
				return
			}
			clientAddr.Store(addr)
			if s.cfg.BlockQUIC {
				if _, port, _, err := socks5.ParseUDPHeader(buf[:n]); err == nil && port == 443 {
					continue
				}
			}
			binary.BigEndian.PutUint16(lb[:], uint16(n))
			if _, err := stream.Write(lb[:]); err != nil {
				return
			}
			if _, err := stream.Write(buf[:n]); err != nil {
				return
			}
		}
	}()
	<-done
}

func relay(a, b net.Conn) {
	done := make(chan struct{}, 2)
	go func() {
		io.Copy(b, a)
		if cw, ok := b.(interface{ CloseWrite() error }); ok {
			cw.CloseWrite()
		}
		done <- struct{}{}
	}()
	go func() {
		io.Copy(a, b)
		if cw, ok := a.(interface{ CloseWrite() error }); ok {
			cw.CloseWrite()
		}
		done <- struct{}{}
	}()
	<-done
	<-done
}

func (s *Session) Stats() Stats {
	st := Stats{
		QueriesSent:     s.stats.queries.Load(),
		Responses:       s.stats.responses.Load(),
		Pongs:           s.stats.pongs.Load(),
		DataFramesUp:    s.stats.dataUp.Load(),
		DataFramesDn:    s.stats.dataDn.Load(),
		QueryTimeouts:   s.stats.timeouts.Load(),
		QueryErrors:     s.stats.qerrors.Load(),
		DupResponses:    s.stats.dups.Load(),
		Reordered:       s.stats.reordered.Load(),
		DownBytes:       s.stats.downBytes.Load(),
		DownPackets:     s.stats.downPackets.Load(),
		UpBytes:         s.stats.upBytes.Load(),
		KCPRetrans:      kcp.DefaultSnmp.RetransSegs,
		KCPFastRetrans:  kcp.DefaultSnmp.FastRetransSegs,
		KCPEarlyRetrans: kcp.DefaultSnmp.EarlyRetransSegs,
		KCPLost:         kcp.DefaultSnmp.LostSegs,
		KCPRepeat:       kcp.DefaultSnmp.RepeatSegs,
		DroppedUp:       s.stats.dropUp.Load(),
		DroppedDown:     s.stats.dropDn.Load(),
		Restarts:        s.stats.restarts.Load(),
	}
	if idx := int(s.primary.Load()); idx < len(s.resolvers) {
		st.PrimaryResolver = s.resolvers[idx].addr
	}
	if gen := s.gen.Load(); gen != nil {
		st.Inflight = int64(gen.inflight())
		st.Window = gen.window
		st.SessionID = gen.id
		st.UpMTU = gen.upMTU
		st.DownMTU = gen.downMTU
		st.FECData = gen.fecData
		st.FECParity = gen.fecPar
	}
	return st
}

func (s *Session) Close() error {
	s.cancel()
	if gen := s.gen.Load(); gen != nil {
		gen.cancel()
		if gen.smux != nil {
			gen.smux.Close()
		}
		if gen.kcp != nil {
			gen.kcp.Close()
		}
		if gen.pconn != nil {
			gen.pconn.Close()
		}
	}
	return nil
}

// statsLoop logs one counter line every 5s (fix32 P5).
func (s *Session) statsLoop(gen *generation) {
	defer gen.wg.Done()
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-gen.ctx.Done():
			return
		case <-ticker.C:
		}
		st := s.Stats()
		tokens := 0
		if gen.tokens != nil {
			tokens = len(gen.tokens)
		}
		var rb strings.Builder
		for _, r := range s.resolvers {
			down := time.Until(time.Unix(0, r.downTill.Load()))
			if down < 0 {
				down = 0
			}
			fmt.Fprintf(&rb, " [%s inflight=%d limit=%d rttEMA=%dms down=%s errors=%d]",
				r.addr, r.inflight.Load(), r.limit.Load(),
				r.rttEMA.Load()/int64(time.Millisecond), down.Round(time.Second), r.errors.Load())
		}
		s.logf("taptapdns stats queries=%d responses=%d pongs=%d timeouts=%d qerrors=%d dups=%d reordered=%d inflight=%d tokens=%d credit=%d downBytes=%d upBytes=%d kcpRetrans=%d kcpFastRetrans=%d kcpEarlyRetrans=%d kcpLost=%d kcpRepeat=%d resolvers:%s",
			st.QueriesSent, st.Responses, st.Pongs, st.QueryTimeouts,
			st.QueryErrors, st.DupResponses, st.Reordered, st.Inflight,
			tokens, gen.creditGauge.Load(), st.DownBytes, st.UpBytes,
			st.KCPRetrans, st.KCPFastRetrans, st.KCPEarlyRetrans,
			st.KCPLost, st.KCPRepeat, rb.String())
	}
}
