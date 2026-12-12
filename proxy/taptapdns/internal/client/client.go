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
	RecordType   uint16 // dnsx.TypeHTTPS (1FT2, default), TypeSVCB (1F), TypeTXT

	Workers int // parallel query workers (default 256; pull qps = workers/query-cycle, DNSTT pipelines hundreds of queries in flight)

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

	Window            int // KCP send/receive window, packets (default 512)
	KCPNoDelay        int
	KCPNoDelaySet     bool
	KCPInterval       int // KCP update interval ms (default 10)
	KCPResend         int // KCP fast-retransmit dup-ACK threshold (default 2; 0 disables fast retransmit)
	KCPResendSet      bool
	ACKNoDelay        bool // default true
	ACKNoDelaySet     bool
	ReorderHoldMs     int           // response resequencer gap hold (default 10)
	ReorderMaxPending int           // resequencer pending cap before gap skip (default 4096)
	MaxPolls          int           // max inflight poll queries while active (0 = Workers/2)
	QueryTimeout      time.Duration // per-query response wait (default 2s)
	EDNSSize          uint16        // default 1232
	BlockQUIC         bool          // drop UDP/443 in SOCKS UDP relay (default true)
	BlockQUICSet      bool

	// Protect, if set, is called with each UDP socket's fd before use
	// (Android VpnService.protect when embedding in v2rayNG).
	Protect func(fd uintptr) error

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
		c.Workers = 256
	}
	if !c.FECSet && c.FECData == 0 && c.FECParity == 0 {
		c.FECData, c.FECParity = 10, 0
	}
	if c.DownMTU <= 0 {
		c.DownMTU = 905
	}
	if c.Window <= 0 {
		// fix37: 512 -> 1024. Safe now that the client actually
		// proposes its window in Hello (see client.go hello()) so
		// the server stops hard-capping the negotiated window at
		// 512 for what it used to think was a legacy client.
		c.Window = 1024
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
	if c.ReorderHoldMs <= 0 {
		c.ReorderHoldMs = 10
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
	PrimaryResolver string
	SessionID       uint16
	UpMTU           int
	DownMTU         int
	FECData         int
	FECParity       int
}

type resolverState struct {
	addr     string
	errors   atomic.Int32 // consecutive
	downTill atomic.Int64 // unix nano
	rttEMA   atomic.Int64 // ns
}

func (r *resolverState) healthy() bool {
	return time.Now().UnixNano() >= r.downTill.Load()
}

func (r *resolverState) ok(rtt time.Duration) {
	r.errors.Store(0)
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
	lastDown      atomic.Int64 // unix nano of last down data frame (poll pacing)
	downFrames    atomic.Uint64 // down data frames total (poll pacing rate)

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
		s.resolvers = append(s.resolvers, &resolverState{addr: r})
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
	s.logf("taptapdns: session %d up via %s record=%s method=%s upMTU=%d downMTU=%d fec=%d:%d workers=%d",
		gen.id, s.resolvers[s.primary.Load()].addr, dnsx.RecordTypeName(s.cfg.RecordType),
		crypto.MethodName(s.cfg.Method), gen.upMTU, gen.downMTU, gen.fecData, gen.fecPar, s.cfg.Workers)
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
		Nonce:   nonce,
		DownMTU: uint16(s.cfg.DownMTU),
		FECData: byte(s.cfg.FECData),
		FECPar:  byte(s.cfg.FECParity),
		Workers: byte(min(s.cfg.Workers, 255)),
		Record:  s.cfg.RecordType,
		// fix37: propose the configured window. Previously left at
		// the zero value, which made the server treat every client
		// as "legacy" and hard-cap the negotiated window at 512
		// (server.go: hello.Window == 0 && window > 512 => 512),
		// regardless of -window on either side.
		Window: uint16(s.cfg.Window),
	}
	frame := wire.Frame{Session: sessionID, Flags: wire.FlagHello, Seq: 0, Payload: hello.Marshal()}
	ciphertext, err := s.codec.Encrypt(frame.Marshal())
	if err != nil {
		return nil, err
	}
	query, _, err := dnsx.BuildQuery(s.cfg.Domain, ciphertext, s.cfg.RecordType, s.cfg.EDNSSize)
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
	gen.lastDown.Store(time.Now().UnixNano())
	gen.pconn = &packetConn{gen: gen, sess: s, closed: make(chan struct{})}

	kcpConn, err := kcp.NewConn4(uint32(sessionID), dummyAddr{}, nil, fecData, fecPar, false, gen.pconn)
	if err != nil {
		gen.cancel()
		return nil, err
	}
	kcpConn.SetMtu(kcpMTU)
	// Upload segments are ~9x smaller than download segments, so the
	// send window needs many more packets for the same byte BDP.
	kcpConn.SetWindowSize(max(1024, s.cfg.Window), s.cfg.Window)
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

func (s *Session) listenUDP() (*net.UDPConn, error) {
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
func (s *Session) exchangeOn(ctx context.Context, sock *net.UDPConn, r *resolverState, query []byte, timeout time.Duration) (wire.Frame, error) {
	raddr, err := net.ResolveUDPAddr("udp", r.addr)
	if err != nil {
		return wire.Frame{}, err
	}
	q := append([]byte(nil), query...)
	id := uint16(s.rrCounter.Add(1) * 2654435761 >> 16)
	if id == 0 {
		id = 1
	}
	binary.BigEndian.PutUint16(q[0:2], id)
	if _, err := sock.WriteToUDP(q, raddr); err != nil {
		return wire.Frame{}, err
	}
	s.stats.queries.Add(1)
	deadline := time.Now().Add(timeout)
	buf := make([]byte, 4096)
	for {
		sock.SetReadDeadline(deadline)
		n, _, err := sock.ReadFromUDP(buf)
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

func (s *Session) pickResolver() *resolverState {
	if s.cfg.ResolverMode == ResolverBalanced {
		start := int(s.rrCounter.Add(1))
		for i := 0; i < len(s.resolvers); i++ {
			r := s.resolvers[(start+i)%len(s.resolvers)]
			if r.healthy() {
				return r
			}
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
	// Poll pacing rate sample: down data frames per second.
	rateAt := time.Now()
	rateCount := gen.downFrames.Load()
	downRate := 0.0
	for {
		if gen.ctx.Err() != nil {
			return
		}
		downAge := time.Since(time.Unix(0, gen.lastDown.Load()))
		// fix37: sample every 80ms instead of 300ms. At 300ms, a
		// burst waking from idle took up to 300ms before downRate
		// reflected it, so the poll cap stayed throttled at 8
		// (the downAge<2s bucket) instead of opening to workers/2
		// right when data actually started flowing.
		if now := time.Now(); now.Sub(rateAt) >= 80*time.Millisecond {
			downRate = float64(gen.downFrames.Load()-rateCount) / now.Sub(rateAt).Seconds()
			rateAt, rateCount = now, gen.downFrames.Load()
		}
		wait := 50 * time.Millisecond
		if downAge < 2*time.Second {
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
			// Poll pacing (fix36): full poll population only while
			// down data is actually flowing. Background traffic
			// keeping the session "active" used to pin 128 polls
			// cycling on instant PONGs (~1.600 qps idle on the
			// phone). Held polls wake the moment data arrives and
			// the cap ramps back within milliseconds, so bulk
			// download and first-byte latency are untouched.
			maxPolls := int32(2)
			switch {
			case downAge < 150*time.Millisecond && downRate > 15:
				// Keep half the workers free to carry ACK/data
				// immediately; held polls must not starve the
				// ACK clock (that was a retransmit storm).
				maxPolls = int32(max(2, s.cfg.Workers/2))
				if s.cfg.MaxPolls > 0 {
					maxPolls = int32(s.cfg.MaxPolls)
				}
			case downAge < 2*time.Second:
				maxPolls = 8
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
		s.stats.pongs.Add(1)
		return
	}
	if resp.Flags&wire.FlagData != 0 && len(resp.Payload) > 0 {
		packets, err := wire.UnpackBundle(resp.Payload)
		if err != nil {
			return
		}
		gen.lastActivity.Store(time.Now().UnixNano())
		gen.lastDown.Store(time.Now().UnixNano())
		gen.downFrames.Add(1)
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
// Added in the xray-core vendoring so the outbound handler can carry
// general UDP without a local UDP socket or a server-side relay;
// upstream taptapdns exposes UDP only via ServeSOCKS.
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
