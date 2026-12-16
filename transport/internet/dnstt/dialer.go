// Package dnstt provides a DNSTT (SlowDNS) dialer: a net.Conn dialer
// whose connections are streams of ONE shared DNSTT session (resolver
// UDP -> KCP -> Noise_NK -> smux, inner "fixed").
//
// The wire code (DNS encoding, Noise, KCP/smux framing) is vendored
// unchanged in this package from the sing-box fork's slowdns client
// (see NOTICE.md). This file is the only new code in the package: it
// owns the shared session (establish + re-establish on death) and
// exposes it as a Dialer, so an outbound (e.g. proxy/ssh) can dial its
// server through the tunnel without a separate process or SOCKS hop.
//
// Inner "fixed" means the server forwards every stream to ONE fixed
// TCP port, so DialContext ignores the requested address: the caller
// must dial the server whose fixed port is the service it wants (for
// proxy/ssh, the SSH server). The first Dial waits for the Noise
// handshake (~6-7 s); a background keeper keeps the session warm.
package dnstt

import (
	"context"
	"crypto/tls"
	"encoding/hex"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/xtls/xray-core/common/errors"
)

// DefaultResolver is used when no resolver is configured.
const DefaultResolver = "1.1.1.1:53"

// DefaultKCPWindow mirrors 1FTunnel libdnstt (4096; v7-fix13).
const DefaultKCPWindow = 4096

// Dialer dials net.Conns over a shared DNSTT session.
type Dialer struct {
	ns         string
	pubkeyHex  string
	resolver   string
	kcpWindow  int
	recordType string

	mu     sync.Mutex
	sess   *Session
	pc     net.PacketConn
	closed bool
	// lastAutoType/lastAutoAt remember the last record type that
	// established a session for AUTO probing (1FTunnel remembers
	// the working type per config for 10 minutes; one Dialer
	// serves one config, so the key is the Dialer itself).
	// Guarded by mu.
	lastAutoType string
	lastAutoAt   time.Time
	// estab is non-nil while a session establishment is in flight.
	// Establishment runs WITHOUT holding mu (NewSession blocks for
	// the Noise handshake), so Close never blocks on it; concurrent
	// getSession callers wait on estab.done instead of starting a
	// second establishment.
	estab *estabState

	// v7-fix14: parallel sessions like SuryaTunnel's XRAY mode
	// ("sessions": 4). sess/pc/estab above are session #0; extras
	// hold sessions #1.. which are established in the background
	// after #0 is up, and every new stream goes to the next live
	// session in round-robin order. nil/empty = single session.
	extras []*extraSlot
	rr     uint32

	// streamBuf overrides the smux per-stream buffer of sessions this
	// dialer establishes (0 = default 1 MiB). Set before first use.
	streamBuf int
}

// SetStreamBuffer sets the smux per-stream receive buffer (bytes) for
// sessions established from now on. r4 UDP lanes use a small value so
// the server cannot park megabytes of datagrams inside one stream.
func (d *Dialer) SetStreamBuffer(n int) {
	d.mu.Lock()
	d.streamBuf = n
	d.mu.Unlock()
}

// extraSlot is one additional parallel session. Guarded by Dialer.mu.
type extraSlot struct {
	sess         *Session
	pc           net.PacketConn
	establishing bool
}

type estabState struct {
	done chan struct{}
	sess *Session
	err  error
}

// NewDialer validates the settings and returns a Dialer. No network
// I/O happens here; the session is established lazily on first Dial
// (or eagerly via EnsureSession).
func NewDialer(ns, pubkeyHex, resolver string, kcpWindow int) (*Dialer, error) {
	return NewDialerWithRecordType(ns, pubkeyHex, resolver, kcpWindow, "txt")
}

// NewDialerWithRecordType is NewDialer with an explicit DNS record
// type ("txt", "null", "1f"/"svcb", "https"/"1ft2" or "aaaa";
// anything else is rejected at session time by recordTypeCode).
func NewDialerWithRecordType(ns, pubkeyHex, resolver string, kcpWindow int, recordType string) (*Dialer, error) {
	// v7-fix19: "<type>;key=value;..." carries optional tuning (see
	// tuning.go); a plain type string leaves the defaults.
	recordType, tuning := SplitTuning(recordType)
	ApplyTuning(tuning)
	ns = strings.TrimSpace(ns)
	if ns == "" {
		return nil, errors.New("dnstt: empty NS domain")
	}
	pubkeyHex = strings.TrimSpace(pubkeyHex)
	pubkey, err := hex.DecodeString(pubkeyHex)
	if err != nil || len(pubkey) != KeyLen {
		return nil, errors.New("dnstt: public key must be 64 hex chars (32 bytes)")
	}
	if strings.TrimSpace(resolver) == "" {
		resolver = DefaultResolver
	}
	if kcpWindow <= 0 {
		kcpWindow = DefaultKCPWindow
	}
	if strings.TrimSpace(recordType) == "" {
		recordType = "txt"
	}
	return &Dialer{
		ns:         ns,
		pubkeyHex:  pubkeyHex,
		resolver:   strings.TrimSpace(resolver),
		kcpWindow:  kcpWindow,
		recordType: strings.TrimSpace(recordType),
	}, nil
}

// MaxSessions bounds the number of parallel DNSTT sessions.
const MaxSessions = 8

// NewDialerWithSessions is NewDialerWithRecordType with `sessions`
// parallel DNSTT sessions (1 = a single shared session). kcpWindow is
// the TOTAL in-flight budget: each session gets kcpWindow/sessions
// (at least 256), so more sessions do not multiply the load on the
// resolver.
func NewDialerWithSessions(ns, pubkeyHex, resolver string, kcpWindow int, recordType string, sessions int) (*Dialer, error) {
	if sessions < 1 {
		sessions = 1
	}
	if sessions > MaxSessions {
		sessions = MaxSessions
	}
	if kcpWindow <= 0 {
		kcpWindow = DefaultKCPWindow
	}
	if sessions > 1 {
		kcpWindow /= sessions
		if kcpWindow < 256 {
			kcpWindow = 256
		}
	}
	d, err := NewDialerWithRecordType(ns, pubkeyHex, resolver, kcpWindow, recordType)
	if err != nil {
		return nil, err
	}
	if sessions > 1 {
		d.extras = make([]*extraSlot, sessions-1)
		for i := range d.extras {
			d.extras[i] = &extraSlot{}
		}
	}
	return d, nil
}

// pickSession returns the session the next stream should use. It
// always returns session #0 (establishing it if needed); with extras
// configured it also starts establishing any missing extra session in
// the background and round-robins over the live ones, so the first
// stream never waits for the extra handshakes.
func (d *Dialer) pickSession() (*Session, error) {
	first, err := d.getSession()
	if err != nil {
		return nil, err
	}
	if len(d.extras) == 0 {
		return first, nil
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return first, nil
	}
	live := make([]*Session, 0, len(d.extras)+1)
	live = append(live, first)
	for _, ex := range d.extras {
		if ex.sess != nil && !ex.sess.IsDead() {
			live = append(live, ex.sess)
			continue
		}
		if ex.establishing {
			continue
		}
		if ex.sess != nil {
			_ = ex.sess.Close()
			ex.sess = nil
		}
		if ex.pc != nil {
			_ = ex.pc.Close()
			ex.pc = nil
		}
		ex.establishing = true
		go d.establishExtra(ex)
	}
	d.rr++
	return live[int(d.rr%uint32(len(live)))], nil
}

// establishExtra dials one additional session in the background.
func (d *Dialer) establishExtra(ex *extraSlot) {
	sess, pc, err := d.establish()
	d.mu.Lock()
	defer d.mu.Unlock()
	ex.establishing = false
	if err != nil {
		return
	}
	if d.closed {
		_ = sess.Close()
		_ = pc.Close()
		return
	}
	ex.sess, ex.pc = sess, pc
}

// dropSession closes the given (probably dead) session, whether it is
// session #0 or an extra, so the next pick replaces it.
func (d *Dialer) dropSession(sess *Session) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.sess == sess {
		_ = d.closeMainLocked()
		return
	}
	for _, ex := range d.extras {
		if ex.sess == sess {
			_ = ex.sess.Close()
			ex.sess = nil
			if ex.pc != nil {
				_ = ex.pc.Close()
				ex.pc = nil
			}
			return
		}
	}
}

// EnsureSession establishes the shared session if it is not already
// up, in the background-keeper style of dnstt-client: it retries until
// the session is established or ctx is done.
func (d *Dialer) EnsureSession(ctx context.Context) error {
	for {
		if _, err := d.pickSession(); err == nil {
			return nil
		} else if ctx.Err() != nil {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(5 * time.Second):
		}
	}
}

// DialContext opens a DNSTT stream. The address is ignored (inner
// "fixed": the server forwards every stream to its fixed port); the
// caller must have configured the dialer for the server it wants.
//
// Session establishment (NewSession) blocks for the Noise handshake
// (~6-7 s up, ~60 s timeout on a dead server) and is not itself
// ctx-aware, so it runs in a goroutine: if ctx ends first, DialContext
// returns ctx.Err() and the establishment keeps running in the
// background (a later Dial reuses the session it establishes).
//
// If opening a stream fails, the (probably dead) session is dropped
// and the dial is retried ONCE on a fresh session, so a session that
// died while idle (path stall, server restart) heals inside the same
// dial instead of failing the connection that discovered it.
func (d *Dialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if network != "" && network != "tcp" {
		return nil, errors.New("dnstt: only tcp is supported, got ", network)
	}
	conn, err := d.dialOnce(ctx)
	if err == nil {
		return conn, nil
	}
	if ctx.Err() != nil {
		return nil, err
	}
	return d.dialOnce(ctx)
}

func (d *Dialer) dialOnce(ctx context.Context) (net.Conn, error) {
	type sessResult struct {
		sess *Session
		err  error
	}
	sessCh := make(chan sessResult, 1)
	go func() {
		sess, err := d.pickSession()
		sessCh <- sessResult{sess, err}
	}()
	var sess *Session
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case r := <-sessCh:
		if r.err != nil {
			return nil, r.err
		}
		sess = r.sess
	}
	// OpenStream blocks until the session handshake completes; bound
	// it by the caller's context.
	type result struct {
		conn net.Conn
		err  error
	}
	ch := make(chan result, 1)
	go func() {
		conn, err := sess.OpenStream()
		ch <- result{conn, err}
	}()
	select {
	case <-ctx.Done():
		// Do not leak a stream that opens after the caller gave up.
		go func() {
			if r := <-ch; r.conn != nil {
				_ = r.conn.Close()
			}
		}()
		return nil, ctx.Err()
	case r := <-ch:
		if r.err != nil {
			d.dropSession(sess)
			return nil, errors.New("dnstt: open stream").Base(r.err)
		}
		return r.conn, nil
	}
}

// Close drops the shared session and its UDP socket. It never blocks
// on an in-flight session establishment; a session established after
// Close is discarded at once.
func (d *Dialer) Close() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.closed = true
	return d.closeLocked()
}

func (d *Dialer) closeLocked() error {
	err := d.closeMainLocked()
	for _, ex := range d.extras {
		if ex.sess != nil {
			_ = ex.sess.Close()
			ex.sess = nil
		}
		if ex.pc != nil {
			_ = ex.pc.Close()
			ex.pc = nil
		}
	}
	return err
}

// closeMainLocked closes session #0 only. Caller holds d.mu.
func (d *Dialer) closeMainLocked() error {
	var err error
	if d.sess != nil {
		err = d.sess.Close()
		d.sess = nil
	}
	if d.pc != nil {
		_ = d.pc.Close()
		d.pc = nil
	}
	return err
}

// resetSession drops a (probably dead) session so the next Dial
// establishes a fresh one. Caller must not hold d.mu.
func (d *Dialer) resetSession() {
	d.mu.Lock()
	defer d.mu.Unlock()
	_ = d.closeMainLocked()
}

// getSession returns the live shared session, establishing it first
// if needed. Concurrent callers share one in-flight establishment.
// Caller must not hold d.mu.
func (d *Dialer) getSession() (*Session, error) {
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return nil, errors.New("dnstt: dialer closed")
	}
	if d.sess != nil && !d.sess.IsDead() {
		sess := d.sess
		d.mu.Unlock()
		return sess, nil
	}
	_ = d.closeMainLocked()
	if d.estab != nil {
		e := d.estab
		d.mu.Unlock()
		<-e.done
		return e.sess, e.err
	}
	e := &estabState{done: make(chan struct{})}
	d.estab = e
	d.mu.Unlock()

	sess, pc, err := d.establish()
	d.mu.Lock()
	d.estab = nil
	e.sess, e.err = sess, err
	if err == nil {
		if d.closed {
			// Dialer was closed while establishing: discard.
			_ = sess.Close()
			_ = pc.Close()
			e.sess, e.err = nil, errors.New("dnstt: dialer closed")
		} else {
			d.sess, d.pc = sess, pc
		}
	}
	close(e.done)
	d.mu.Unlock()
	return e.sess, e.err
}

// resolverKind is the transport a parsed DNSTT resolver value
// selects: plain UDP (one or several resolvers), DNS over HTTPS,
// or DNS over TLS.
type resolverKind int

const (
	resolverUDP resolverKind = iota
	resolverDoH
	resolverDoT
)

// resolverSpec is one parsed DNSTT resolver value. UDP carries one
// or more "host:port" addresses (several comma-separated, like
// 1FTunnel "auto" passing every device DNS at once); DoH carries
// the full https:// URL; DoT carries exactly one "host:port".
type resolverSpec struct {
	kind  resolverKind
	addrs []string
	url   string
}

// parseResolverSpec normalises a user-typed resolver into a
// resolverSpec. Accepted forms (mirroring 1FTunnel's resolver()
// parsing, p3/w.java R()):
//   - "" -> UDP 1.1.1.1:53 (the built-in default)
//   - bare host, host:port, udp://host[:port] -> UDP
//   - "a:53,b:53" (comma-separated) -> UDP, every entry
//   - https://host/path -> DoH (a path is required, as in 1FTunnel)
//   - tls://host[:port], dot://host[:port] -> DoT (default port 853)
//
// tcp:// is rejected: the fork has no TCP DNS transport. Returns a
// clear error for genuinely unusable input.
func parseResolverSpec(resolver string) (resolverSpec, error) {
	s := strings.TrimSpace(resolver)
	if s == "" {
		return resolverSpec{kind: resolverUDP, addrs: []string{"1.1.1.1:53"}}, nil
	}
	if i := strings.Index(s, "://"); i >= 0 {
		scheme := strings.ToLower(s[:i])
		switch scheme {
		case "udp":
			return parseUDPResolverList(s[i+3:], resolver)
		case "https":
			u, err := url.Parse(s)
			if err != nil || u.Host == "" || u.Path == "" {
				return resolverSpec{}, errors.New("dnstt: invalid DoH resolver " + strconv.Quote(resolver))
			}
			return resolverSpec{kind: resolverDoH, url: s}, nil
		case "tls", "dot":
			addr, err := normaliseHostPort(s[i+3:], "853", resolver)
			if err != nil {
				return resolverSpec{}, err
			}
			return resolverSpec{kind: resolverDoT, addrs: []string{addr}}, nil
		default:
			return resolverSpec{}, errors.New("dnstt: unsupported resolver scheme " + strconv.Quote(scheme) + " (only plain host, host:port, udp://, https://, tls:// or dot:// are supported)")
		}
	}
	return parseUDPResolverList(s, resolver)
}

// parseUDPResolverList parses one or more comma-separated UDP
// resolvers ("host", "host:port", each optionally prefixed with
// udp:// and trailed by a path/query/fragment, which are stripped).
func parseUDPResolverList(s, original string) (resolverSpec, error) {
	parts := strings.Split(s, ",")
	addrs := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			return resolverSpec{}, errors.New("dnstt: invalid resolver " + strconv.Quote(original))
		}
		// A leading scheme is only accepted for plain UDP DNS:
		// "udp://" must not reach SplitHostPort, which chokes on
		// the "://" (too many colons). Any other scheme here is a
		// transport this UDP list does not speak: fail loudly.
		if i := strings.Index(p, "://"); i >= 0 {
			if strings.ToLower(p[:i]) != "udp" {
				return resolverSpec{}, errors.New("dnstt: unsupported resolver scheme " + strconv.Quote(strings.ToLower(p[:i])) + " in resolver list " + strconv.Quote(original))
			}
			p = p[i+3:]
		}
		// Strip a trailing path, query or fragment ("udp://1.1.1.1:53/").
		if i := strings.IndexAny(p, "/?#"); i >= 0 {
			p = p[:i]
		}
		addr, err := normaliseHostPort(p, "53", original)
		if err != nil {
			return resolverSpec{}, err
		}
		addrs = append(addrs, addr)
	}
	return resolverSpec{kind: resolverUDP, addrs: addrs}, nil
}

// normaliseHostPort turns a bare host or a host:port into a
// "host:port" string, applying defaultPort when no port is given.
// Bracketed IPv6 ("[::1]:53") passes through SplitHostPort
// unchanged. Returns a clear error for an empty host or an
// out-of-range port.
func normaliseHostPort(s, defaultPort, original string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", errors.New("dnstt: invalid resolver " + strconv.Quote(original))
	}
	host, port, err := net.SplitHostPort(s)
	if err != nil {
		host, port = s, defaultPort
	}
	if host == "" {
		return "", errors.New("dnstt: invalid resolver " + strconv.Quote(original))
	}
	if p, err := strconv.Atoi(port); err != nil || p <= 0 || p > 65535 {
		return "", errors.New("dnstt: invalid resolver " + strconv.Quote(original))
	}
	return net.JoinHostPort(host, port), nil
}

// isAutoRecordType reports whether the configured record type means
// "probe the types in order" (1FTunnel AUTO). Empty keeps the legacy
// TXT default; only the explicit "otomatis"/"auto" values probe.
func isAutoRecordType(recordType string) bool {
	switch strings.ToLower(strings.TrimSpace(recordType)) {
	case "otomatis", "auto":
		return true
	}
	return false
}

// autoMemoryTTL is how long an AUTO probe remembers the last working
// record type (1FTunnel: 10 minutes).
const autoMemoryTTL = 10 * time.Minute

// autoProbeTimeout bounds one AUTO candidate attempt (1FTunnel waits
// at most ~8 s per type). It is also the -reply-timeout value for
// explicit AAAA/SVCB/HTTPS over UDP (see handshakeReplyTimeout).
const autoProbeTimeout = 8 * time.Second

// legacyHandshakeTimeout is the Noise-handshake deadline when no
// reply timeout applies (the pre-fix12 behaviour).
const legacyHandshakeTimeout = 60 * time.Second

// handshakeReplyTimeout returns the Noise-handshake deadline for one
// session attempt. 1FTunnel passes -reply-timeout 8s only for UDP
// transport with record type AAAA/SVCB/HTTPS, and waits at most ~8 s
// per type while AUTO-probing; every other case keeps the legacy
// 60 s. The flag itself is absent from stock dnstt (both the 2022
// mirror and current v1.20260501.0), so the exact engine semantics
// are unverified — the observable equivalent in this architecture
// is bounding the handshake wait, which is the only place a reply
// wait is bounded (KCP retransmits below it at RTO granularity).
func handshakeReplyTimeout(spec resolverSpec, recordType string, probing bool) time.Duration {
	if probing {
		return autoProbeTimeout
	}
	if spec.kind != resolverUDP {
		return legacyHandshakeTimeout
	}
	code, err := recordTypeCode(recordType)
	// 1FTunnel's set is {AAAA, SVCB, HTTPS}; AAAA is an
	// explicit-only experiment in this fork (not in the AUTO
	// ladder), but it takes the same 8 s bound.
	if err == nil && (code == RRTypeAAAA || code == RRTypeSVCB || code == RRTypeHTTPS) {
		return autoProbeTimeout
	}
	return legacyHandshakeTimeout
}

// autoCandidateOrder returns the record types an AUTO probe tries,
// in order. It mirrors 1FTunnel's two ladders (w3/m.java),
// restricted to the carriers this fork can send and decode
// (TXT/NULL/SVCB/HTTPS): the typed-resolver ladder f6271d is
// NULL, TXT, SVCB, AAAA, NS, CNAME, MX, SRV, A, HTTPS; the
// auto-resolver ladder f6272e is SVCB, AAAA, HTTPS, A, NULL, TXT,
// NS, CNAME, MX, SRV. NS/CNAME/MX/SRV/A are not probed: the
// fork has no downstream decoder for those carriers (stock dnstt
// answers TXT only; the AutoSC server's RDATA encoding for them is
// unverified). AAAA now has a decoder but stays explicit-only
// (eksperimen SlowDNS, belum masuk AUTO). Which ladder applies
// is read off the resolver string: a comma-separated list is
// only produced by operator discovery (the app's "auto"), a
// typed resolver is a single value. The remembered working
// type (fresh within autoMemoryTTL)
// goes first; a stale one goes second, after the ladder's first
// type — the same rule 1FTunnel applies.
func (d *Dialer) autoCandidateOrder() []string {
	var base []string
	if strings.Contains(d.resolver, ",") {
		base = []string{"svcb", "https", "null", "txt"}
	} else {
		base = []string{"null", "txt", "svcb", "https"}
	}
	d.mu.Lock()
	last, at := d.lastAutoType, d.lastAutoAt
	d.mu.Unlock()
	if last == "" || !containsString(base, last) {
		return base
	}
	if time.Since(at) < autoMemoryTTL {
		order := []string{last}
		for _, rt := range base {
			if rt != last {
				order = append(order, rt)
			}
		}
		return order
	}
	order := []string{base[0]}
	if base[0] != last {
		order = append(order, last)
	}
	for _, rt := range base {
		if rt != base[0] && rt != last {
			order = append(order, rt)
		}
	}
	return order
}

func containsString(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// autoCache remembers, for the life of the process, the record type
// that won an AUTO race per tunnel domain + resolver (v7-fix21, like
// SuryaTunnel's cached auto pick), so later connections — including
// from a fresh Dialer for the same entry — skip probing entirely.
// A cached type that stops working is evicted and the race reruns.
var autoCache = struct {
	sync.Mutex
	m map[string]string
}{m: make(map[string]string)}

func (d *Dialer) autoCacheKey() string {
	return strings.ToLower(strings.TrimSpace(d.ns)) + "|" + d.resolver
}

func autoCacheGet(key string) string {
	autoCache.Lock()
	defer autoCache.Unlock()
	return autoCache.m[key]
}

func autoCachePut(key, recordType string) {
	autoCache.Lock()
	autoCache.m[key] = recordType
	autoCache.Unlock()
}

func autoCacheEvict(key, recordType string) {
	autoCache.Lock()
	if autoCache.m[key] == recordType {
		delete(autoCache.m, key)
	}
	autoCache.Unlock()
}

// rememberAutoType records a record type that established a session,
// for the next AUTO probe within autoMemoryTTL and in the
// process-wide autoCache. Caller must not hold d.mu (establish()
// runs without it).
func (d *Dialer) rememberAutoType(recordType string) {
	d.mu.Lock()
	d.lastAutoType, d.lastAutoAt = recordType, time.Now()
	d.mu.Unlock()
	autoCachePut(d.autoCacheKey(), recordType)
}

// establish dials a fresh DNSTT session. It must NOT be called with
// d.mu held: NewSession blocks for the Noise handshake.
func (d *Dialer) establish() (*Session, net.PacketConn, error) {
	if isAutoRecordType(d.recordType) {
		return d.establishAuto()
	}
	return d.establishOne(d.recordType, false)
}

// establishOne dials one session for a single record type, opening a
// fresh transport for the attempt. probing marks an AUTO-probe
// attempt, which bounds the handshake wait to 8 s (see
// handshakeReplyTimeout). The caller owns the returned PacketConn
// and closes it when the session ends or the attempt fails.
func (d *Dialer) establishOne(recordType string, probing bool) (*Session, net.PacketConn, error) {
	spec, err := parseResolverSpec(d.resolver)
	if err != nil {
		return nil, nil, err
	}
	pubkey, err := hex.DecodeString(d.pubkeyHex)
	if err != nil || len(pubkey) != KeyLen {
		return nil, nil, errors.New("dnstt: public key must be 64 hex chars (32 bytes)")
	}
	pc, remote, err := d.openTransport(spec)
	if err != nil {
		return nil, nil, err
	}
	d.mu.Lock()
	streamBuf := d.streamBuf
	d.mu.Unlock()
	sess, err := NewSession(pc, remote, SessionConfig{
		Domain:       d.ns,
		Pubkey:       pubkey,
		KCPWindow:    d.kcpWindow,
		RecordType:   recordType,
		ReplyTimeout: handshakeReplyTimeout(spec, recordType, probing),
		StreamBuffer: streamBuf,
	})
	if err != nil {
		_ = pc.Close()
		return nil, nil, err
	}
	return sess, pc, nil
}

// establishAuto races the AUTO candidate record types in parallel
// (v7-fix21, like SuryaTunnel's raceRecordTypes) and returns the
// first session that handshakes; the losers are closed as they
// finish. A type cached from an earlier race for this domain +
// resolver is tried alone first, so repeat connections do not
// probe at all; if it fails, it is evicted and the full race
// reruns without it. Every attempt keeps the 8 s probe bound, so
// a full race costs at most ~8 s instead of the old sequential
// sweep's ~32 s. Explicit record types never reach this path.
func (d *Dialer) establishAuto() (*Session, net.PacketConn, error) {
	key := d.autoCacheKey()
	candidates := d.autoCandidateOrder()
	if cached := autoCacheGet(key); cached != "" && containsString(candidates, cached) {
		sess, pc, err := d.establishOne(cached, true)
		if err == nil {
			d.rememberAutoType(cached)
			return sess, pc, nil
		}
		autoCacheEvict(key, cached)
		rest := candidates[:0:0]
		for _, rt := range candidates {
			if rt != cached {
				rest = append(rest, rt)
			}
		}
		candidates = rest
	}
	recordType, sess, pc, err := raceAutoCandidates(candidates,
		func(rt string) (*Session, net.PacketConn, error) {
			return d.establishOne(rt, true)
		},
		func(sess *Session, pc net.PacketConn) {
			if sess != nil {
				_ = sess.Close()
			}
			if pc != nil {
				_ = pc.Close()
			}
		})
	if err != nil {
		return nil, nil, err
	}
	d.rememberAutoType(recordType)
	return sess, pc, nil
}

type autoRaceResult struct {
	recordType string
	sess       *Session
	pc         net.PacketConn
	err        error
}

// raceAutoCandidates runs try for every candidate concurrently and
// returns the first success. Sessions that succeed after the
// winner are passed to closeLoser; if every candidate fails, the
// last error is returned. Split out of establishAuto so the race
// mechanics are unit-testable without a DNS server.
func raceAutoCandidates(candidates []string,
	try func(string) (*Session, net.PacketConn, error),
	closeLoser func(*Session, net.PacketConn),
) (string, *Session, net.PacketConn, error) {
	if len(candidates) == 0 {
		return "", nil, nil, errors.New("dnstt: AUTO: no record type established a session")
	}
	results := make(chan autoRaceResult, len(candidates))
	for _, rt := range candidates {
		go func(rt string) {
			sess, pc, err := try(rt)
			results <- autoRaceResult{recordType: rt, sess: sess, pc: pc, err: err}
		}(rt)
	}
	var lastErr error
	for i := range candidates {
		r := <-results
		if r.err != nil {
			lastErr = r.err
			continue
		}
		// Winner: return at once; drain and close the remaining
		// attempts in the background (each is bounded by the 8 s
		// probe timeout, and the results channel is buffered, so
		// no goroutine blocks on send).
		if remaining := len(candidates) - i - 1; remaining > 0 {
			go func() {
				for range remaining {
					l := <-results
					if l.err == nil {
						closeLoser(l.sess, l.pc)
					}
				}
			}()
		}
		return r.recordType, r.sess, r.pc, nil
	}
	if lastErr == nil {
		lastErr = errors.New("dnstt: AUTO: no record type established a session")
	}
	return "", nil, nil, lastErr
}

// openTransport builds the DNS transport for one session attempt: a
// UDP socket (fanning out to every resolver when several are
// configured), a DoH packet conn, or a DoT packet conn. The caller
// owns the returned conn and closes it when the session ends or the
// attempt fails.
func (d *Dialer) openTransport(spec resolverSpec) (net.PacketConn, net.Addr, error) {
	switch spec.kind {
	case resolverDoH:
		pconn, err := newDoHTransport(spec.url)
		if err != nil {
			return nil, nil, err
		}
		return pconn, DummyAddr{}, nil
	case resolverDoT:
		pconn, err := newDoTTransport(spec.addrs[0])
		if err != nil {
			return nil, nil, err
		}
		return pconn, DummyAddr{}, nil
	default:
		addrs := make([]net.Addr, 0, len(spec.addrs))
		for _, a := range spec.addrs {
			udpAddr, err := net.ResolveUDPAddr("udp", a)
			if err != nil {
				return nil, nil, errors.New("dnstt: resolve resolver " + a).Base(err)
			}
			addrs = append(addrs, udpAddr)
		}
		pc, err := net.ListenPacket("udp", ":0")
		if err != nil {
			return nil, nil, errors.New("dnstt: listen udp").Base(err)
		}
		if len(addrs) > 1 {
			return &multiResolverConn{conn: pc, addrs: addrs}, addrs[0], nil
		}
		return pc, addrs[0], nil
	}
}

// newDoHTransport builds a DNS-over-HTTPS transport for urlString.
// Standard TLS (1FTunnel passes -utls none) and no proxy from the
// environment (upstream disables ProxyFromEnvironment the same way —
// the tunnel's own DNS must not loop through a proxy).
func newDoHTransport(urlString string) (net.PacketConn, error) {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	return NewHTTPPacketConn(transport, urlString, 32)
}

// newDoTTransport builds a DNS-over-TLS transport for addr
// ("host:port"). The TLS dialer verifies the server certificate
// (ServerName derived from the address, as in upstream); no uTLS
// fingerprint (1FTunnel passes -utls none).
func newDoTTransport(addr string) (net.PacketConn, error) {
	return NewTLSPacketConn(addr, (&tls.Dialer{}).DialContext)
}
