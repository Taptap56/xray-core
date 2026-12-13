// Package taptapdns implements a TaptapDNS outbound for Xray,
// replacing the former proxy/masterdns outbound in full.
//
// The TaptapDNS client (vendored under ./internal, see NOTICE.md)
// runs in-process: it is pre-warmed as soon as the outbound is
// created (hello race over the resolvers, then one shared
// KCP+smux+FEC session carried by DNS queries). Each TCP Process
// call opens a smux stream and issues a SOCKS5 CONNECT at the
// server to the real destination, so the destination address is
// honoured end to end. It works both as a plain outbound and as a
// dialerProxy for another outbound (e.g. VMess/VLESS whose server
// is only reachable through the DNS tunnel). The session
// auto-restarts inside the engine if the server forgets it.
//
// Socket protection: the vendored client opens plain UDP sockets to
// the resolvers with Protect left nil, i.e. no VpnService.protect()
// fd passing. That is safe here for the same reason the DNSTT
// dialer and the former masterdns outbound used plain sockets: the
// app package itself is disallowed from the VPN in CoreVpnService,
// so in-process sockets bypass the TUN instead of looping into it.
//
// UDP: the server's SOCKS5 endpoint supports UDP ASSOCIATE natively
// (datagrams length-framed over one smux stream), so general UDP
// needs no server-side relay like MasterDnsVPN did. See udp.go.
package taptapdns

import (
	"context"
	"log"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/signal"
	"github.com/xtls/xray-core/common/task"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/policy"
	tdclient "github.com/xtls/xray-core/proxy/taptapdns/internal/client"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet"
)

// logWriter forwards vendored-client log lines into the xray log
// (stdout is invisible inside the Android app). The engine logs
// milestones and failures only, never the encryption key.
type logWriter struct{}

func (logWriter) Write(p []byte) (int, error) {
	for _, line := range strings.Split(strings.TrimRight(string(p), "\n"), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		errors.LogWarning(context.Background(), line)
	}
	return len(p), nil
}

func init() {
	common.Must(common.RegisterConfig((*Config)(nil), func(ctx context.Context, config interface{}) (interface{}, error) {
		c, err := NewClient(ctx, config.(*Config))
		if err != nil {
			return nil, err
		}
		return c, nil
	}))
}

// sessionReadyTimeout bounds how long a Process call waits for the
// (pre-warmed) session hello to succeed. The hello itself races all
// resolvers and retries in rounds; on a slow mobile path the first
// success can take a while, so this matches the former masterdns
// outbound's 60s startup budget.
const sessionReadyTimeout = 60 * time.Second

// helloTimeout bounds one pre-warm Dial attempt; the supervisor
// retries with backoff until it succeeds or the outbound closes.
const helloTimeout = 30 * time.Second

// Client is a TaptapDNS outbound handler: one shared in-process
// session, one smux stream per connection.
type Client struct {
	config        *Config
	clientCfg     tdclient.Config
	policyManager policy.Manager

	ctx    context.Context
	cancel context.CancelFunc
	done   chan struct{} // closed when the supervisor exits

	mu      sync.Mutex
	sess    []*tdclient.Session
	rr      atomic.Uint64
	lastErr error
	changed chan struct{} // closed+replaced on every state change
	closed  bool
}

// buildClientConfig maps the outbound settings onto a TaptapDNS
// client config. It performs no network I/O and is used both to
// validate settings in NewClient and to start the session.
func buildClientConfig(config *Config) (tdclient.Config, error) {
	domain := strings.TrimSpace(config.Domain)
	if domain == "" {
		return tdclient.Config{}, errors.New("taptapdns: \"domain\" is required")
	}
	if strings.TrimSpace(config.Key) == "" {
		return tdclient.Config{}, errors.New("taptapdns: \"key\" is required")
	}
	if config.Method > 5 {
		return tdclient.Config{}, errors.New("taptapdns: \"method\" must be 0..5 (0=NONE, 1=XOR, 2=ChaCha20, 3=AES-128-GCM, 4=AES-192-GCM, 5=AES-256-GCM), got ", config.Method)
	}
	resolvers := make([]string, 0, len(config.Resolvers))
	for _, r := range config.Resolvers {
		if r = strings.TrimSpace(r); r != "" {
			resolvers = append(resolvers, r)
		}
	}
	if len(resolvers) == 0 {
		// Engine default quartet (hello races them, winner is the
		// sticky primary); a single resolver makes startup hostage
		// to one anycast path.
		resolvers = []string{"1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4"}
	}
	for _, r := range resolvers {
		host := r
		if h, _, err := net.SplitHostPort(r); err == nil {
			host = h
		}
		if net.ParseIP(host) == nil {
			return tdclient.Config{}, errors.New("taptapdns: resolver ", r, " is not an IP address")
		}
	}
	var recordType uint16
	switch config.RecordType {
	case 16, 64, 65:
		recordType = uint16(config.RecordType)
	case 0:
		recordType = 65 // HTTPS "1FT2": XL filters TXT, SVCB/HTTPS pass
	default:
		return tdclient.Config{}, errors.New("taptapdns: \"record_type\" must be 0/65 (HTTPS 1FT2), 64 (SVCB 1F) or 16 (TXT), got ", config.RecordType)
	}

	// Engine defaults, spelled out so the start log shows the
	// effective values and tuning overrides land on known bases.
	// MethodSet is always true: method 0 in settings really means
	// NONE (same contract as the former masterdns outbound), not
	// "unset, use ChaCha20".
	cfg := tdclient.Config{
		Domain:            domain,
		Key:               config.Key,
		Method:            int(config.Method),
		MethodSet:         true,
		Resolvers:         resolvers,
		ResolverMode:      tdclient.ResolverSticky,
		RecordType:        recordType,
		Workers:           256,
		FECData:           10,
		FECParity:         0,
		FECSet:            true,
		DownMTU:           905,
		Window:            512,
		KCPInterval:       10,
		KCPResend:         2,
		KCPResendSet:      true,
		ReorderHoldMs:     10,
		ReorderMaxPending: 4096,
		BlockQUIC:         true,
		BlockQUICSet:      true,
		EDNSSize:          1232,
		ACKNoDelay:        true,
		ACKNoDelaySet:     true,
		KCPNoDelay:        1,
		KCPNoDelaySet:     true,
		QueueSize:         16384,
		// Protect stays nil: see the package comment (the app
		// bypasses its own TUN).
		Logger: log.New(logWriter{}, "", 0),
	}
	applyTuning(&cfg, config.Tuning)
	return cfg, nil
}

// NewClient creates a TaptapDNS outbound handler from its config
// and immediately pre-warms the session (hello runs in the
// background), so by the time the user connects or runs a delay
// test the tunnel is usually already up.
func NewClient(ctx context.Context, config *Config) (*Client, error) {
	if config == nil {
		return nil, errors.New("taptapdns: nil config")
	}
	clientCfg, err := buildClientConfig(config)
	if err != nil {
		return nil, err
	}
	c := &Client{
		config:    config,
		clientCfg: clientCfg,
		done:      make(chan struct{}),
		changed:   make(chan struct{}),
	}
	if err := core.RequireFeatures(ctx, func(pm policy.Manager) error {
		c.policyManager = pm
		return nil
	}); err != nil {
		return nil, err
	}
	c.ctx, c.cancel = context.WithCancel(context.Background())
	// Warning severity so the milestones are visible at the app's
	// default loglevel=warning. Domain/resolvers/tuning only,
	// never the key.
	errors.LogWarning(context.Background(), "taptapdns: starting tunnel (pre-warm): domain=", clientCfg.Domain, " resolvers=", clientCfg.Resolvers, " method=", clientCfg.Method)
	errors.LogWarning(context.Background(), "taptapdns: tuning effective: ", tuningSummary(clientCfg))
	go c.supervise()
	return c, nil
}

// supervise establishes the session, retrying with backoff until it
// succeeds or the outbound closes. Once up, the engine itself
// restarts the session if the server forgets it (BYE), so there is
// nothing left to supervise; the goroutine just waits for Close.
func (c *Client) supervise() {
	defer close(c.done)
	backoff := time.Second
	for {
		n := parseSessions(c.config.Tuning)
		var sess []*tdclient.Session
		var err error
		// Multi-session load sharing (DNSTT parity: its dialer
		// divides the total KCP window across sessions). With
		// sessions>1, "workers" and "polls" are TOTALS split over
		// the sessions, not per-session values; otherwise N
		// sessions run N x workers queries against one resolver
		// path and loaded latency/jitter balloon. sessions=1 (the
		// default) leaves the config untouched.
		sessCfg := c.clientCfg
		if n > 1 {
			sessCfg.Workers = max(16, c.clientCfg.Workers/n)
			if c.clientCfg.MaxPolls > 0 {
				sessCfg.MaxPolls = max(2, c.clientCfg.MaxPolls/n)
			}
		}
		for i := 0; i < n; i++ {
			ctx, cancel := context.WithTimeout(c.ctx, helloTimeout)
			var one *tdclient.Session
			one, err = tdclient.Dial(ctx, sessCfg)
			cancel()
			if err != nil {
				break
			}
			sess = append(sess, one)
		}
		if err == nil && len(sess) == n {
			c.mu.Lock()
			if c.closed {
				c.mu.Unlock()
				for _, one := range sess {
					one.Close()
				}
				return
			}
			c.sess = sess
			c.lastErr = nil
			c.broadcastLocked()
			c.mu.Unlock()
			errors.LogWarning(context.Background(), "taptapdns: session established x", len(sess))
			<-c.ctx.Done()
			for _, one := range sess {
				one.Close()
			}
			return
		}
		for _, one := range sess {
			one.Close()
		}
		c.mu.Lock()
		c.lastErr = err
		c.broadcastLocked()
		c.mu.Unlock()
		errors.LogWarning(context.Background(), "taptapdns: hello failed (retrying in ", backoff, "): ", err)
		select {
		case <-c.ctx.Done():
			return
		case <-time.After(backoff):
		}
		if backoff < 15*time.Second {
			backoff *= 2
		}
	}
}

// broadcastLocked wakes every waitSession waiter. Caller holds c.mu.
func (c *Client) broadcastLocked() {
	close(c.changed)
	c.changed = make(chan struct{})
}

// waitSession returns the established session, waiting for the
// pre-warm hello if needed. ctx cancellation aborts early; the
// overall wait is bounded by sessionReadyTimeout and the error
// carries the last hello failure.
func (c *Client) waitSession(ctx context.Context) (*tdclient.Session, error) {
	deadline := time.NewTimer(sessionReadyTimeout)
	defer deadline.Stop()
	for {
		c.mu.Lock()
		sess, lastErr, changed, closed := c.sess, c.lastErr, c.changed, c.closed
		c.mu.Unlock()
		if len(sess) > 0 {
			return sess[c.rr.Add(1)%uint64(len(sess))], nil
		}
		if closed {
			return nil, errors.New("taptapdns: outbound is closed")
		}
		select {
		case <-changed:
		case <-ctx.Done():
			return nil, errors.New("taptapdns: waiting for session (hello still running)").Base(ctx.Err())
		case <-deadline.C:
			err := errors.New("taptapdns: session not established after ", sessionReadyTimeout, " (check domain, key, method and resolvers)")
			if lastErr != nil {
				err = err.Base(lastErr)
			}
			return nil, err
		}
	}
}

// Close stops the supervisor and the session (bounded, so a wedged
// hello cannot hang core shutdown).
func (c *Client) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	c.broadcastLocked()
	c.mu.Unlock()
	c.cancel()
	select {
	case <-c.done:
	case <-time.After(10 * time.Second):
		errors.LogWarning(context.Background(), "taptapdns: supervisor did not stop within 10s")
	}
	return nil
}

// Process implements proxy.Outbound.Process.
func (c *Client) Process(ctx context.Context, link *transport.Link, dialer internet.Dialer) error {
	outbounds := session.OutboundsFromContext(ctx)
	ob := outbounds[len(outbounds)-1]
	if !ob.Target.IsValid() {
		return errors.New("taptapdns: target not specified.")
	}
	ob.Name = "taptapdns"
	ob.CanSpliceCopy = 2
	destination := ob.Target

	if destination.Network == xnet.Network_UDP {
		// General UDP via the server's SOCKS5 UDP ASSOCIATE.
		// See udp.go and the package comment.
		return c.processUDP(ctx, link, destination)
	}

	sess, err := c.waitSession(ctx)
	if err != nil {
		return err
	}
	addr := net.JoinHostPort(destination.Address.String(), strconv.Itoa(int(destination.Port.Value())))
	dialCtx, dialCancel := context.WithTimeout(ctx, handshakeTimeout)
	conn, err := sess.DialContext(dialCtx, "tcp", addr)
	dialCancel()
	if err != nil {
		return errors.New("taptapdns: connect to ", destination).Base(err)
	}
	defer conn.Close()

	p := c.policyManager.ForLevel(0)
	ctx, cancel := context.WithCancel(ctx)
	timer := signal.CancelAfterInactivity(ctx, func() {
		cancel()
	}, p.Timeouts.ConnectionIdle)

	requestFunc := func() error {
		defer timer.SetTimeout(p.Timeouts.DownlinkOnly)
		return buf.Copy(link.Reader, buf.NewWriter(conn), buf.UpdateActivity(timer))
	}

	responseFunc := func() error {
		defer timer.SetTimeout(p.Timeouts.UplinkOnly)
		return buf.Copy(buf.NewReader(conn), link.Writer, buf.UpdateActivity(timer))
	}

	responseDonePost := task.OnSuccess(responseFunc, task.Close(link.Writer))
	if err := task.Run(ctx, requestFunc, responseDonePost); err != nil {
		return errors.New("taptapdns: connection ends").Base(err)
	}
	return nil
}

// parseSessions reads sessions=N from tuning (default 1 = fix36
// single session, clamp 1..16). Each session is an independent
// KCP+smux tunnel with its own fix36 hello/resequencer/long-poll;
// streams are distributed round-robin, so ordering and jitter
// behaviour inside one stream are unchanged.
func parseSessions(tuning string) int {
	for _, part := range strings.Split(tuning, ";") {
		key, value, ok := strings.Cut(strings.TrimSpace(part), "=")
		if ok && strings.EqualFold(strings.TrimSpace(key), "sessions") {
			if v, err := strconv.Atoi(strings.TrimSpace(value)); err == nil {
				if v < 1 {
					return 1
				}
				if v > 16 {
					return 16
				}
				return v
			}
		}
	}
	return 1
}
