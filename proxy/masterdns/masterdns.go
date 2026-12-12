// Package masterdns implements a MasterDnsVPN outbound for Xray.
//
// The MasterDnsVPN client (vendored under ./internal, see NOTICE.md)
// runs in-process: it is started (pre-warmed) as soon as the outbound
// is created, performs its MTU tests and session init against the
// MasterDnsVPN server over DNS, then exposes a SOCKS5 listener on an
// ephemeral loopback port (127.0.0.1:0). Each Process call dials that
// listener and issues a SOCKS5 CONNECT to the real destination, so
// unlike the DNSTT outbound (fixed inner port) the destination
// address is honoured end to end. It works both as a plain outbound
// and as a dialerProxy for another outbound (e.g. VMess/VLESS whose
// server is only reachable through the DNS tunnel).
//
// Socket protection: the vendored client opens plain UDP sockets to
// the resolvers with FDControlUnixSocket left empty, i.e. no
// VpnService.protect() fd passing. That is safe here for the same
// reason the DNSTT dialer uses a plain net.ListenPacket
// (transport/internet/dnstt/dialer.go): the app package itself is
// disallowed from the VPN in CoreVpnService, so in-process sockets
// bypass the TUN instead of looping into it.
//
// UDP: upstream's SOCKS5 UDP ASSOCIATE only forwards DNS (port 53),
// so general UDP is carried as UDP-over-TCP through the tunnel to a
// small relay on the server's loopback (127.0.0.1:7301, see udp.go
// and cmd/udprelay). That only works against a MasterDnsVPN server
// that runs the relay; against other servers UDP fails with a clear
// error while TCP keeps working.
package masterdns

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"sync"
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
	mdclient "github.com/xtls/xray-core/proxy/masterdns/internal/client"
	mdconfig "github.com/xtls/xray-core/proxy/masterdns/internal/config"
	mdlogger "github.com/xtls/xray-core/proxy/masterdns/internal/logger"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet"
)

// logWriter forwards vendored-client log lines into the xray log
// (stdout is invisible inside the Android app). INFO/DEBUG lines go
// to xray Info (visible with loglevel=info), WARN/ERROR lines to
// xray Warning/Error so failures show at the default loglevel too.
// Lines never contain the encryption key: the client does not log it.
type logWriter struct{}

func (logWriter) Write(p []byte) (int, error) {
	for _, line := range strings.Split(strings.TrimRight(string(p), "\n"), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		switch {
		case strings.Contains(line, "[ERROR]"):
			errors.LogError(context.Background(), line)
		case strings.Contains(line, "[WARN]"):
			errors.LogWarning(context.Background(), line)
		default:
			errors.LogInfo(context.Background(), line)
		}
	}
	return len(p), nil
}

func init() {
	mdlogger.SetConsoleWriter(logWriter{})
	common.Must(common.RegisterConfig((*Config)(nil), func(ctx context.Context, config interface{}) (interface{}, error) {
		c, err := NewClient(ctx, config.(*Config))
		if err != nil {
			return nil, err
		}
		return c, nil
	}))
}

// socksReadyTimeout bounds how long a Process call waits for the
// (pre-warmed) MasterDnsVPN client to finish MTU tests + session
// init and open its SOCKS5 listener. DNS tunnels are slow to start;
// 60s matches the order of magnitude of upstream's own retry budgets.
const socksReadyTimeout = 60 * time.Second

// restartDelay is the pause before the supervisor relaunches the
// client after Run returns unexpectedly. Run itself already retries
// MTU tests and session init internally, so it only returns on
// shutdown or a fatal async-runtime launch failure.
const restartDelay = 5 * time.Second

// socksHandshakeTimeout bounds the SOCKS5 CONNECT handshake. The
// vendored client only replies after the server has connected to the
// destination through the tunnel, so this must cover a full tunnel
// round trip, not just a loopback exchange.
const socksHandshakeTimeout = 60 * time.Second

// Client is a MasterDnsVPN outbound handler: one shared in-process
// MasterDnsVPN client, one SOCKS5 CONNECT per connection.
type Client struct {
	config        *Config
	policyManager policy.Manager

	mu      sync.Mutex
	md      *mdclient.Client
	cancel  context.CancelFunc
	done    chan struct{} // closed when the current md.Run returns
	runErr  error         // md.Run's result, valid once done is closed
	closed  bool
	closeCh chan struct{} // closed by Close, stops the supervisor

	relayDest xnet.Destination // UDP relay destination that worked (udp.go)
}

// buildClientConfig maps the outbound settings onto a finalized
// MasterDnsVPN client config. It performs no network I/O and is used
// both to validate settings in NewClient and to start the client.
func buildClientConfig(config *Config) (mdconfig.ClientConfig, error) {
	domain := strings.TrimSpace(config.Domain)
	if domain == "" {
		return mdconfig.ClientConfig{}, errors.New("masterdns: \"domain\" is required")
	}
	if strings.TrimSpace(config.Key) == "" {
		return mdconfig.ClientConfig{}, errors.New("masterdns: \"key\" is required")
	}
	if config.Method > 5 {
		return mdconfig.ClientConfig{}, errors.New("masterdns: \"method\" must be 0..5 (0=NONE, 1=XOR, 2=ChaCha20, 3=AES-128-GCM, 4=AES-192-GCM, 5=AES-256-GCM), got ", config.Method)
	}
	resolvers := make([]string, 0, len(config.Resolvers))
	for _, r := range config.Resolvers {
		if r = strings.TrimSpace(r); r != "" {
			resolvers = append(resolvers, r)
		}
	}
	if len(resolvers) == 0 {
		// Same trio the official CLI is proven with; a single
		// resolver makes startup hostage to one anycast path.
		resolvers = []string{"1.1.1.1", "1.0.0.1", "8.8.8.8"}
	}

	cfg := mdconfig.DefaultClientConfig()
	cfg.Domains = []string{domain}
	cfg.EncryptionKey = config.Key
	cfg.DataEncryptionMethod = int(config.Method)
	cfg.ProtocolType = "SOCKS5"
	cfg.ListenIP = "127.0.0.1"
	cfg.ListenPort = 0 // ephemeral; actual addr via Client.SocksAddr()
	cfg.SOCKS5Auth = false
	cfg.LocalDNSEnabled = false
	cfg.LocalDNSCachePersist = false // default is true: would write a cache file
	cfg.AutoSaveRankedResolvers = false
	cfg.SaveMTUServersToFile = false
	cfg.InteractiveStatsEnabled = false
	// fix26: 5s runtime stats (was 0/off) so download pull/ARQ
	// behaviour is visible in the log during phone tests.
	cfg.RuntimeStatsIntervalSeconds = 5
	cfg.FDControlUnixSocket = "" // see package comment: app bypasses TUN
	// Fast startup (fix23): the burst tests only rank resolvers and
	// cost many DNS round trips before the session even starts;
	// with 2-3 known-good resolvers they are not worth delaying the
	// first connection. A 1s MTU probe timeout halves the worst
	// case per probe round vs upstream's 2s.
	// Record type: default HTTPS (1FT2) — XL filters TXT tunnel
	// queries to public resolvers, SVCB/HTTPS pass (DNSTT-proven).
	switch config.RecordType {
	case 16, 64, 65:
		cfg.RecordType = int(config.RecordType)
	case 0:
		cfg.RecordType = 65
	default:
		return mdconfig.ClientConfig{}, errors.New("masterdns: \"record_type\" must be 0/65 (HTTPS 1FT2), 64 (SVCB 1F) or 16 (TXT), got ", config.RecordType)
	}
	cfg.MicroBurstTestEnabled = false
	cfg.RecheckBurstTestEnabled = false
	cfg.MTUTestTimeout = 1.0
	cfg.MTUTestRetries = 2
	// Download tuning (fix25, phone + VPS proven): download is
	// only pulled by outgoing queries (ACK/ping), so packing up
	// to 8 ACKs per query with duplication 2 contracted the pull
	// ratio to ~0.25 and stalled/burst download (0.85 Mbps,
	// jitter 807 on the phone) while upload was immune.
	// batch=1 + dup=1 keeps one pull per ACK; setup packets keep
	// dup=2 for session-init reliability. MaxDownloadMTU
	// 500 -> 1200: the probed synced download MTU rises to ~833
	// via Cloudflare and 1-resolver download rose ~61% in VPS
	// tests without breaking upload. The ARQ window stays at
	// the upstream 600 (raising it to 4096 made download worse).
	// Per-entry overrides come from config.Tuning (tuning.go).
	cfg.MaxPacketsPerBatch = 1
	cfg.PacketDuplicationCount = 1
	cfg.SetupPacketDuplicationCount = 2
	cfg.MaxDownloadMTU = 1200
	// NACK timing (fix26): upstream defaults (0.1s initial /
	// 1.0s repeat) leave a lost download packet unrequested for
	// up to a second; 0.03/0.4 asks again much sooner. Per-entry
	// overrides: tuning keys nackdelay/nackrep.
	cfg.ARQDataNackInitialDelaySeconds = 0.03
	cfg.ARQDataNackRepeatSeconds = 0.4
	applyTuning(&cfg, config.Tuning)
	// INFO so MTU/session progress is visible in the xray log
	// (forwarded by logWriter; set loglevel=info to see it).
	cfg.LogLevel = "INFO"

	finalized, err := mdconfig.FinalizeClientConfigWithResolvers(cfg, resolvers)
	if err != nil {
		return mdconfig.ClientConfig{}, errors.New("masterdns: invalid settings").Base(err)
	}
	return finalized, nil
}

// NewClient creates a MasterDnsVPN outbound handler from its config
// and immediately pre-warms the tunnel (MTU tests + session init run
// in the background), so by the time the user connects or runs a
// delay test the SOCKS5 listener is usually already up. Previously
// the client started lazily on the first Process call, which put
// the whole startup inside the delay test's 12s budget and timed
// out on mobile networks before a session was even established.
func NewClient(ctx context.Context, config *Config) (*Client, error) {
	if config == nil {
		return nil, errors.New("masterdns: nil config")
	}
	if _, err := buildClientConfig(config); err != nil {
		return nil, err
	}
	c := &Client{config: config, closeCh: make(chan struct{})}
	if err := core.RequireFeatures(ctx, func(pm policy.Manager) error {
		c.policyManager = pm
		return nil
	}); err != nil {
		return nil, err
	}
	c.mu.Lock()
	err := c.startLocked()
	c.mu.Unlock()
	if err != nil {
		// Pre-warm is best-effort: Process retries the start and
		// surfaces the error there if it persists.
		errors.LogWarning(context.Background(), "masterdns: pre-warm start failed (will retry on first connection): ", err)
	}
	return c, nil
}

// startLocked launches the MasterDnsVPN client goroutine plus its
// supervisor if not running yet. Caller must hold c.mu.
func (c *Client) startLocked() error {
	if c.closed {
		return errors.New("masterdns: outbound is closed")
	}
	if c.md != nil {
		return nil // already running (supervisor clears it on death)
	}
	cfg, err := buildClientConfig(c.config)
	if err != nil {
		return err
	}
	md, err := mdclient.BootstrapLoadedConfig(cfg, "")
	if err != nil {
		return errors.New("masterdns: client bootstrap failed").Base(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	c.md = md
	c.cancel = cancel
	c.done = done
	c.runErr = nil
	// Warning severity so the milestones are visible at the app's
	// default loglevel=warning. Domain/resolvers only, never the key.
	errors.LogWarning(context.Background(), "masterdns: starting tunnel (pre-warm): domain=", strings.TrimSpace(c.config.Domain), " resolvers=", cfg.Resolvers, " — MTU test + session init running")
	// Effective tuning after defaults + per-entry overrides +
	// finalize clamps (never the key), so a phone log proves
	// which values actually ran.
	errors.LogWarning(context.Background(), "masterdns: tuning effective: ", tuningSummary(cfg))
	go func() {
		err := md.Run(ctx)
		c.mu.Lock()
		if c.done == done {
			c.runErr = err
		}
		c.mu.Unlock()
		close(done)
	}()
	go c.supervise(md, done)
	go c.logWhenReady(md, done)
	return nil
}

// supervise restarts the client if Run returns while the outbound is
// still open (fatal async-runtime failure; ordinary MTU/session
// failures retry inside Run and never reach here).
func (c *Client) supervise(md *mdclient.Client, done chan struct{}) {
	<-done
	c.mu.Lock()
	if c.closed || c.md != md {
		c.mu.Unlock()
		return
	}
	err := c.runErr
	c.md = nil
	c.cancel = nil
	c.done = nil
	c.mu.Unlock()
	errors.LogWarning(context.Background(), "masterdns: client exited (", err, "), restarting in ", restartDelay)
	select {
	case <-c.closeCh:
		return
	case <-time.After(restartDelay):
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.startLocked(); err != nil && !c.closed {
		errors.LogWarning(context.Background(), "masterdns: restart failed (will retry on next connection): ", err)
	}
}

// logWhenReady logs once when the SOCKS5 listener comes up, i.e. MTU
// tests passed and the session is established.
func (c *Client) logWhenReady(md *mdclient.Client, done chan struct{}) {
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	for {
		if addr := md.SocksAddr(); addr != "" {
			errors.LogWarning(context.Background(), "masterdns: session established, SOCKS5 ready at ", addr)
			return
		}
		select {
		case <-done:
			return
		case <-ticker.C:
		}
	}
}

// socksAddr starts the client if needed (normally already
// pre-warmed) and waits until its SOCKS5 listener is up, returning
// the listener address. If a run dies and the supervisor restarts
// it, the wait simply continues against the new run until the
// timeout; ctx cancellation aborts early.
func (c *Client) socksAddr(ctx context.Context) (string, error) {
	deadline := time.NewTimer(socksReadyTimeout)
	defer deadline.Stop()
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		c.mu.Lock()
		err := c.startLocked()
		md := c.md
		c.mu.Unlock()
		if err != nil {
			return "", err
		}
		if md != nil {
			if addr := md.SocksAddr(); addr != "" {
				return addr, nil
			}
		}
		select {
		case <-ctx.Done():
			return "", errors.New("masterdns: waiting for SOCKS5 listener (tunnel still starting: MTU test/session init)").Base(ctx.Err())
		case <-deadline.C:
			return "", errors.New("masterdns: SOCKS5 listener not ready after ", socksReadyTimeout, " (MTU test/session init still failing? check domain, key, method and resolvers; set loglevel=info for client progress)")
		case <-ticker.C:
		}
	}
}

// dialSOCKS5 dials the local MasterDnsVPN SOCKS5 listener and issues
// a CONNECT to destination. The handshake is written by hand (no
// auth, IPv4/IPv6/domain) to avoid depending on x/net/proxy's
// dialer semantics for a loopback hop.
func dialSOCKS5(ctx context.Context, socksAddr string, destination xnet.Destination) (net.Conn, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", socksAddr)
	if err != nil {
		return nil, errors.New("masterdns: dial local SOCKS5 listener ", socksAddr).Base(err)
	}
	_ = conn.SetDeadline(time.Now().Add(socksHandshakeTimeout))
	if err := socks5Connect(conn, destination); err != nil {
		_ = conn.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

func socks5Connect(conn net.Conn, destination xnet.Destination) error {
	// Greeting: version 5, one method, no-auth.
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		return errors.New("masterdns: SOCKS5 greeting").Base(err)
	}
	var greeting [2]byte
	if _, err := io.ReadFull(conn, greeting[:]); err != nil {
		return errors.New("masterdns: SOCKS5 greeting reply").Base(err)
	}
	if greeting[0] != 0x05 || greeting[1] != 0x00 {
		return errors.New("masterdns: SOCKS5 no-auth rejected, reply ", greeting[0], "/", greeting[1])
	}

	req := []byte{0x05, 0x01, 0x00} // CONNECT, reserved
	switch {
	case destination.Address.Family().IsIP():
		ip := destination.Address.IP()
		if ip4 := ip.To4(); ip4 != nil {
			req = append(req, 0x01)
			req = append(req, ip4...)
		} else {
			req = append(req, 0x04)
			req = append(req, ip.To16()...)
		}
	case destination.Address.Family().IsDomain():
		domain := destination.Address.Domain()
		if len(domain) == 0 || len(domain) > 255 {
			return errors.New("masterdns: invalid destination domain length ", len(domain))
		}
		req = append(req, 0x03, byte(len(domain)))
		req = append(req, domain...)
	default:
		return errors.New("masterdns: unsupported destination address ", destination.Address)
	}
	var port [2]byte
	binary.BigEndian.PutUint16(port[:], destination.Port.Value())
	req = append(req, port[:]...)
	if _, err := conn.Write(req); err != nil {
		return errors.New("masterdns: SOCKS5 CONNECT request").Base(err)
	}

	var head [4]byte
	if _, err := io.ReadFull(conn, head[:]); err != nil {
		return errors.New("masterdns: SOCKS5 CONNECT reply").Base(err)
	}
	if head[0] != 0x05 {
		return errors.New("masterdns: SOCKS5 reply version ", head[0])
	}
	// Drain the bound address + port before checking the status, so a
	// failure reply is consumed the same way as a success.
	var boundLen int
	switch head[3] {
	case 0x01:
		boundLen = 4
	case 0x04:
		boundLen = 16
	case 0x03:
		var l [1]byte
		if _, err := io.ReadFull(conn, l[:]); err != nil {
			return errors.New("masterdns: SOCKS5 CONNECT reply bound domain").Base(err)
		}
		boundLen = int(l[0])
	default:
		return errors.New("masterdns: SOCKS5 reply address type ", head[3])
	}
	if _, err := io.ReadFull(conn, make([]byte, boundLen+2)); err != nil {
		return errors.New("masterdns: SOCKS5 CONNECT reply bound address").Base(err)
	}
	if head[1] != 0x00 {
		return errors.New("masterdns: SOCKS5 CONNECT to ", destination, " failed, reply code ", head[1])
	}
	return nil
}

// Close stops the MasterDnsVPN client and waits for its Run loop to
// finish (bounded, so a wedged tunnel cannot hang core shutdown).
// The supervisor observes closed/closeCh and does not restart it.
func (c *Client) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	close(c.closeCh)
	cancel, done := c.cancel, c.done
	c.mu.Unlock()

	if cancel == nil {
		return nil // never started
	}
	cancel()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		errors.LogWarning(context.Background(), "masterdns: client did not stop within 10s")
	}
	return nil
}

// Process implements proxy.Outbound.Process.
func (c *Client) Process(ctx context.Context, link *transport.Link, dialer internet.Dialer) error {
	outbounds := session.OutboundsFromContext(ctx)
	ob := outbounds[len(outbounds)-1]
	if !ob.Target.IsValid() {
		return errors.New("masterdns: target not specified.")
	}
	ob.Name = "masterdns"
	ob.CanSpliceCopy = 2
	destination := ob.Target

	if destination.Network == xnet.Network_UDP {
		// General UDP via UDP-over-TCP to the server-side relay.
		// See udp.go and the package comment.
		return c.processUDP(ctx, link, destination)
	}

	socksAddr, err := c.socksAddr(ctx)
	if err != nil {
		return err
	}
	conn, err := dialSOCKS5(ctx, socksAddr, destination)
	if err != nil {
		return errors.New("masterdns: connect to ", destination).Base(err)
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
		return errors.New("masterdns: connection ends").Base(err)
	}
	return nil
}
