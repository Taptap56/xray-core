// Package masterdns implements a MasterDnsVPN outbound for Xray.
//
// The MasterDnsVPN client (vendored under ./internal, see NOTICE.md)
// runs in-process: on the first Process call it is started lazily in
// a goroutine, performs its MTU tests and session init against the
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
// Limitations:
//   - TCP only. Upstream's SOCKS5 UDP ASSOCIATE only forwards DNS
//     (port 53) queries through its local DNS path, not general UDP,
//     so UDP destinations are rejected with a clear error instead of
//     being silently dropped. (DNS itself is served by Xray's own
//     DNS outbound, not by this handler.)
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
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet"
)

func init() {
	common.Must(common.RegisterConfig((*Config)(nil), func(ctx context.Context, config interface{}) (interface{}, error) {
		c, err := NewClient(ctx, config.(*Config))
		if err != nil {
			return nil, err
		}
		return c, nil
	}))
}

// socksReadyTimeout bounds how long the first Process call waits for
// the MasterDnsVPN client to finish MTU tests + session init and open
// its SOCKS5 listener. DNS tunnels are slow to start; 60s matches the
// order of magnitude of upstream's own retry budgets.
const socksReadyTimeout = 60 * time.Second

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

	mu     sync.Mutex
	md     *mdclient.Client
	cancel context.CancelFunc
	done   chan error // receives md.Run's result, buffered 1
	closed bool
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
		resolvers = []string{"1.1.1.1"}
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
	cfg.RuntimeStatsIntervalSeconds = 0
	cfg.FDControlUnixSocket = "" // see package comment: app bypasses TUN
	cfg.LogLevel = "WARN"        // upstream logger writes to stdout; keep it quiet

	finalized, err := mdconfig.FinalizeClientConfigWithResolvers(cfg, resolvers)
	if err != nil {
		return mdconfig.ClientConfig{}, errors.New("masterdns: invalid settings").Base(err)
	}
	return finalized, nil
}

// NewClient creates a MasterDnsVPN outbound handler from its config.
// It validates the settings but does not start the tunnel yet: the
// MasterDnsVPN client starts lazily on the first Process call.
func NewClient(ctx context.Context, config *Config) (*Client, error) {
	if config == nil {
		return nil, errors.New("masterdns: nil config")
	}
	if _, err := buildClientConfig(config); err != nil {
		return nil, err
	}
	c := &Client{config: config}
	if err := core.RequireFeatures(ctx, func(pm policy.Manager) error {
		c.policyManager = pm
		return nil
	}); err != nil {
		return nil, err
	}
	return c, nil
}

// startLocked launches the MasterDnsVPN client goroutine if it is not
// running yet. Caller must hold c.mu.
func (c *Client) startLocked() error {
	if c.closed {
		return errors.New("masterdns: outbound is closed")
	}
	if c.md != nil {
		select {
		case err := <-c.done:
			// Previous run died (e.g. async runtime failed to launch);
			// fall through and restart it.
			errors.LogWarning(context.Background(), "masterdns: client exited, restarting: ", err)
			c.md = nil
			c.cancel = nil
			c.done = nil
		default:
			return nil // already running
		}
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
	done := make(chan error, 1)
	c.md = md
	c.cancel = cancel
	c.done = done
	go func() { done <- md.Run(ctx) }()
	return nil
}

// socksAddr starts the client if needed and waits until its SOCKS5
// listener is up, returning the listener address. The listener only
// opens after MTU tests + session init, hence the long timeout; the
// wait also aborts early if the client goroutine dies or ctx ends.
func (c *Client) socksAddr(ctx context.Context) (string, error) {
	c.mu.Lock()
	err := c.startLocked()
	md, done := c.md, c.done
	c.mu.Unlock()
	if err != nil {
		return "", err
	}

	deadline := time.NewTimer(socksReadyTimeout)
	defer deadline.Stop()
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		if addr := md.SocksAddr(); addr != "" {
			return addr, nil
		}
		select {
		case err := <-done:
			// Put the result back so Close/next start observe the
			// same dead run instead of a drained channel.
			done <- err
			if err != nil {
				return "", errors.New("masterdns: client exited before SOCKS5 listener was ready").Base(err)
			}
			return "", errors.New("masterdns: client exited before SOCKS5 listener was ready")
		case <-ctx.Done():
			return "", errors.New("masterdns: waiting for SOCKS5 listener").Base(ctx.Err())
		case <-deadline.C:
			return "", errors.New("masterdns: SOCKS5 listener not ready after ", socksReadyTimeout, " (MTU test/session init still failing? check domain, key, method and resolvers)")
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
func (c *Client) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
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
		// Upstream UDP ASSOCIATE is DNS-only (port 53); there is no
		// general UDP channel. See package comment.
		return errors.New("masterdns: UDP is not supported by the MasterDnsVPN outbound (upstream SOCKS5 UDP ASSOCIATE forwards DNS only)")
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
