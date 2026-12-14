// Package openvpn implements an OpenVPN-over-UDP outbound client
// on github.com/sagernet/sing-openvpn, with Xray's built-in
// TCP/IP stack (the same netstack the WireGuard outbound uses) as
// the tunnel device: packets the stack emits go into the tunnel,
// packets from the tunnel go into the stack, and TCP/UDP
// destinations are dialed through the stack.
//
// The tunnel is started lazily on the first Process call; the
// stack is (re)built when the server pushes the tunnel
// configuration (local addresses), so a renegotiation that changes
// the local address drops existing stack connections.
//
// Settings beyond address/port/username/password live in params
// ("key=value;key=value"): ca, cert, key, tls_auth, tls_crypt and
// static_key take PEM text with literal \n escapes, or
// base64-of-PEM. cipher, ciphers (comma separated), auth, mtu,
// mode (tls|static_key), key_direction, pull (default 1),
// local_address (static_key / no-push), remote_cert_tls,
// verify_x509_type, connect_timeout (seconds).
package openvpn

import (
	"context"
	"encoding/base64"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	singopenvpn "github.com/sagernet/sing-openvpn"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/signal"
	"github.com/xtls/xray-core/common/task"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/proxy/internal/quicdial"
	"github.com/xtls/xray-core/proxy/wireguard"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet"
	"golang.zx2c4.com/wireguard/tun"
)

func init() {
	common.Must(common.RegisterConfig((*Config)(nil), func(ctx context.Context, config interface{}) (interface{}, error) {
		return NewClient(ctx, config.(*Config))
	}))
}

// Client is an OpenVPN outbound handler.
type Client struct {
	config        *Config
	params        map[string]string
	policyManager policy.Manager

	mu       sync.Mutex
	dialer   internet.Dialer
	ovpn     *singopenvpn.Client
	tnet     *wireguard.Net
	stackKey string
	pumpStop context.CancelFunc
	closed   bool
}

// NewClient validates the config; the tunnel starts lazily.
func NewClient(ctx context.Context, config *Config) (*Client, error) {
	if config == nil {
		return nil, errors.New("openvpn: nil config")
	}
	if config.Address == "" {
		return nil, errors.New("openvpn: address is required")
	}
	c := &Client{config: config, params: quicdial.ParseParams(config.Params)}
	if err := core.RequireFeatures(ctx, func(pm policy.Manager) error {
		c.policyManager = pm
		return nil
	}); err != nil {
		return nil, err
	}
	return c, nil
}

// Close stops the tunnel and the packet pumps.
func (c *Client) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closed = true
	if c.pumpStop != nil {
		c.pumpStop()
		c.pumpStop = nil
	}
	if c.ovpn != nil {
		err := c.ovpn.Close()
		c.ovpn = nil
		return err
	}
	return nil
}

// material decodes a PEM-ish params value: literal \n escapes are
// expanded; a value without a PEM header is tried as base64.
func material(v string) singopenvpn.Material {
	if v == "" {
		return singopenvpn.Material{}
	}
	if strings.Contains(v, "-----BEGIN") {
		return singopenvpn.Material{Content: []byte(strings.ReplaceAll(v, `\n`, "\n"))}
	}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding} {
		if b, err := enc.DecodeString(v); err == nil {
			return singopenvpn.Material{Content: b}
		}
	}
	return singopenvpn.Material{Content: []byte(v)}
}

func (c *Client) clientOptions() singopenvpn.ClientOptions {
	p := c.params
	port := c.config.Port
	if port == 0 {
		port = 1194
	}
	mode := p["mode"]
	if mode == "" {
		mode = singopenvpn.ModeTLS
	}
	username := c.config.Username
	if username == "" {
		username = p["username"]
	}
	password := c.config.Password
	if password == "" {
		password = p["password"]
	}
	opts := singopenvpn.ClientOptions{
		Mode: mode,
		Transport: singopenvpn.ClientTransportOptions{
			Remotes: []singopenvpn.Remote{{
				Host:     c.config.Address,
				Port:     uint16(port),
				Protocol: "udp",
			}},
			Protocol:    "udp",
			DialContext: c.dialContext,
		},
		// TLS fields are filled below only in TLS mode:
		// sing-openvpn rejects them in static_key mode.
		Authentication: singopenvpn.ClientAuthenticationOptions{
			Username: username,
			Password: password,
		},
		Pull: singopenvpn.ClientPullOptions{
			Enabled: p["pull"] != "0" && mode == singopenvpn.ModeTLS,
		},
		StaticKey: material(p["static_key"]),
	}
	if mode == singopenvpn.ModeTLS {
		opts.TLS = singopenvpn.ClientTLSOptions{
			CertificateAuthority: material(p["ca"]),
			Certificate:          material(p["cert"]),
			Key:                  material(p["key"]),
			Auth:                 material(p["tls_auth"]),
			Crypt:                material(p["tls_crypt"]),
			VerifyX509Name:       c.config.Sni,
			VerifyX509Type:       p["verify_x509_type"],
			RemoteCertificateTLS: p["remote_cert_tls"],
		}
		if pin := c.config.PinnedPeerCertSha256; pin != "" {
			opts.TLS.PeerFingerprint = []string{pin}
		}
	}
	if v := p["cipher"]; v != "" {
		opts.DataChannel.Cipher = v
	}
	if v := p["ciphers"]; v != "" {
		opts.DataChannel.Ciphers = strings.Split(v, ",")
	}
	if v := p["auth"]; v != "" {
		opts.DataChannel.Auth = v
	}
	if v, err := strconv.Atoi(p["mtu"]); err == nil && v > 0 {
		opts.DataChannel.MTU = uint32(v)
	}
	if v, err := strconv.Atoi(p["key_direction"]); err == nil {
		opts.KeyDirection = v
	}
	if v := p["local_address"]; v != "" {
		if prefix, err := netip.ParsePrefix(v); err == nil {
			opts.Tunnel.LocalAddress = []netip.Prefix{prefix}
		} else if addr, err := netip.ParseAddr(v); err == nil {
			opts.Tunnel.LocalAddress = []netip.Prefix{netip.PrefixFrom(addr, addr.BitLen())}
		}
	}
	opts.OnTunnelConfiguration = func(event singopenvpn.TunnelConfigurationEvent) error {
		c.applyTunnelConfiguration(event.Configuration)
		return nil
	}
	return opts
}

// dialContext is sing-openvpn's transport dial: it goes through
// the core dialer captured from Process, so dialerProxy and socket
// settings apply to the UDP socket.
func (c *Client) dialContext(ctx context.Context, network, address string) (xnet.Conn, error) {
	c.mu.Lock()
	dialer := c.dialer
	c.mu.Unlock()
	if dialer == nil {
		return nil, errors.New("openvpn: no dialer yet")
	}
	dest, err := xnet.ParseDestination("udp:" + address)
	if err != nil {
		return nil, err
	}
	return dialer.Dial(ctx, dest)
}

// ensureStarted starts the tunnel (once) and waits until it is
// ready and the netstack exists.
func (c *Client) ensureStarted(ctx context.Context, dialer internet.Dialer) (*wireguard.Net, error) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil, errors.New("openvpn: outbound is closed")
	}
	c.dialer = dialer
	if c.ovpn == nil {
		ovpn, err := singopenvpn.NewClient(c.clientOptions())
		if err != nil {
			c.mu.Unlock()
			return nil, errors.New("openvpn: ").Base(err)
		}
		if err := ovpn.Start(); err != nil {
			c.mu.Unlock()
			return nil, errors.New("openvpn: start").Base(err)
		}
		c.ovpn = ovpn
	}
	ovpn := c.ovpn
	c.mu.Unlock()

	timeout := 30 * time.Second
	if v, err := strconv.Atoi(c.params["connect_timeout"]); err == nil && v > 0 {
		timeout = time.Duration(v) * time.Second
	}
	waitCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if err := ovpn.WaitReady(waitCtx); err != nil {
		return nil, errors.New("openvpn: tunnel not ready").Base(err)
	}
	c.applyTunnelConfiguration(ovpn.TunnelConfiguration())

	c.mu.Lock()
	defer c.mu.Unlock()
	if c.tnet == nil {
		return nil, errors.New("openvpn: server pushed no local address (set params local_address)")
	}
	return c.tnet, nil
}

// applyTunnelConfiguration (re)builds the netstack when the local
// addresses change and (re)starts the packet pumps.
func (c *Client) applyTunnelConfiguration(conf singopenvpn.TunnelConfiguration) {
	var addrs []netip.Addr
	for _, prefix := range append(conf.LocalIPv4, conf.LocalIPv6...) {
		addrs = append(addrs, prefix.Addr())
	}
	if len(addrs) == 0 {
		if v := c.params["local_address"]; v != "" {
			if prefix, err := netip.ParsePrefix(v); err == nil {
				addrs = append(addrs, prefix.Addr())
			} else if addr, err := netip.ParseAddr(v); err == nil {
				addrs = append(addrs, addr)
			}
		}
	}
	if len(addrs) == 0 {
		return
	}
	keyParts := make([]string, len(addrs))
	for i, a := range addrs {
		keyParts[i] = a.String()
	}
	key := strings.Join(keyParts, ",")

	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || c.ovpn == nil || key == c.stackKey {
		return
	}
	mtu := int(conf.TunMTU)
	if mtu <= 0 {
		mtu = 1500
	}
	dns := conf.DNS
	if len(dns) == 0 {
		dns = []netip.Addr{netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("1.0.0.1")}
	}
	dev, tnet, err := wireguard.CreateNetTUN(addrs, dns, mtu, nil)
	if err != nil {
		errors.LogWarningInner(context.Background(), err, "openvpn: create netstack")
		return
	}
	if c.pumpStop != nil {
		c.pumpStop()
	}
	pumpCtx, pumpStop := context.WithCancel(context.Background())
	c.pumpStop = pumpStop
	c.tnet = tnet
	c.stackKey = key
	ovpn := c.ovpn
	go pumpStackToTunnel(pumpCtx, dev, ovpn)
	go pumpTunnelToStack(pumpCtx, dev, ovpn)
}

// pumpStackToTunnel forwards IP packets from the netstack into
// the OpenVPN tunnel.
func pumpStackToTunnel(ctx context.Context, dev tun.Device, ovpn *singopenvpn.Client) {
	bufs := make([][]byte, dev.BatchSize())
	for i := range bufs {
		bufs[i] = make([]byte, 65536)
	}
	sizes := make([]int, len(bufs))
	for {
		n, err := dev.Read(bufs, sizes, 0)
		if err != nil {
			return
		}
		for i := 0; i < n; i++ {
			if err := ovpn.WriteDataPacket(bufs[i][:sizes[i]]); err != nil {
				select {
				case <-ctx.Done():
					return
				default:
				}
			}
		}
		select {
		case <-ctx.Done():
			return
		default:
		}
	}
}

// pumpTunnelToStack forwards IP packets from the tunnel into the
// netstack.
func pumpTunnelToStack(ctx context.Context, dev tun.Device, ovpn *singopenvpn.Client) {
	for {
		packet, err := ovpn.ReadDataPacket(ctx)
		if err != nil {
			return
		}
		if len(packet) == 0 {
			continue
		}
		_, _ = dev.Write([][]byte{packet}, 0)
	}
}

// Process implements proxy.Outbound.Process.
func (c *Client) Process(ctx context.Context, link *transport.Link, dialer internet.Dialer) error {
	outbounds := session.OutboundsFromContext(ctx)
	ob := outbounds[len(outbounds)-1]
	if !ob.Target.IsValid() {
		return errors.New("openvpn: target not specified")
	}
	ob.Name = "openvpn"
	ob.CanSpliceCopy = 3

	tnet, err := c.ensureStarted(ctx, dialer)
	if err != nil {
		return err
	}

	p := c.policyManager.ForLevel(0)
	ctx, cancel := context.WithCancel(ctx)
	timer := signal.CancelAfterInactivity(ctx, func() {
		cancel()
	}, p.Timeouts.ConnectionIdle)

	var reader buf.Reader
	var writer buf.Writer
	switch ob.Target.Network {
	case xnet.Network_TCP:
		var conn xnet.Conn
		if p.Timeouts.Handshake != 0 {
			timeoutCtx, timeoutCancel := context.WithTimeout(ctx, p.Timeouts.Handshake)
			conn, err = tnet.DialContext(timeoutCtx, "tcp", ob.Target.NetAddr())
			timeoutCancel()
		} else {
			conn, err = tnet.Dial("tcp", ob.Target.NetAddr())
		}
		if err != nil {
			return errors.New("openvpn: failed to create TCP connection").Base(err)
		}
		defer conn.Close()
		reader = buf.NewReader(conn)
		writer = buf.NewWriter(conn)
	case xnet.Network_UDP:
		conn, err := tnet.Dial("udp", ob.Target.NetAddr())
		if err != nil {
			return errors.New("openvpn: failed to create UDP connection").Base(err)
		}
		defer conn.Close()
		udpConn := &wireguard.UDPConnClient{
			PacketConn: conn.(*xnet.PacketConnWrapper).PacketConn,
			Dest:       conn.RemoteAddr().(*xnet.UDPAddr),
		}
		reader = udpConn
		writer = udpConn
	default:
		return errors.New("openvpn: unsupported network ", ob.Target.Network)
	}

	requestFunc := func() error {
		defer timer.SetTimeout(p.Timeouts.DownlinkOnly)
		return buf.Copy(link.Reader, writer, buf.UpdateActivity(timer))
	}
	responseFunc := func() error {
		defer timer.SetTimeout(p.Timeouts.UplinkOnly)
		return buf.Copy(reader, link.Writer, buf.UpdateActivity(timer))
	}
	responseDonePost := task.OnSuccess(responseFunc, task.Close(link.Writer))
	if err := task.Run(ctx, requestFunc, responseDonePost); err != nil {
		return errors.New("openvpn: connection ends").Base(err)
	}
	return nil
}
