// Package quicdial holds the pieces the TUIC and Juicity outbounds
// share: settings validation helpers, the TLS client config (SNI,
// ALPN, pinned peer certificate), and dialing one QUIC connection
// over the UDP socket the core's dialer hands out (so socket
// settings and dialerProxy chaining keep working).
package quicdial

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	gotls "crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"net"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/apernet/quic-go"
	"github.com/xtls/xray-core/common/errors"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/net/cnc"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/hysteria/congestion"
	"github.com/xtls/xray-core/transport/internet/hysteria/congestion/bbr"
)

// Settings is the validated form of the fields TUIC and Juicity
// configs have in common.
type Settings struct {
	Address    string
	Port       uint32
	UUID       [16]byte
	Password   string
	SNI        string
	Pin        []byte // SHA-256 of the peer leaf cert DER, nil = verify roots
	Congestion string
	ALPN       []string
	Params     map[string]string
}

// ParseParams parses a "key=value;key=value" tuning string. Keys are
// lower-cased; a key without "=" gets the value "1".
func ParseParams(s string) map[string]string {
	out := make(map[string]string)
	for _, part := range strings.Split(s, ";") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		k, v, ok := strings.Cut(part, "=")
		if !ok {
			v = "1"
		}
		out[strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(v)
	}
	return out
}

// ParamBool reads a boolean tuning key ("1"/"true"/"yes"/"on").
func (s *Settings) ParamBool(key string) bool {
	switch strings.ToLower(s.Params[key]) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

// ParamInt reads an integer tuning key, or def when unset/invalid.
func (s *Settings) ParamInt(key string, def int) int {
	if v, err := strconv.Atoi(s.Params[key]); err == nil {
		return v
	}
	return def
}

// ParseUUID parses a canonical UUID (with or without dashes/braces).
func ParseUUID(s string) ([16]byte, error) {
	var out [16]byte
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, "{")
	s = strings.TrimSuffix(s, "}")
	s = strings.ReplaceAll(s, "-", "")
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 16 {
		return out, errors.New("invalid UUID: ", s)
	}
	copy(out[:], b)
	return out, nil
}

// ParsePin parses a pinnedPeerCertSha256 value: 64 hex chars (colons
// allowed) or base64 of the 32-byte hash.
func ParsePin(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, nil
	}
	if b, err := hex.DecodeString(strings.ReplaceAll(s, ":", "")); err == nil && len(b) == sha256.Size {
		return b, nil
	}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if b, err := enc.DecodeString(s); err == nil && len(b) == sha256.Size {
			return b, nil
		}
	}
	return nil, errors.New("pinnedPeerCertSha256 must be the SHA-256 of the peer certificate, hex or base64")
}

// NewSettings validates the common config fields. protoName is used
// in error messages ("tuic", "juicity").
func NewSettings(protoName, address string, port uint32, uuid, password, sni, pin, congestionName string, alpn []string, params string) (*Settings, error) {
	if address == "" {
		return nil, errors.New(protoName, ": address is required")
	}
	if port == 0 || port > 65535 {
		return nil, errors.New(protoName, ": port must be 1-65535")
	}
	id, err := ParseUUID(uuid)
	if err != nil {
		return nil, errors.New(protoName, ": ").Base(err)
	}
	pinBytes, err := ParsePin(pin)
	if err != nil {
		return nil, errors.New(protoName, ": ").Base(err)
	}
	switch strings.ToLower(congestionName) {
	case "", "bbr", "cubic", "new_reno", "reno":
	default:
		return nil, errors.New(protoName, ": unsupported congestion ", congestionName, " (bbr, cubic, new_reno)")
	}
	if len(alpn) == 0 {
		alpn = []string{"h3"}
	}
	return &Settings{
		Address:    address,
		Port:       port,
		UUID:       id,
		Password:   password,
		SNI:        sni,
		Pin:        pinBytes,
		Congestion: strings.ToLower(congestionName),
		ALPN:       alpn,
		Params:     ParseParams(params),
	}, nil
}

// TLSConfig builds the QUIC TLS client config. With a pin, root
// verification is replaced by an exact leaf-hash match (the same
// hash Xray's pinnedPeerCertSha256 uses: SHA-256 of the DER cert).
// Params allow_insecure=1 skips verification entirely (pin wins),
// disable_sni=1 sends no SNI.
func (s *Settings) TLSConfig() *gotls.Config {
	serverName := s.SNI
	if serverName == "" && net.ParseIP(s.Address) == nil {
		serverName = s.Address
	}
	if s.ParamBool("disable_sni") {
		serverName = ""
	}
	conf := &gotls.Config{
		ServerName: serverName,
		NextProtos: s.ALPN,
		MinVersion: gotls.VersionTLS13,
	}
	switch {
	case s.Pin != nil:
		pin := s.Pin
		conf.InsecureSkipVerify = true // replaced by the pin check below
		conf.VerifyPeerCertificate = func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return errors.New("peer presented no certificate")
			}
			sum := sha256.Sum256(rawCerts[0])
			if subtle.ConstantTimeCompare(sum[:], pin) != 1 {
				return errors.New("peer certificate does not match pinnedPeerCertSha256")
			}
			return nil
		}
	case s.ParamBool("allow_insecure"):
		conf.InsecureSkipVerify = true
	}
	return conf
}

// Destination is the UDP destination of the server.
func (s *Settings) Destination() xnet.Destination {
	return xnet.UDPDestination(xnet.ParseAddress(s.Address), xnet.Port(s.Port))
}

// Dial opens one QUIC connection to the server through dialer (the
// internet.Dialer the core passes to Process, so dialerProxy and
// socket settings apply) and applies the congestion setting. The
// returned cleanup closes the transport and the UDP socket; call it
// after the connection dies or when shutting down.
//
// "bbr" (the TUIC/Juicity default) installs the BBR sender the
// hysteria transport uses. "cubic"/"new_reno" keep apernet/quic-go's
// built-in sender: this tree has no separate cubic/reno sender to
// install (hysteria's "reno" is likewise the built-in one).
func (s *Settings) Dial(ctx context.Context, dialer internet.Dialer) (*quic.Conn, func(), error) {
	conn, err := dialer.Dial(ctx, s.Destination())
	if err != nil {
		return nil, nil, errors.New("failed to dial server UDP").Base(err)
	}
	var pktConn net.PacketConn
	var udpAddr net.Addr
	switch c := conn.(type) {
	case *xnet.PacketConnWrapper:
		pktConn = c.PacketConn
		udpAddr = c.RemoteAddr()
	case *cnc.Connection:
		pktConn = &internet.FakePacketConn{Conn: c}
		udpAddr = &net.UDPAddr{IP: []byte{0, 0, 0, 0}}
	default:
		_ = conn.Close()
		return nil, nil, errors.New("unexpected UDP connection type ", reflect.TypeOf(c))
	}
	// A connected UDP socket (what a plain DialUDP or some
	// dialerProxy chains hand out) rejects WriteTo; quic-go needs
	// WriteTo semantics, so adapt it. An unconnected socket (what
	// DialSystem returns) is passed through untouched.
	if conn, ok := pktConn.(net.Conn); ok && conn.RemoteAddr() != nil {
		pktConn = &connectedPacketConn{Conn: conn}
	}
	tr := &quic.Transport{Conn: pktConn}
	cleanup := func() {
		// Close the socket first: Transport.Close waits for its
		// read loop, which only exits when the socket does.
		_ = pktConn.Close()
		_ = tr.Close()
	}
	quicConfig := &quic.Config{
		EnableDatagrams:                true,
		MaxDatagramFrameSize:           65535,
		MaxIdleTimeout:                 30 * time.Second,
		KeepAlivePeriod:                10 * time.Second,
		InitialStreamReceiveWindow:     8388608,
		MaxStreamReceiveWindow:         8388608,
		InitialConnectionReceiveWindow: 8388608 * 5 / 2,
		MaxConnectionReceiveWindow:     8388608 * 5 / 2,
		// The server only ever sends UDP replies (datagrams or uni
		// streams) and stream data we opened; still accept uni
		// streams for TUIC udp_relay_mode=quic replies.
		MaxIncomingUniStreams: 1024,
	}
	qconn, err := tr.Dial(ctx, udpAddr, s.TLSConfig(), quicConfig)
	if err != nil {
		cleanup()
		return nil, nil, errors.New("QUIC dial failed").Base(err)
	}
	if s.Congestion == "" || s.Congestion == "bbr" {
		congestion.UseBBR(qconn, bbr.ProfileStandard)
	}
	return qconn, cleanup, nil
}

// Authenticate sends the TUIC/Juicity authentication command on a
// unidirectional stream: VER, 0x00, UUID, TOKEN where TOKEN is the
// TLS exporter output with label = raw UUID bytes and context = the
// raw password (TUIC v5 uses VER 0x05, Juicity VER 0x00).
func (s *Settings) Authenticate(ctx context.Context, qconn *quic.Conn, version byte) error {
	tlsState := qconn.ConnectionState().TLS
	token, err := tlsState.ExportKeyingMaterial(string(s.UUID[:]), []byte(s.Password), 32)
	if err != nil {
		return errors.New("export auth token").Base(err)
	}
	stream, err := qconn.OpenUniStreamSync(ctx)
	if err != nil {
		return errors.New("open auth stream").Base(err)
	}
	header := make([]byte, 0, 2+16+32)
	header = append(header, version, 0x00)
	header = append(header, s.UUID[:]...)
	header = append(header, token...)
	if _, err := stream.Write(header); err != nil {
		return errors.New("write auth header").Base(err)
	}
	return stream.Close()
}

// SharedConn owns the one QUIC connection an outbound reuses,
// redialing when it dies. Dialing is serialized; the auth command
// runs once per fresh connection via the Authenticate callback.
type SharedConn struct {
	Settings *Settings
	Version  byte // auth command version byte
	// OnConnect, when set, runs after authentication on each fresh
	// connection (e.g. starting datagram/uni-stream readers and the
	// heartbeat). It must not block.
	OnConnect func(qconn *quic.Conn)

	mu      sync.Mutex
	conn    *quic.Conn
	cleanup func()
	closed  bool
}

// Get returns the live connection, dialing (and authenticating) a
// new one when there is none or the old one is dead.
func (c *SharedConn) Get(ctx context.Context, dialer internet.Dialer) (*quic.Conn, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil, errors.New("outbound is closed")
	}
	if c.conn != nil {
		select {
		case <-c.conn.Context().Done():
			c.cleanup()
			c.conn = nil
			c.cleanup = nil
		default:
			return c.conn, nil
		}
	}
	qconn, cleanup, err := c.Settings.Dial(ctx, dialer)
	if err != nil {
		return nil, err
	}
	if err := c.Settings.Authenticate(ctx, qconn, c.Version); err != nil {
		_ = qconn.CloseWithError(0, "")
		cleanup()
		return nil, err
	}
	c.conn = qconn
	c.cleanup = cleanup
	if c.OnConnect != nil {
		c.OnConnect(qconn)
	}
	return qconn, nil
}

// Close shuts the shared connection down for good.
func (c *SharedConn) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closed = true
	if c.conn != nil {
		_ = c.conn.CloseWithError(0, "")
		c.cleanup()
		c.conn = nil
		c.cleanup = nil
	}
	return nil
}

// connectedPacketConn adapts a connected UDP socket to the
// PacketConn shape quic-go expects.
type connectedPacketConn struct {
	net.Conn
}

func (c *connectedPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	n, err := c.Conn.Read(p)
	return n, c.Conn.RemoteAddr(), err
}

func (c *connectedPacketConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	return c.Conn.Write(p)
}
