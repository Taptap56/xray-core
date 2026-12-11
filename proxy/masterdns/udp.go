package masterdns

// General UDP for the MasterDnsVPN outbound, as UDP-over-TCP.
//
// Upstream MasterDnsVPN's SOCKS5 UDP ASSOCIATE only forwards DNS
// (port 53) through its local DNS path, so there is no general UDP
// channel in the protocol. Instead, a UDP Process call opens a TCP
// stream through the tunnel (SOCKS5 CONNECT) to a small relay
// (cmd/udprelay in this package, run on the server next to
// masterdnsvpn-server) and exchanges length-framed datagrams.
//
// The relay cannot be reached at 127.0.0.1:7301: the MasterDnsVPN
// server refuses CONNECTs to loopback/private destinations
// (SOCKS5 reply code 2, proven live). It must listen on the
// server's public address, and the client derives that address
// from the tunnel domain's NS record (the delegation that points
// at the server, glue A included) — see relayCandidates. The relay
// in turn only accepts streams whose source is the server itself,
// so the public port is not an open relay.
//
//	hello:   client -> "MDNSUDP1\n", relay -> "OK\n"
//	frame:   [addrType 1B][addr][port 2B BE][payloadLen 2B BE][payload]
//	         addrType 1=IPv4 (4B), 4=IPv6 (16B), 3=domain (len 1B + bytes)
//
// Client->relay frames carry the datagram's destination; relay->
// client frames carry the reply's source, so one stream multiplexes
// every destination of that UDP "connection" (xray link), like a
// SOCKS5 UDP association. The relay owns one UDP socket per stream.
//
// Limits, by design: payloads over MaxUDPPayload are dropped (DNS
// and game traffic is far below it; the tunnel MTU makes huge
// datagrams impractical anyway), the relay refuses private/loopback
// destinations, and idle streams are closed by the relay after
// UDPRelayIdleTimeout. UDP only works against servers running the
// relay; elsewhere the CONNECT/hello fails and Process returns a
// clear error while TCP keeps working.

import (
	"bufio"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"github.com/miekg/dns"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/signal"
	"github.com/xtls/xray-core/common/task"
	"github.com/xtls/xray-core/transport"
)

// UDPRelayPort is the relay's TCP port on the MasterDnsVPN server.
const UDPRelayPort = 7301

// UDPRelayAddr is the relay's default listen address. On a server
// whose public IP is NAT-mapped (not on an interface) it must
// listen on 0.0.0.0:7301 instead and rely on its source allowlist;
// see cmd/udprelay.
const UDPRelayAddr = "127.0.0.1:7301"

// UDPHello / UDPHelloReply open a relay stream (protocol check, so
// pointing at some other service on 7301 fails fast and clearly).
const (
	UDPHello      = "MDNSUDP1\n"
	UDPHelloReply = "OK\n"
)

// MaxUDPPayload caps one datagram in either direction.
const MaxUDPPayload = 16384

// UDPRelayIdleTimeout is how long the relay keeps a stream (and its
// UDP socket) with no traffic in either direction.
const UDPRelayIdleTimeout = 180 * time.Second

// UDPFrame is one framed datagram: destination on the way out,
// source on the way back.
type UDPFrame struct {
	Address xnet.Address
	Port    uint16
	Payload []byte
}

// WriteUDPFrame writes one frame. Payloads over MaxUDPPayload are
// rejected, never truncated.
func WriteUDPFrame(w io.Writer, address xnet.Address, port uint16, payload []byte) error {
	if len(payload) > MaxUDPPayload {
		return fmt.Errorf("masterdns: UDP payload %d bytes exceeds %d", len(payload), MaxUDPPayload)
	}
	head := make([]byte, 0, 1+16+2+2)
	switch {
	case address.Family().IsIP():
		if ip4 := address.IP().To4(); ip4 != nil {
			head = append(head, 0x01)
			head = append(head, ip4...)
		} else {
			head = append(head, 0x04)
			head = append(head, address.IP().To16()...)
		}
	case address.Family().IsDomain():
		domain := address.Domain()
		if len(domain) == 0 || len(domain) > 255 {
			return fmt.Errorf("masterdns: invalid UDP destination domain length %d", len(domain))
		}
		head = append(head, 0x03, byte(len(domain)))
		head = append(head, domain...)
	default:
		return fmt.Errorf("masterdns: unsupported UDP address %v", address)
	}
	var tail [4]byte
	binary.BigEndian.PutUint16(tail[0:2], port)
	binary.BigEndian.PutUint16(tail[2:4], uint16(len(payload)))
	head = append(head, tail[:]...)
	if _, err := w.Write(head); err != nil {
		return err
	}
	if len(payload) > 0 {
		if _, err := w.Write(payload); err != nil {
			return err
		}
	}
	return nil
}

// ReadUDPFrame reads one frame. Oversized payloads are an error
// (the stream is desynchronised or hostile; callers close it).
func ReadUDPFrame(r io.Reader) (UDPFrame, error) {
	var frame UDPFrame
	var typeByte [1]byte
	if _, err := io.ReadFull(r, typeByte[:]); err != nil {
		return frame, err
	}
	switch typeByte[0] {
	case 0x01:
		ip := make([]byte, 4)
		if _, err := io.ReadFull(r, ip); err != nil {
			return frame, err
		}
		frame.Address = xnet.IPAddress(net.IP(ip))
	case 0x04:
		ip := make([]byte, 16)
		if _, err := io.ReadFull(r, ip); err != nil {
			return frame, err
		}
		frame.Address = xnet.IPAddress(net.IP(ip))
	case 0x03:
		var l [1]byte
		if _, err := io.ReadFull(r, l[:]); err != nil {
			return frame, err
		}
		if l[0] == 0 {
			return frame, fmt.Errorf("masterdns: empty UDP domain in frame")
		}
		domain := make([]byte, int(l[0]))
		if _, err := io.ReadFull(r, domain); err != nil {
			return frame, err
		}
		frame.Address = xnet.DomainAddress(string(domain))
	default:
		return frame, fmt.Errorf("masterdns: unknown UDP frame address type %d", typeByte[0])
	}
	var tail [4]byte
	if _, err := io.ReadFull(r, tail[:]); err != nil {
		return frame, err
	}
	frame.Port = binary.BigEndian.Uint16(tail[0:2])
	payloadLen := int(binary.BigEndian.Uint16(tail[2:4]))
	if payloadLen > MaxUDPPayload {
		return frame, fmt.Errorf("masterdns: UDP frame payload %d bytes exceeds %d", payloadLen, MaxUDPPayload)
	}
	if payloadLen > 0 {
		frame.Payload = make([]byte, payloadLen)
		if _, err := io.ReadFull(r, frame.Payload); err != nil {
			return frame, err
		}
	}
	return frame, nil
}

// relayCandidates returns relay destinations to try, best first:
// the configured relay address if set, the server public IP derived
// from the domain's NS delegation / ns1.<parent> glue, then
// loopback (for servers that allow it). A candidate that worked
// before is tried first and cached on the Client.
func (c *Client) relayCandidates(ctx context.Context) []xnet.Destination {
	c.mu.Lock()
	cached := c.relayDest
	c.mu.Unlock()
	if cached.IsValid() {
		return []xnet.Destination{cached}
	}
	var candidates []xnet.Destination
	seen := map[string]bool{}
	addDest := func(dest xnet.Destination) {
		if dest.IsValid() && !seen[dest.NetAddr()] {
			seen[dest.NetAddr()] = true
			candidates = append(candidates, dest)
		}
	}
	add := func(ip net.IP) {
		if ip != nil {
			addDest(xnet.TCPDestination(xnet.IPAddress(ip), xnet.Port(UDPRelayPort)))
		}
	}
	if relay := strings.TrimSpace(c.config.Relay); relay != "" {
		if dest, err := parseRelayAddr(relay); err == nil {
			addDest(dest)
		} else {
			errors.LogWarning(ctx, "masterdns: ignoring invalid relay address ", relay, ": ", err)
		}
	}
	for _, ip := range c.resolveServerIPs(ctx) {
		add(ip)
	}
	add(net.ParseIP("127.0.0.1"))
	return candidates
}

// parseRelayAddr parses "ip", "host", "ip:port" or "host:port"
// (default port UDPRelayPort) into a TCP destination. Hostnames are
// kept as domains: the server resolves them when CONNECTing.
func parseRelayAddr(relay string) (xnet.Destination, error) {
	host, portStr, err := net.SplitHostPort(relay)
	if err != nil {
		host, portStr = relay, ""
	}
	host = strings.Trim(host, "[]")
	if host == "" {
		return xnet.Destination{}, fmt.Errorf("empty host")
	}
	port := UDPRelayPort
	if portStr != "" {
		var p int
		if _, err := fmt.Sscanf(portStr, "%d", &p); err != nil || p < 1 || p > 65535 {
			return xnet.Destination{}, fmt.Errorf("invalid port %q", portStr)
		}
		port = p
	}
	return xnet.TCPDestination(xnet.ParseAddress(host), xnet.Port(port)), nil
}

// resolveServerIPs finds the MasterDnsVPN server's public IP(s),
// asking the entry's own resolvers. Order: the domain's NS records
// (glue A/AAAA, else a follow-up query for the NS host) — often
// SERVFAIL in practice, because the tunnel server the domain is
// delegated to is not an authoritative DNS server — then the
// conventional glue host ns1.<parent domain> (and ns.<parent>),
// then the domain's own A/AAAA.
func (c *Client) resolveServerIPs(ctx context.Context) []net.IP {
	domain := strings.TrimSpace(c.config.Domain)
	if domain == "" {
		return nil
	}
	resolvers := c.config.Resolvers
	if len(resolvers) == 0 {
		resolvers = []string{"1.1.1.1", "1.0.0.1", "8.8.8.8"}
	}
	client := &dns.Client{Net: "udp", Timeout: 3 * time.Second}
	query := func(qtype uint16, name string) *dns.Msg {
		for _, resolver := range resolvers {
			addr := strings.TrimSpace(resolver)
			if addr == "" {
				continue
			}
			if _, _, err := net.SplitHostPort(addr); err != nil {
				addr = net.JoinHostPort(addr, "53")
			}
			msg := new(dns.Msg)
			msg.SetQuestion(dns.Fqdn(name), qtype)
			msg.RecursionDesired = true
			resp, _, err := client.ExchangeContext(ctx, msg, addr)
			if err == nil && resp != nil && len(resp.Answer)+len(resp.Extra) > 0 {
				return resp
			}
		}
		return nil
	}
	collectIPs := func(msg *dns.Msg) []net.IP {
		if msg == nil {
			return nil
		}
		var ips []net.IP
		for _, rr := range append(msg.Answer, msg.Extra...) {
			switch rec := rr.(type) {
			case *dns.A:
				ips = append(ips, rec.A)
			case *dns.AAAA:
				ips = append(ips, rec.AAAA)
			}
		}
		return ips
	}

	if resp := query(dns.TypeNS, domain); resp != nil {
		if ips := collectIPs(resp); len(ips) > 0 {
			return ips // glue
		}
		for _, rr := range resp.Answer {
			if ns, ok := rr.(*dns.NS); ok {
				if ips := collectIPs(query(dns.TypeA, ns.Ns)); len(ips) > 0 {
					return ips
				}
				if ips := collectIPs(query(dns.TypeAAAA, ns.Ns)); len(ips) > 0 {
					return ips
				}
			}
		}
	}
	if parent := parentDomain(domain); parent != "" {
		for _, host := range []string{"ns1." + parent, "ns." + parent} {
			if ips := collectIPs(query(dns.TypeA, host)); len(ips) > 0 {
				return ips
			}
		}
	}
	if ips := collectIPs(query(dns.TypeA, domain)); len(ips) > 0 {
		return ips
	}
	return collectIPs(query(dns.TypeAAAA, domain))
}

// parentDomain strips the first label: "mdns.example.com" ->
// "example.com". Returns "" for a bare TLD-ish name.
func parentDomain(domain string) string {
	domain = strings.TrimSuffix(strings.TrimSpace(domain), ".")
	idx := strings.Index(domain, ".")
	if idx < 0 || idx == len(domain)-1 {
		return ""
	}
	return domain[idx+1:]
}

// processUDP carries one xray UDP link over a relay stream.
func (c *Client) processUDP(ctx context.Context, link *transport.Link, destination xnet.Destination) error {
	socksAddr, err := c.socksAddr(ctx)
	if err != nil {
		return err
	}
	var lastErr error
	for _, relayDest := range c.relayCandidates(ctx) {
		err := c.processUDPWithSocks(ctx, link, destination, socksAddr, relayDest)
		if err == nil {
			return nil
		}
		lastErr = err
		// Only a failed relay CONNECT/hello is worth retrying on
		// the next candidate; once a stream was open, its error is
		// the connection's error. processUDPWithSocks marks the
		// former with errRelayConnect.
		if !isRelayConnectError(err) {
			return err
		}
		errors.LogWarning(ctx, "masterdns: UDP relay candidate ", relayDest, " failed: ", err)
	}
	return errors.New("masterdns: UDP relay unreachable through tunnel (is masterdns-udprelay running on the server?)").Base(lastErr)
}

type relayConnectError struct{ err error }

func (e relayConnectError) Error() string { return e.err.Error() }
func (e relayConnectError) Unwrap() error { return e.err }

func isRelayConnectError(err error) bool {
	_, ok := err.(relayConnectError)
	return ok
}

// processUDPWithSocks is processUDP against one relay destination
// with the SOCKS5 listener address already known (split out for
// tests). CONNECT/hello failures return relayConnectError.
func (c *Client) processUDPWithSocks(ctx context.Context, link *transport.Link, destination xnet.Destination, socksAddr string, relayDest xnet.Destination) error {
	conn, err := dialSOCKS5(ctx, socksAddr, relayDest)
	if err != nil {
		return relayConnectError{errors.New("masterdns: UDP relay connect to ", relayDest, " through tunnel failed").Base(err)}
	}
	defer conn.Close()

	// Hello handshake, bounded like the SOCKS5 handshake: it is a
	// full tunnel round trip.
	_ = conn.SetDeadline(time.Now().Add(socksHandshakeTimeout))
	if _, err := io.WriteString(conn, UDPHello); err != nil {
		return relayConnectError{errors.New("masterdns: UDP relay hello").Base(err)}
	}
	reader := bufio.NewReader(conn)
	reply, err := reader.ReadString('\n')
	if err != nil {
		return relayConnectError{errors.New("masterdns: UDP relay hello reply").Base(err)}
	}
	if reply != UDPHelloReply {
		return relayConnectError{errors.New("masterdns: UDP relay at ", relayDest, " answered ", reply, " — not a masterdns-udprelay")}
	}
	_ = conn.SetDeadline(time.Time{})
	c.mu.Lock()
	c.relayDest = relayDest
	c.mu.Unlock()
	errors.LogInfo(ctx, "masterdns: UDP relay stream open via ", relayDest, " for ", destination)

	p := c.policyManager.ForLevel(0)
	ctx, cancel := context.WithCancel(ctx)
	timer := signal.CancelAfterInactivity(ctx, func() {
		cancel()
	}, p.Timeouts.ConnectionIdle)

	requestFunc := func() error {
		defer timer.SetTimeout(p.Timeouts.DownlinkOnly)
		for {
			mb, err := link.Reader.ReadMultiBuffer()
			if err != nil {
				buf.ReleaseMulti(mb)
				return err
			}
			timer.Update()
			for _, b := range mb {
				dest := destination
				if b.UDP != nil {
					dest = *b.UDP
				}
				payload := b.Bytes()
				if len(payload) > MaxUDPPayload {
					errors.LogWarning(ctx, "masterdns: dropping oversized UDP packet to ", dest, " (", len(payload), " bytes)")
					b.Release()
					continue
				}
				// Copy: b is released right after the write, and
				// WriteUDPFrame writes synchronously, so Bytes()
				// is safe to pass directly.
				err = WriteUDPFrame(conn, dest.Address, dest.Port.Value(), payload)
				b.Release()
				if err != nil {
					return errors.New("masterdns: UDP relay write").Base(err)
				}
			}
		}
	}

	responseFunc := func() error {
		defer timer.SetTimeout(p.Timeouts.UplinkOnly)
		for {
			frame, err := ReadUDPFrame(reader)
			if err != nil {
				return err
			}
			timer.Update()
			b := buf.FromBytes(frame.Payload)
			src := xnet.UDPDestination(frame.Address, xnet.Port(frame.Port))
			b.UDP = &src
			if err := link.Writer.WriteMultiBuffer(buf.MultiBuffer{b}); err != nil {
				return err
			}
		}
	}

	responseDonePost := task.OnSuccess(responseFunc, task.Close(link.Writer))
	if err := task.Run(ctx, requestFunc, responseDonePost); err != nil {
		return errors.New("masterdns: UDP connection ends").Base(err)
	}
	return nil
}
