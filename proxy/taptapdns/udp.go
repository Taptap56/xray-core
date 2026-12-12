package taptapdns

// General UDP for the TaptapDNS outbound.
//
// Unlike MasterDnsVPN (whose SOCKS5 UDP ASSOCIATE only forwarded
// DNS, forcing a server-side UDP-over-TCP relay), the TaptapDNS
// server's SOCKS5 endpoint relays general UDP natively: one smux
// stream carries length-framed SOCKS5 UDP datagrams in both
// directions, one association multiplexing every destination of
// that xray UDP link, like a SOCKS5 UDP association. No relay
// process and no relay address to derive.
//
//	frame: [length 2B BE][SOCKS5 UDP datagram]
//	datagram: [RSV 2B][FRAG 1B][ATYP][ADDR][PORT 2B][payload]
//
// Client->server frames carry the datagram's destination;
// server->client frames carry the reply's source.
//
// Limits, by design: payloads over MaxUDPPayload are dropped (DNS
// and game traffic is far below it; the tunnel MTU makes huge
// datagrams impractical anyway), and UDP/443 (QUIC) is dropped by
// default (tuning blockquic=0 to allow) so browsers fall back to
// TCP instead of stalling on a DNS-tunnel QUIC path.

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/signal"
	"github.com/xtls/xray-core/common/task"
	"github.com/xtls/xray-core/proxy/taptapdns/internal/socks5"
	"github.com/xtls/xray-core/transport"
)

// MaxUDPPayload caps one datagram in either direction.
const MaxUDPPayload = 16384

// handshakeTimeout bounds the SOCKS5 CONNECT / UDP ASSOCIATE
// handshake at the server: it is a full tunnel round trip (the
// server connects to the destination before replying), not a
// loopback exchange.
const handshakeTimeout = 60 * time.Second

// writeUDPFrame writes one length-framed SOCKS5 UDP datagram for
// address:port. Payloads over MaxUDPPayload are rejected, never
// truncated.
func writeUDPFrame(w io.Writer, address xnet.Address, port uint16, payload []byte) error {
	if len(payload) > MaxUDPPayload {
		return fmt.Errorf("taptapdns: UDP payload %d bytes exceeds %d", len(payload), MaxUDPPayload)
	}
	host := address.String()
	if len(host) == 0 || len(host) > 255 {
		return fmt.Errorf("taptapdns: invalid UDP destination %v", address)
	}
	datagram := socks5.BuildUDPHeader(host, port)
	datagram = append(datagram, payload...)
	frame := make([]byte, 2, 2+len(datagram))
	binary.BigEndian.PutUint16(frame, uint16(len(datagram)))
	frame = append(frame, datagram...)
	_, err := w.Write(frame)
	return err
}

// readUDPFrame reads one length-framed SOCKS5 UDP datagram,
// returning its source address/port and payload. Oversized frames
// are an error (the stream is desynchronised or hostile; callers
// close it).
func readUDPFrame(r io.Reader) (xnet.Address, uint16, []byte, error) {
	var lb [2]byte
	if _, err := io.ReadFull(r, lb[:]); err != nil {
		return nil, 0, nil, err
	}
	n := int(binary.BigEndian.Uint16(lb[:]))
	if n > MaxUDPPayload+3+1+255+2 {
		return nil, 0, nil, fmt.Errorf("taptapdns: UDP frame %d bytes exceeds limit", n)
	}
	datagram := make([]byte, n)
	if _, err := io.ReadFull(r, datagram); err != nil {
		return nil, 0, nil, err
	}
	host, port, hdrLen, err := socks5.ParseUDPHeader(datagram)
	if err != nil {
		return nil, 0, nil, fmt.Errorf("taptapdns: bad UDP datagram header: %w", err)
	}
	payload := datagram[hdrLen:]
	if len(payload) > MaxUDPPayload {
		return nil, 0, nil, fmt.Errorf("taptapdns: UDP payload %d bytes exceeds %d", len(payload), MaxUDPPayload)
	}
	return xnet.ParseAddress(host), port, payload, nil
}

// processUDP carries one xray UDP link over a server UDP
// association stream.
func (c *Client) processUDP(ctx context.Context, link *transport.Link, destination xnet.Destination) error {
	sess, err := c.waitSession(ctx)
	if err != nil {
		return err
	}
	dialCtx, cancel := context.WithTimeout(ctx, handshakeTimeout)
	conn, err := sess.DialUDP(dialCtx)
	cancel()
	if err != nil {
		return errors.New("taptapdns: UDP ASSOCIATE at server failed").Base(err)
	}
	defer conn.Close()
	errors.LogInfo(ctx, "taptapdns: UDP association open for ", destination)

	p := c.policyManager.ForLevel(0)
	ctx, cancel = context.WithCancel(ctx)
	defer cancel()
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
				if c.clientCfg.BlockQUIC && dest.Port.Value() == 443 {
					b.Release()
					continue // QUIC: drop so clients fall back to TCP
				}
				if len(payload) > MaxUDPPayload {
					errors.LogWarning(ctx, "taptapdns: dropping oversized UDP packet to ", dest, " (", len(payload), " bytes)")
					b.Release()
					continue
				}
				// Copy: b is released right after the write, and
				// writeUDPFrame writes synchronously, so Bytes()
				// is safe to pass directly.
				err = writeUDPFrame(conn, dest.Address, dest.Port.Value(), payload)
				b.Release()
				if err != nil {
					return errors.New("taptapdns: UDP write").Base(err)
				}
			}
		}
	}

	responseFunc := func() error {
		defer timer.SetTimeout(p.Timeouts.UplinkOnly)
		for {
			address, port, payload, err := readUDPFrame(conn)
			if err != nil {
				return err
			}
			timer.Update()
			b := buf.FromBytes(payload)
			src := xnet.UDPDestination(address, xnet.Port(port))
			b.UDP = &src
			if err := link.Writer.WriteMultiBuffer(buf.MultiBuffer{b}); err != nil {
				return err
			}
		}
	}

	responseDonePost := task.OnSuccess(responseFunc, task.Close(link.Writer))
	if err := task.Run(ctx, requestFunc, responseDonePost); err != nil {
		return errors.New("taptapdns: UDP connection ends").Base(err)
	}
	return nil
}
