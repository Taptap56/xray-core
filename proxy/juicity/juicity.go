// Package juicity implements a Juicity outbound client
// (https://github.com/juicity/juicity docs/spec_en.md) on the
// apernet/quic-go already in the tree.
//
// One shared QUIC connection carries everything: authentication on
// a unidirectional stream (version 0, same TLS-exporter token as
// TUIC), one bidirectional stream per TCP connection, and one
// bidirectional stream per UDP association carrying
// [proxy header][length][payload] frames in both directions. The
// connection is dialed lazily through the core's dialer and
// redialed when it dies.
package juicity

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"sync"

	"github.com/apernet/quic-go"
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
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet"
)

const (
	version    = 0x00
	networkTCP = 1
	networkUDP = 3
	addrIPv4   = 0
	addrIPv6   = 1
	addrDomain = 2
)

func init() {
	common.Must(common.RegisterConfig((*Config)(nil), func(ctx context.Context, config interface{}) (interface{}, error) {
		return NewClient(ctx, config.(*Config))
	}))
}

// Client is a Juicity outbound handler.
type Client struct {
	settings      *quicdial.Settings
	policyManager policy.Manager
	shared        *quicdial.SharedConn
}

// NewClient validates the config; the QUIC connection is dialed
// lazily on the first Process call.
func NewClient(ctx context.Context, config *Config) (*Client, error) {
	if config == nil {
		return nil, errors.New("juicity: nil config")
	}
	settings, err := quicdial.NewSettings("juicity", config.Address, config.Port, config.Uuid,
		config.Password, config.Sni, config.PinnedPeerCertSha256, config.Congestion, config.Alpn, config.Params)
	if err != nil {
		return nil, err
	}
	c := &Client{settings: settings}
	c.shared = &quicdial.SharedConn{Settings: settings, Version: version}
	if err := core.RequireFeatures(ctx, func(pm policy.Manager) error {
		c.policyManager = pm
		return nil
	}); err != nil {
		return nil, err
	}
	return c, nil
}

// Close releases the shared QUIC connection.
func (c *Client) Close() error {
	return c.shared.Close()
}

// encodeHeader writes a Juicity proxy header: network, addr type,
// address, port.
func encodeHeader(dst []byte, network byte, dest xnet.Destination) []byte {
	dst = append(dst, network)
	switch {
	case dest.Address.Family().IsDomain():
		domain := dest.Address.Domain()
		dst = append(dst, addrDomain, byte(len(domain)))
		dst = append(dst, domain...)
	case dest.Address.Family().IsIPv4():
		dst = append(dst, addrIPv4)
		dst = append(dst, dest.Address.IP().To4()...)
	default:
		dst = append(dst, addrIPv6)
		dst = append(dst, dest.Address.IP().To16()...)
	}
	return binary.BigEndian.AppendUint16(dst, uint16(dest.Port))
}

// decodeHeader reads a Juicity proxy header from a stream.
func decodeHeader(r io.Reader) (network byte, dest xnet.Destination, err error) {
	var head [2]byte
	if _, err = io.ReadFull(r, head[:]); err != nil {
		return 0, dest, err
	}
	network = head[0]
	switch head[1] {
	case addrIPv4:
		var b [4 + 2]byte
		if _, err = io.ReadFull(r, b[:]); err != nil {
			return 0, dest, err
		}
		dest = xnet.UDPDestination(xnet.IPAddress(net.IP(b[:4])), xnet.Port(binary.BigEndian.Uint16(b[4:])))
	case addrIPv6:
		var b [16 + 2]byte
		if _, err = io.ReadFull(r, b[:]); err != nil {
			return 0, dest, err
		}
		dest = xnet.UDPDestination(xnet.IPAddress(net.IP(b[:16])), xnet.Port(binary.BigEndian.Uint16(b[16:])))
	case addrDomain:
		var lb [1]byte
		if _, err = io.ReadFull(r, lb[:]); err != nil {
			return 0, dest, err
		}
		b := make([]byte, int(lb[0])+2)
		if _, err = io.ReadFull(r, b); err != nil {
			return 0, dest, err
		}
		dest = xnet.UDPDestination(xnet.DomainAddress(string(b[:lb[0]])),
			xnet.Port(binary.BigEndian.Uint16(b[lb[0]:])))
	default:
		return 0, dest, errors.New("juicity: unknown address type ", head[1])
	}
	return network, dest, nil
}

// Process implements proxy.Outbound.Process.
func (c *Client) Process(ctx context.Context, link *transport.Link, dialer internet.Dialer) error {
	outbounds := session.OutboundsFromContext(ctx)
	ob := outbounds[len(outbounds)-1]
	if !ob.Target.IsValid() {
		return errors.New("juicity: target not specified")
	}
	ob.Name = "juicity"
	ob.CanSpliceCopy = 3
	target := ob.Target

	qconn, err := c.shared.Get(ctx, dialer)
	if err != nil {
		return errors.New("juicity: ").Base(err)
	}
	stream, err := qconn.OpenStreamSync(ctx)
	if err != nil {
		return errors.New("juicity: open stream").Base(err)
	}
	defer stream.Close()

	p := c.policyManager.ForLevel(0)
	ctx, cancel := context.WithCancel(ctx)
	timer := signal.CancelAfterInactivity(ctx, func() {
		cancel()
	}, p.Timeouts.ConnectionIdle)

	if target.Network == xnet.Network_UDP {
		return c.processUDP(ctx, link, stream, target, timer)
	}

	if _, err := stream.Write(encodeHeader(nil, networkTCP, target)); err != nil {
		return errors.New("juicity: write proxy header").Base(err)
	}
	requestFunc := func() error {
		defer timer.SetTimeout(p.Timeouts.DownlinkOnly)
		err := buf.Copy(link.Reader, buf.NewWriter(stream), buf.UpdateActivity(timer))
		_ = stream.Close()
		return err
	}
	responseFunc := func() error {
		defer timer.SetTimeout(p.Timeouts.UplinkOnly)
		return buf.Copy(buf.NewReader(stream), link.Writer, buf.UpdateActivity(timer))
	}
	responseDonePost := task.OnSuccess(responseFunc, task.Close(link.Writer))
	if err := task.Run(ctx, requestFunc, responseDonePost); err != nil {
		return errors.New("juicity: connection ends").Base(err)
	}
	return nil
}

// processUDP runs UDP-over-stream on one bidirectional stream:
// every datagram is a [header][length][payload] frame.
func (c *Client) processUDP(ctx context.Context, link *transport.Link, stream *quic.Stream, target xnet.Destination, timer *signal.ActivityTimer) error {
	assoc := &udpAssoc{stream: stream, target: target}
	p := c.policyManager.ForLevel(0)
	requestFunc := func() error {
		defer timer.SetTimeout(p.Timeouts.DownlinkOnly)
		err := buf.Copy(link.Reader, assoc, buf.UpdateActivity(timer))
		_ = stream.Close()
		return err
	}
	responseFunc := func() error {
		defer timer.SetTimeout(p.Timeouts.UplinkOnly)
		return buf.Copy(assoc, link.Writer, buf.UpdateActivity(timer))
	}
	responseDonePost := task.OnSuccess(responseFunc, task.Close(link.Writer))
	if err := task.Run(ctx, requestFunc, responseDonePost); err != nil {
		return errors.New("juicity: udp stream ends").Base(err)
	}
	return nil
}

// udpAssoc frames UDP datagrams on one QUIC stream.
type udpAssoc struct {
	stream *quic.Stream
	target xnet.Destination
	wmu    sync.Mutex
}

// ReadMultiBuffer implements buf.Reader: one frame per buffer.
func (a *udpAssoc) ReadMultiBuffer() (buf.MultiBuffer, error) {
	_, src, err := decodeHeader(a.stream)
	if err != nil {
		return nil, err
	}
	var lb [2]byte
	if _, err := io.ReadFull(a.stream, lb[:]); err != nil {
		return nil, err
	}
	b := buf.New()
	b.Resize(0, int32(binary.BigEndian.Uint16(lb[:])))
	if _, err := io.ReadFull(a.stream, b.Bytes()); err != nil {
		b.Release()
		return nil, err
	}
	b.UDP = &src
	return buf.MultiBuffer{b}, nil
}

// WriteMultiBuffer implements buf.Writer.
func (a *udpAssoc) WriteMultiBuffer(mb buf.MultiBuffer) error {
	defer buf.ReleaseMulti(mb)
	a.wmu.Lock()
	defer a.wmu.Unlock()
	for _, b := range mb {
		dest := a.target
		if b.UDP != nil {
			dest = *b.UDP
		}
		frame := encodeHeader(nil, networkUDP, dest)
		frame = binary.BigEndian.AppendUint16(frame, uint16(b.Len()))
		frame = append(frame, b.Bytes()...)
		if _, err := a.stream.Write(frame); err != nil {
			return errors.New("juicity: write udp frame").Base(err)
		}
	}
	return nil
}
