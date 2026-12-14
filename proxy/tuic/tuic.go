// Package tuic implements a TUIC v5 outbound client
// (https://github.com/tuic-protocol/tuic SPEC.md) on the
// apernet/quic-go already in the tree.
//
// One shared QUIC connection carries everything: authentication on
// a unidirectional stream, one bidirectional stream per TCP
// connection (Connect command), and UDP associations by ASSOC_ID
// over QUIC datagrams (udp_relay_mode=native, the default) or
// unidirectional streams (udp_relay_mode=quic), with fragmentation
// and reassembly per spec. The connection is dialed lazily through
// the core's dialer and redialed when it dies.
package tuic

import (
	"context"
	"encoding/binary"
	"io"
	"math/rand/v2"
	"net"
	"sync"
	"time"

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
	version     = 0x05
	cmdConnect  = 0x01
	cmdPacket   = 0x02
	cmdDissoc   = 0x03
	cmdHeartbt  = 0x04
	addrNone    = 0xff
	addrDomain  = 0x00
	addrIPv4    = 0x01
	addrIPv6    = 0x02
	maxFragSize = 1400 // default max_udp_packet_size, header included
)

func init() {
	common.Must(common.RegisterConfig((*Config)(nil), func(ctx context.Context, config interface{}) (interface{}, error) {
		return NewClient(ctx, config.(*Config))
	}))
}

// Client is a TUIC v5 outbound handler.
type Client struct {
	settings      *quicdial.Settings
	policyManager policy.Manager
	shared        *quicdial.SharedConn
	udpModeQuic   bool
	heartbeat     time.Duration
	maxPacketSize int

	mu     sync.Mutex
	assocs map[uint16]*udpAssoc
}

// NewClient validates the config; the QUIC connection is dialed
// lazily on the first Process call.
func NewClient(ctx context.Context, config *Config) (*Client, error) {
	if config == nil {
		return nil, errors.New("tuic: nil config")
	}
	settings, err := quicdial.NewSettings("tuic", config.Address, config.Port, config.Uuid,
		config.Password, config.Sni, config.PinnedPeerCertSha256, config.Congestion, config.Alpn, config.Params)
	if err != nil {
		return nil, err
	}
	c := &Client{
		settings:      settings,
		assocs:        make(map[uint16]*udpAssoc),
		maxPacketSize: settings.ParamInt("max_udp_packet_size", maxFragSize),
	}
	switch settings.Params["udp_relay_mode"] {
	case "", "native":
	case "quic":
		c.udpModeQuic = true
	default:
		return nil, errors.New("tuic: udp_relay_mode must be native or quic")
	}
	if secs := settings.ParamInt("heartbeat", 10); secs > 0 {
		c.heartbeat = time.Duration(secs) * time.Second
	}
	c.shared = &quicdial.SharedConn{
		Settings:  settings,
		Version:   version,
		OnConnect: c.onConnect,
	}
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

// onConnect starts the per-connection readers: datagrams (native
// UDP replies), unidirectional streams (quic-mode UDP replies) and
// the heartbeat.
func (c *Client) onConnect(qconn *quic.Conn) {
	go func() {
		for {
			data, err := qconn.ReceiveDatagram(context.Background())
			if err != nil {
				return
			}
			c.dispatchPacket(data)
		}
	}()
	go func() {
		for {
			stream, err := qconn.AcceptUniStream(context.Background())
			if err != nil {
				return
			}
			go func() {
				data, err := io.ReadAll(stream)
				if err == nil {
					c.dispatchPacket(data)
				}
			}()
		}
	}()
	if c.heartbeat > 0 {
		go func() {
			ticker := time.NewTicker(c.heartbeat)
			defer ticker.Stop()
			for {
				select {
				case <-qconn.Context().Done():
					return
				case <-ticker.C:
					_ = qconn.SendDatagram([]byte{version, cmdHeartbt})
				}
			}
		}()
	}
}

// encodeAddress writes a TUIC address (type, addr, port).
func encodeAddress(dst []byte, dest xnet.Destination) []byte {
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

// decodeAddress reads a TUIC address, returning the destination and
// the number of bytes consumed. Type None yields an invalid
// destination (non-first UDP fragments).
func decodeAddress(data []byte) (xnet.Destination, int, error) {
	if len(data) < 1 {
		return xnet.Destination{}, 0, io.ErrUnexpectedEOF
	}
	switch data[0] {
	case addrNone:
		return xnet.Destination{}, 1, nil
	case addrDomain:
		if len(data) < 2 {
			return xnet.Destination{}, 0, io.ErrUnexpectedEOF
		}
		n := int(data[1])
		if len(data) < 2+n+2 {
			return xnet.Destination{}, 0, io.ErrUnexpectedEOF
		}
		dest := xnet.UDPDestination(xnet.DomainAddress(string(data[2:2+n])),
			xnet.Port(binary.BigEndian.Uint16(data[2+n:])))
		return dest, 2 + n + 2, nil
	case addrIPv4:
		if len(data) < 1+4+2 {
			return xnet.Destination{}, 0, io.ErrUnexpectedEOF
		}
		dest := xnet.UDPDestination(xnet.IPAddress(net.IP(data[1:5])),
			xnet.Port(binary.BigEndian.Uint16(data[5:])))
		return dest, 7, nil
	case addrIPv6:
		if len(data) < 1+16+2 {
			return xnet.Destination{}, 0, io.ErrUnexpectedEOF
		}
		dest := xnet.UDPDestination(xnet.IPAddress(net.IP(data[1:17])),
			xnet.Port(binary.BigEndian.Uint16(data[17:])))
		return dest, 19, nil
	default:
		return xnet.Destination{}, 0, errors.New("tuic: unknown address type ", data[0])
	}
}

// packetHeader is a parsed Packet command header.
type packetHeader struct {
	assocID   uint16
	pktID     uint16
	fragTotal byte
	fragID    byte
	src       xnet.Destination
	payload   []byte
}

func parsePacket(data []byte) (*packetHeader, error) {
	// VER TYPE ASSOC_ID PKT_ID FRAG_TOTAL FRAG_ID SIZE ADDR payload
	if len(data) < 2+2+2+1+1+2 {
		return nil, io.ErrUnexpectedEOF
	}
	if data[0] != version || data[1] != cmdPacket {
		return nil, errors.New("tuic: not a Packet command")
	}
	h := &packetHeader{
		assocID:   binary.BigEndian.Uint16(data[2:]),
		pktID:     binary.BigEndian.Uint16(data[4:]),
		fragTotal: data[6],
		fragID:    data[7],
	}
	size := int(binary.BigEndian.Uint16(data[8:]))
	src, n, err := decodeAddress(data[10:])
	if err != nil {
		return nil, err
	}
	h.src = src
	rest := data[10+n:]
	if len(rest) < size {
		return nil, io.ErrUnexpectedEOF
	}
	h.payload = rest[:size]
	return h, nil
}

// dispatchPacket routes an incoming Packet command to its UDP
// association.
func (c *Client) dispatchPacket(data []byte) {
	h, err := parsePacket(data)
	if err != nil {
		return
	}
	c.mu.Lock()
	assoc := c.assocs[h.assocID]
	c.mu.Unlock()
	if assoc != nil {
		assoc.deliver(h)
	}
}

// Process implements proxy.Outbound.Process.
func (c *Client) Process(ctx context.Context, link *transport.Link, dialer internet.Dialer) error {
	outbounds := session.OutboundsFromContext(ctx)
	ob := outbounds[len(outbounds)-1]
	if !ob.Target.IsValid() {
		return errors.New("tuic: target not specified")
	}
	ob.Name = "tuic"
	ob.CanSpliceCopy = 3
	target := ob.Target

	qconn, err := c.shared.Get(ctx, dialer)
	if err != nil {
		return errors.New("tuic: ").Base(err)
	}

	p := c.policyManager.ForLevel(0)
	ctx, cancel := context.WithCancel(ctx)
	timer := signal.CancelAfterInactivity(ctx, func() {
		cancel()
	}, p.Timeouts.ConnectionIdle)

	if target.Network == xnet.Network_UDP {
		return c.processUDP(ctx, link, qconn, target, timer)
	}

	stream, err := qconn.OpenStreamSync(ctx)
	if err != nil {
		return errors.New("tuic: open stream").Base(err)
	}
	defer stream.Close()
	header := encodeAddress([]byte{version, cmdConnect}, target)
	if _, err := stream.Write(header); err != nil {
		return errors.New("tuic: write connect header").Base(err)
	}
	// Half-close our side when the request side ends so the server
	// sees EOF; buf.Copy closing the writer does the same via Close.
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
		return errors.New("tuic: connection ends").Base(err)
	}
	return nil
}

// processUDP runs one UDP association for the life of the link.
func (c *Client) processUDP(ctx context.Context, link *transport.Link, qconn *quic.Conn, target xnet.Destination, timer *signal.ActivityTimer) error {
	assoc := newUDPAssoc(c, qconn, target)
	c.mu.Lock()
	for {
		assoc.id = uint16(rand.Uint32())
		if _, taken := c.assocs[assoc.id]; !taken {
			break
		}
	}
	c.assocs[assoc.id] = assoc
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		delete(c.assocs, assoc.id)
		c.mu.Unlock()
		assoc.dissociate()
	}()

	p := c.policyManager.ForLevel(0)
	requestFunc := func() error {
		defer timer.SetTimeout(p.Timeouts.DownlinkOnly)
		return buf.Copy(link.Reader, assoc, buf.UpdateActivity(timer))
	}
	responseFunc := func() error {
		defer timer.SetTimeout(p.Timeouts.UplinkOnly)
		return buf.Copy(assoc, link.Writer, buf.UpdateActivity(timer))
	}
	responseDonePost := task.OnSuccess(responseFunc, task.Close(link.Writer))
	if err := task.Run(ctx, requestFunc, responseDonePost); err != nil {
		return errors.New("tuic: udp association ends").Base(err)
	}
	return nil
}

// udpAssoc is one UDP relay session: a buf.Reader/Writer pair.
type udpAssoc struct {
	client *Client
	qconn  *quic.Conn
	target xnet.Destination
	id     uint16

	pktID uint16
	mu    sync.Mutex // guards pktID and frags
	frags map[uint16]*fragAssembly

	incoming chan udpPacket
	closed   chan struct{}
	once     sync.Once
}

type udpPacket struct {
	data []byte
	src  xnet.Destination
}

type fragAssembly struct {
	total byte
	parts map[byte][]byte
	src   xnet.Destination
	at    time.Time
}

func newUDPAssoc(c *Client, qconn *quic.Conn, target xnet.Destination) *udpAssoc {
	return &udpAssoc{
		client:   c,
		qconn:    qconn,
		target:   target,
		frags:    make(map[uint16]*fragAssembly),
		incoming: make(chan udpPacket, 64),
		closed:   make(chan struct{}),
	}
}

// deliver reassembles fragments and queues complete packets.
func (a *udpAssoc) deliver(h *packetHeader) {
	if h.fragTotal <= 1 {
		a.queue(udpPacket{data: append([]byte(nil), h.payload...), src: h.src})
		return
	}
	a.mu.Lock()
	now := time.Now()
	for id, fa := range a.frags { // prune stale assemblies
		if now.Sub(fa.at) > 10*time.Second {
			delete(a.frags, id)
		}
	}
	fa := a.frags[h.pktID]
	if fa == nil {
		fa = &fragAssembly{total: h.fragTotal, parts: make(map[byte][]byte), at: now}
		a.frags[h.pktID] = fa
	}
	fa.parts[h.fragID] = append([]byte(nil), h.payload...)
	if h.src.IsValid() {
		fa.src = h.src
	}
	var complete []byte
	if len(fa.parts) == int(fa.total) {
		for i := byte(0); i < fa.total; i++ {
			complete = append(complete, fa.parts[i]...)
		}
		delete(a.frags, h.pktID)
	}
	src := fa.src
	a.mu.Unlock()
	if complete != nil {
		a.queue(udpPacket{data: complete, src: src})
	}
}

func (a *udpAssoc) queue(pkt udpPacket) {
	select {
	case a.incoming <- pkt:
	case <-a.closed:
	default: // drop under pressure rather than stall the reader
	}
}

// ReadMultiBuffer implements buf.Reader.
func (a *udpAssoc) ReadMultiBuffer() (buf.MultiBuffer, error) {
	select {
	case pkt := <-a.incoming:
		b := buf.New()
		if _, err := b.Write(pkt.data); err != nil {
			b.Release()
			return nil, err
		}
		if pkt.src.IsValid() {
			src := pkt.src
			b.UDP = &src
		}
		return buf.MultiBuffer{b}, nil
	case <-a.closed:
		return nil, io.EOF
	case <-a.qconn.Context().Done():
		return nil, io.EOF
	}
}

// WriteMultiBuffer implements buf.Writer: one Packet command (or
// fragment set) per buffer, addressed per buffer when set.
func (a *udpAssoc) WriteMultiBuffer(mb buf.MultiBuffer) error {
	defer buf.ReleaseMulti(mb)
	for _, b := range mb {
		dest := a.target
		if b.UDP != nil {
			dest = *b.UDP
		}
		if err := a.sendPacket(dest, b.Bytes()); err != nil {
			return err
		}
	}
	return nil
}

func (a *udpAssoc) sendPacket(dest xnet.Destination, payload []byte) error {
	err := a.sendPacketSized(dest, payload, a.client.maxPacketSize)
	if err != nil && !a.client.udpModeQuic && a.client.maxPacketSize > 512 {
		// The peer/path may cap datagram frames below the
		// configured fragment size (e.g. before PMTU discovery);
		// retry once with small fragments instead of dropping.
		return a.sendPacketSized(dest, payload, 512)
	}
	return err
}

func (a *udpAssoc) sendPacketSized(dest xnet.Destination, payload []byte, maxPacketSize int) error {
	a.mu.Lock()
	a.pktID++
	pktID := a.pktID
	a.mu.Unlock()

	addr := encodeAddress(nil, dest)
	// Header: VER TYPE ASSOC PKT FRAG_TOTAL FRAG_ID SIZE ADDR.
	// Non-first fragments carry address type None (1 byte).
	firstRoom := maxPacketSize - (10 + len(addr))
	restRoom := maxPacketSize - (10 + 1)
	if firstRoom < 1 {
		firstRoom = 1
	}
	if restRoom < 1 {
		restRoom = 1
	}
	var chunks [][]byte
	if len(payload) <= firstRoom {
		chunks = [][]byte{payload}
	} else {
		chunks = append(chunks, payload[:firstRoom])
		rest := payload[firstRoom:]
		for len(rest) > restRoom {
			chunks = append(chunks, rest[:restRoom])
			rest = rest[restRoom:]
		}
		chunks = append(chunks, rest)
	}
	if len(chunks) > 255 {
		return errors.New("tuic: UDP packet too large to fragment")
	}
	for i, chunk := range chunks {
		var header []byte
		header = append(header, version, cmdPacket)
		header = binary.BigEndian.AppendUint16(header, a.id)
		header = binary.BigEndian.AppendUint16(header, pktID)
		header = append(header, byte(len(chunks)), byte(i))
		header = binary.BigEndian.AppendUint16(header, uint16(len(chunk)))
		if i == 0 {
			header = append(header, addr...)
		} else {
			header = append(header, addrNone)
		}
		if err := a.sendRaw(append(header, chunk...)); err != nil {
			return err
		}
	}
	return nil
}

func (a *udpAssoc) sendRaw(data []byte) error {
	if a.client.udpModeQuic {
		stream, err := a.qconn.OpenUniStreamSync(context.Background())
		if err != nil {
			return errors.New("tuic: open udp stream").Base(err)
		}
		if _, err := stream.Write(data); err != nil {
			return errors.New("tuic: write udp packet").Base(err)
		}
		return stream.Close()
	}
	if err := a.qconn.SendDatagram(data); err != nil {
		return errors.New("tuic: send udp datagram").Base(err)
	}
	return nil
}

// dissociate tells the server to drop the association and unblocks
// the reader.
func (a *udpAssoc) dissociate() {
	a.once.Do(func() { close(a.closed) })
	stream, err := a.qconn.OpenUniStreamSync(context.Background())
	if err != nil {
		return
	}
	msg := []byte{version, cmdDissoc}
	msg = binary.BigEndian.AppendUint16(msg, a.id)
	_, _ = stream.Write(msg)
	_ = stream.Close()
}
