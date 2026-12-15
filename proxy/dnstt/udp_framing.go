package dnstt

import (
	"bufio"
	"context"
	"encoding/binary"
	"io"
	stdnet "net"
	"sync"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/signal"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet/dnstt"
)

// UDP framing over a DNSTT stream (Hysteria2 under DNSTT, no VLESS).
//
// DNSTT itself carries TCP streams only, so a UDP destination (the
// Hysteria2 outbound dialing its server through this handler as
// dialerProxy) is carried as length-prefixed datagrams inside one
// DNSTT stream: 2 byte big-endian length + payload, both directions.
// The server side is a small relay behind a dedicated DNSTT backend
// (zone hy2.mdns2.taptapapp.my.id) that turns the framed stream back
// into UDP datagrams to the Hysteria2 server. One stream = one UDP
// session; stream close ends the session.
//
// Fail-fast (2026-12-15): a framing error in EITHER direction tears
// the whole session down at once — the DNSTT stream is closed, the
// link writer (the QUIC packet conn's read side) is closed so QUIC
// sees the failure immediately instead of blackholing until its
// idle timeout, and the link reader is interrupted so the uplink
// goroutine cannot leak blocked on a dead session. The next dial
// then opens a fresh stream (DialContext retries once after
// dropping a dead session).

const maxFramedPacket = 65535

func writeFramedPacket(w io.Writer, payload []byte) error {
	if len(payload) > maxFramedPacket {
		return errors.New("dnstt: UDP packet too large for framing: ", len(payload))
	}
	var header [2]byte
	binary.BigEndian.PutUint16(header[:], uint16(len(payload)))
	if _, err := w.Write(header[:]); err != nil {
		return err
	}
	if len(payload) > 0 {
		if _, err := w.Write(payload); err != nil {
			return err
		}
	}
	return nil
}

func readFramedPacket(r io.Reader) (*buf.Buffer, error) {
	var header [2]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return nil, err
	}
	length := int(binary.BigEndian.Uint16(header[:]))
	payload := make([]byte, length)
	if length > 0 {
		if _, err := io.ReadFull(r, payload); err != nil {
			return nil, err
		}
	}
	return buf.FromBytes(payload), nil
}

// processUDP handles a UDP destination by framing datagrams over one
// DNSTT stream to the server's fixed port (the framing relay). It
// uses the dedicated single-session framing dialer (see
// Client.udpDialer): one stream is the whole session, so parallel
// sessions would only split the KCP window and multiply idle polls.
func (c *Client) processUDP(ctx context.Context, link *transport.Link, destination net.Destination) error {
	// r4: tuning "lanes=N" (N>1) spreads one QUIC connection over N
	// DNSTT sessions (udp_bundle.go); 1 keeps the single framed
	// stream, now with a bounded queue (udp_queue.go).
	if n := dnstt.CurrentTuning().LaneCount(); n > 1 {
		return c.processUDPBundle(ctx, link, destination, n)
	}
	dialer, err := c.udpDialer()
	if err != nil {
		return err
	}
	stream, err := dialer.DialContext(ctx, "tcp", destination.NetAddr())
	if err != nil {
		// The link is the QUIC packet conn: closing its writer
		// makes the failed dial visible to QUIC at once instead
		// of leaving it sending into a session that never opened.
		if closer, ok := link.Writer.(io.Closer); ok {
			_ = closer.Close()
		}
		common.Interrupt(link.Reader)
		return errors.New("dnstt: open stream to ", destination).Base(err)
	}
	defer stream.Close()

	p := c.policyManager.ForLevel(0)
	return processUDPStream(ctx, link, stream, destination, p.Timeouts)
}

func processUDPStream(ctx context.Context, link *transport.Link, stream stdnet.Conn, destination net.Destination, timeouts policy.Timeout) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	timer := signal.CancelAfterInactivity(ctx, func() {
		cancel()
	}, timeouts.ConnectionIdle)

	// teardown ends the session in both directions, exactly once:
	// cancel (idle timer / caller), close the DNSTT stream
	// (unblocks the downlink reader and any blocked uplink write),
	// close the link writer so the QUIC packet conn reads an error
	// now rather than after its idle timeout, and interrupt the
	// link reader so the uplink goroutine cannot stay blocked on
	// a session that is already gone.
	var teardownOnce sync.Once
	teardown := func() {
		teardownOnce.Do(func() {
			cancel()
			_ = stream.Close()
			if closer, ok := link.Writer.(io.Closer); ok {
				_ = closer.Close()
			}
			common.Interrupt(link.Reader)
		})
	}
	// Idle timeout or caller cancellation tears down too.
	go func() {
		<-ctx.Done()
		teardown()
	}()

	// r4: the link reader no longer writes to the stream directly. It
	// feeds a bounded queue (sojourn-drop, see udp_queue.go) and a
	// separate writer drains it, so a slow DNS path becomes datagram
	// loss for QUIC instead of an ever-growing hidden queue.
	q := newUpQueue(udpUpQueueBytes, dnstt.CurrentTuning().QueueTarget())

	requestFunc := func() error {
		defer timer.SetTimeout(timeouts.DownlinkOnly)
		for {
			mb, err := link.Reader.ReadMultiBuffer()
			if err != nil {
				return err
			}
			for _, b := range mb {
				if !b.IsEmpty() {
					q.push(b.Bytes())
				}
			}
			buf.ReleaseMulti(mb)
			timer.Update()
		}
	}

	writerFunc := func() error {
		return pumpUp(stream, q, ctx.Done(), func(int) { timer.Update() })
	}

	responseFunc := func() error {
		defer timer.SetTimeout(timeouts.UplinkOnly)
		reader := bufio.NewReader(stream)
		for {
			b, err := readFramedPacket(reader)
			if err != nil {
				return err
			}
			dest := destination
			b.UDP = &dest
			if err := link.Writer.WriteMultiBuffer(buf.MultiBuffer{b}); err != nil {
				return err
			}
			timer.Update()
		}
	}

	// Whichever goroutine ends first (error or clean close) tears
	// down the others; all three are waited for, so none leaks past
	// the session.
	errCh := make(chan error, 3)
	go func() { errCh <- requestFunc() }()
	go func() { errCh <- writerFunc() }()
	go func() { errCh <- responseFunc() }()
	firstErr := <-errCh
	teardown()
	<-errCh
	<-errCh
	if d, a := q.dropFull.Load(), q.dropAge.Load(); d+a > 0 {
		errors.LogInfo(ctx, "dnstt: UDP uplink drops full=", d, " aged=", a)
	}
	if firstErr != nil {
		return errors.New("dnstt: UDP connection ends").Base(firstErr)
	}
	return nil
}
