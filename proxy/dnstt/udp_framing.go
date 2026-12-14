package dnstt

import (
	"bufio"
	"context"
	"encoding/binary"
	"io"
	stdnet "net"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/signal"
	"github.com/xtls/xray-core/common/task"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/transport"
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
// DNSTT stream to the server's fixed port (the framing relay).
func (c *Client) processUDP(ctx context.Context, link *transport.Link, destination net.Destination) error {
	stream, err := c.dnsttDial.DialContext(ctx, "tcp", destination.NetAddr())
	if err != nil {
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

	// Unblock the downlink reader when the context ends (idle timer
	// or uplink failure); the caller closes the link side.
	go func() {
		<-ctx.Done()
		stream.Close()
	}()

	requestFunc := func() error {
		defer timer.SetTimeout(timeouts.DownlinkOnly)
		writer := bufio.NewWriter(stream)
		for {
			mb, err := link.Reader.ReadMultiBuffer()
			if err != nil {
				return err
			}
			for _, b := range mb {
				if b.IsEmpty() {
					continue
				}
				if err := writeFramedPacket(writer, b.Bytes()); err != nil {
					buf.ReleaseMulti(mb)
					return err
				}
			}
			buf.ReleaseMulti(mb)
			if err := writer.Flush(); err != nil {
				return err
			}
			timer.Update()
		}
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

	responseDonePost := task.OnSuccess(responseFunc, task.Close(link.Writer))
	if err := task.Run(ctx, requestFunc, responseDonePost); err != nil {
		return errors.New("dnstt: UDP connection ends").Base(err)
	}
	return nil
}
