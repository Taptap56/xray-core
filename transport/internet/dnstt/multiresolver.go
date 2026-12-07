// multiResolverConn fans DNS queries out to several UDP resolvers
// at once (1FTunnel "auto" passes every device DNS to its engine
// the same way: -udp dns1,dns2,...) and returns whichever response
// arrives first.
//
// Every WriteTo sends the packet to ALL configured resolvers, so a
// slow or dead resolver never stalls the tunnel — the first valid
// response wins. Responses that arrive later for the same query are
// duplicates of the same KCP segments, which KCP deduplicates by
// sequence number, so they are harmless. The cost is N× upstream
// queries; the benefit is the tunnel no longer depends on a single
// resolver answering. The exact fan-out semantics of 1FTunnel's
// engine are unverified (the flag is absent from stock dnstt, both
// the 2022 mirror and current v1.20260501.0) — parallel query /
// first-response-wins is this fork's documented choice.
package dnstt

import (
	"net"
	"time"
)

// multiResolverConn is a net.PacketConn that writes every packet to
// all of addrs and reads replies from any of them. The addr passed
// to WriteTo is ignored: the caller (DNSPacketConn) passes the
// single remote it was constructed with, which is addrs[0].
type multiResolverConn struct {
	conn  net.PacketConn
	addrs []net.Addr
}

func (c *multiResolverConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	var firstErr error
	sent := 0
	for _, addr := range c.addrs {
		if _, err := c.conn.WriteTo(p, addr); err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		sent++
	}
	if sent == 0 {
		return 0, firstErr
	}
	return len(p), nil
}

func (c *multiResolverConn) ReadFrom(p []byte) (int, net.Addr, error) {
	return c.conn.ReadFrom(p)
}

func (c *multiResolverConn) Close() error                       { return c.conn.Close() }
func (c *multiResolverConn) LocalAddr() net.Addr                { return c.conn.LocalAddr() }
func (c *multiResolverConn) SetDeadline(t time.Time) error      { return c.conn.SetDeadline(t) }
func (c *multiResolverConn) SetReadDeadline(t time.Time) error  { return c.conn.SetReadDeadline(t) }
func (c *multiResolverConn) SetWriteDeadline(t time.Time) error { return c.conn.SetWriteDeadline(t) }
