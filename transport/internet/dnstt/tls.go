// TLSPacketConn is a TLS- and TCP-based transport for DNS messages, used for
// DNS over TLS (DoT). Ported from upstream dnstt-client
// (www.bamsoftware.com/git/dnstt.git, GPL-3.0 — see NOTICE.md):
// same length-prefixed framing (RFC 7858), same maintain-one-TLS-
// connection with redial, same 30 s dial timeout. Adapted: package
// dnstt (the fork's QueuePacketConn/DummyAddr instead of
// turbotunnel's), log lines dropped (the fork swallows transport
// loop errors silently), and Close also closes the live TLS
// connection: upstream's loops run until the connection breaks on
// its own, but the fork closes transports on failed attempts, so
// the loops must be given something to fail on.
package dnstt

import (
	"bufio"
	"context"
	"encoding/binary"
	"io"
	"net"
	"sync"
	"time"
)

const dotDialTimeout = 30 * time.Second

// TLSPacketConn is a TLS- and TCP-based transport for DNS messages, used for
// DNS over TLS (DoT). Its WriteTo and ReadFrom methods exchange DNS messages
// over a TLS channel, prefixing each message with a two-octet length field as
// in DNS over TCP.
//
// TLSPacketConn deals only with already formatted DNS messages. It does not
// handle encoding information into the messages. That is rather the
// responsibility of DNSPacketConn.
//
// https://tools.ietf.org/html/rfc7858
type TLSPacketConn struct {
	// mu guards conn and closed.
	mu       sync.Mutex
	conn     net.Conn
	closed   bool
	closedCh chan struct{}

	// QueuePacketConn is the direct receiver of ReadFrom and WriteTo calls.
	// recvLoop and sendLoop take the messages out of the receive and send
	// queues and actually put them on the network.
	*QueuePacketConn
}

// NewTLSPacketConn creates a new TLSPacketConn configured to use the TLS
// server at addr as a DNS over TLS resolver. It maintains a TLS connection to
// the resolver, reconnecting as necessary. It closes the connection if any
// reconnection attempt fails.
func NewTLSPacketConn(addr string, dialTLSContext func(ctx context.Context, network, addr string) (net.Conn, error)) (*TLSPacketConn, error) {
	dial := func() (net.Conn, error) {
		ctx, cancel := context.WithTimeout(context.Background(), dotDialTimeout)
		defer cancel()
		return dialTLSContext(ctx, "tcp", addr)
	}
	// We maintain one TLS connection at a time, redialing it whenever it
	// becomes disconnected. We do the first dial here, outside the
	// goroutine, so that any immediate and permanent connection errors are
	// reported directly to the caller of NewTLSPacketConn.
	conn, err := dial()
	if err != nil {
		return nil, err
	}
	c := &TLSPacketConn{
		conn:            conn,
		closedCh:        make(chan struct{}),
		QueuePacketConn: NewQueuePacketConn(DummyAddr{}, 0),
	}
	go func() {
		defer c.Close()
		for {
			var wg sync.WaitGroup
			wg.Add(2)
			go func() {
				_ = c.recvLoop(conn)
				wg.Done()
			}()
			go func() {
				_ = c.sendLoop(conn)
				wg.Done()
			}()
			wg.Wait()
			conn.Close()

			c.mu.Lock()
			closed := c.closed
			c.mu.Unlock()
			if closed {
				return
			}
			// Whenever the TLS connection dies, redial a new one.
			conn, err = dial()
			if err != nil {
				return
			}
			c.mu.Lock()
			c.conn = conn
			c.mu.Unlock()
		}
	}()
	return c, nil
}

// Close stops the redial loop, closes the queues, and closes the
// live TLS connection so the loop goroutines exit promptly.
func (c *TLSPacketConn) Close() error {
	c.mu.Lock()
	wasClosed := c.closed
	c.closed = true
	conn := c.conn
	c.mu.Unlock()
	if wasClosed {
		return c.QueuePacketConn.Close()
	}
	close(c.closedCh)
	if conn != nil {
		_ = conn.Close()
	}
	return c.QueuePacketConn.Close()
}

// recvLoop reads length-prefixed messages from conn and passes them to the
// incoming queue.
func (c *TLSPacketConn) recvLoop(conn net.Conn) error {
	br := bufio.NewReader(conn)
	for {
		var length uint16
		err := binary.Read(br, binary.BigEndian, &length)
		if err != nil {
			if err == io.EOF {
				err = nil
			}
			return err
		}
		p := make([]byte, int(length))
		_, err = io.ReadFull(br, p)
		if err != nil {
			return err
		}
		c.QueuePacketConn.QueueIncoming(p, DummyAddr{})
	}
}

// sendLoop reads messages from the outgoing queue and writes them,
// length-prefixed, to conn.
func (c *TLSPacketConn) sendLoop(conn net.Conn) error {
	bw := bufio.NewWriter(conn)
	for {
		select {
		case <-c.closedCh:
			return nil
		case p := <-c.QueuePacketConn.OutgoingQueue(DummyAddr{}):
			length := uint16(len(p))
			if int(length) != len(p) {
				panic(len(p))
			}
			err := binary.Write(bw, binary.BigEndian, &length)
			if err != nil {
				return err
			}
			_, err = bw.Write(p)
			if err != nil {
				return err
			}
			err = bw.Flush()
			if err != nil {
				return err
			}
		}
	}
}
