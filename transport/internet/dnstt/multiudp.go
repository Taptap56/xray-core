package dnstt

import (
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// multiSocketConn spreads outgoing DNS queries round-robin over
// several UDP sockets (several source ports, so several flows
// towards the resolver) and merges what comes back — Tomato
// Tunnel's MultiPacketConn trick (tuning sockets=N, N>1). The
// DNSTT server tells clients apart by the ClientID in the query
// name, so the source port does not matter to it; one session
// (one ClientID, one KCP) rides all sockets. Answers can arrive
// reordered across sockets, which is why earlyretrans=0 pairs
// with this.
type multiSocketConn struct {
	conns []net.PacketConn
	next  atomic.Uint32
	in    chan multiPacket
	done  chan struct{}
	once  sync.Once
	// multiResolver is true when each socket fans out to several
	// resolvers (multiResolverConn), so recvLoop can cap polls
	// the same way it does for a bare multiResolverConn.
	multiResolver bool
}

// multiBufPool recycles the 4 KiB read buffers: allocating one per
// answer made the GC churn on the phone at a few thousand answers a
// second (fix37).
var multiBufPool = sync.Pool{New: func() any {
	b := make([]byte, 4096)
	return &b
}}

type multiPacket struct {
	buf  *[]byte
	n    int
	addr net.Addr
}

func newMultiSocketConn(conns []net.PacketConn, multiResolver bool) *multiSocketConn {
	m := &multiSocketConn{
		conns:         conns,
		in:            make(chan multiPacket, 1024),
		done:          make(chan struct{}),
		multiResolver: multiResolver,
	}
	for _, c := range conns {
		go m.read(c)
	}
	return m
}

func (m *multiSocketConn) read(c net.PacketConn) {
	for {
		bp := multiBufPool.Get().(*[]byte)
		n, addr, err := c.ReadFrom(*bp)
		if err != nil {
			multiBufPool.Put(bp)
			select {
			case <-m.done:
				return
			default:
			}
			if errors.Is(err, net.ErrClosed) {
				return
			}
			// fix37: a transient error (for example ECONNREFUSED
			// from an ICMP bounce) must not kill this socket's
			// reader: WriteTo keeps sending through the socket, so
			// every answer on it would be lost for the rest of the
			// session. It also must not reach recvLoop, which
			// sleeps 10 ms on every error and would stall all the
			// other sockets.
			time.Sleep(10 * time.Millisecond)
			continue
		}
		select {
		case m.in <- multiPacket{buf: bp, n: n, addr: addr}:
		case <-m.done:
			multiBufPool.Put(bp)
			return
		}
	}
}

func (m *multiSocketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	select {
	case pk := <-m.in:
		n := copy(p, (*pk.buf)[:pk.n])
		multiBufPool.Put(pk.buf)
		return n, pk.addr, nil
	case <-m.done:
		return 0, nil, net.ErrClosed
	}
}

// WriteTo sends through the next socket in round-robin order. If
// that socket fails (for example ENOBUFS under a burst) the next
// one is tried, so a query is only lost when every socket fails.
func (m *multiSocketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	n := uint32(len(m.conns))
	start := m.next.Add(1)
	var err error
	for k := uint32(0); k < n; k++ {
		w, e := m.conns[(start+k)%n].WriteTo(p, addr)
		if e == nil {
			return w, nil
		}
		err = e
	}
	return 0, err
}

func (m *multiSocketConn) Close() error {
	m.once.Do(func() { close(m.done) })
	var err error
	for _, c := range m.conns {
		if e := c.Close(); e != nil && err == nil {
			err = e
		}
	}
	return err
}

func (m *multiSocketConn) LocalAddr() net.Addr { return m.conns[0].LocalAddr() }

func (m *multiSocketConn) SetDeadline(t time.Time) error      { return nil }
func (m *multiSocketConn) SetReadDeadline(t time.Time) error  { return nil }
func (m *multiSocketConn) SetWriteDeadline(t time.Time) error { return nil }

// isMultiResolverTransport reports whether queries fan out to
// several resolvers at once (bare or under multi-socket), so
// recvLoop caps polls per response.
func isMultiResolverTransport(transport net.PacketConn) bool {
	switch t := transport.(type) {
	case *multiResolverConn:
		return len(t.addrs) > 1
	case *multiSocketConn:
		return t.multiResolver
	}
	return false
}

// applySockBuf raises a UDP socket's buffers (tuning sockbuf=KiB;
// Tomato: 4 MiB read / 1 MiB write). The small system default
// overflows when a burst of answers arrives and the kernel drops
// them before they are read. Best-effort: the kernel may cap the
// value, and failure keeps the old behaviour.
func applySockBuf(pc net.PacketConn, kib int) {
	if kib <= 0 {
		return
	}
	if u, ok := pc.(*net.UDPConn); ok {
		_ = u.SetReadBuffer(kib << 10)
		_ = u.SetWriteBuffer(kib << 8) // a quarter of read
	}
}
