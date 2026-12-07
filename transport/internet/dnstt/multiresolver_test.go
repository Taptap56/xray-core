package dnstt

import (
	"errors"
	"net"
	"sync"
	"testing"
	"time"
)

// fakePacketConn is an in-memory net.PacketConn for testing the
// fan-out wrapper: it records every WriteTo (payload + address),
// can be told to fail writes to chosen addresses, and serves
// queued replies through ReadFrom. Real UDP is unusable in this
// VM (outbound UDP is blocked with EPERM, including loopback
// sendto), so the wrapper's logic is tested here and the
// real-socket path is exercised by CI.
type fakePacketConn struct {
	mu       sync.Mutex
	writes   []fakeWrite
	failAddr map[string]bool
	readCh   chan fakePacket
	closed   bool
}

type fakeWrite struct {
	p    []byte
	addr net.Addr
}

type fakePacket struct {
	p    []byte
	addr net.Addr
}

func newFakePacketConn() *fakePacketConn {
	return &fakePacketConn{
		failAddr: map[string]bool{},
		readCh:   make(chan fakePacket, 8),
	}
}

func (f *fakePacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return 0, errors.New("closed")
	}
	buf := make([]byte, len(p))
	copy(buf, p)
	f.writes = append(f.writes, fakeWrite{buf, addr})
	if f.failAddr[addr.String()] {
		return 0, errors.New("fake write failure for " + addr.String())
	}
	return len(p), nil
}

func (f *fakePacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	pkt, ok := <-f.readCh
	if !ok {
		return 0, nil, errors.New("closed")
	}
	return copy(p, pkt.p), pkt.addr, nil
}

func (f *fakePacketConn) injectReply(p []byte, addr net.Addr) {
	f.readCh <- fakePacket{p, addr}
}

func (f *fakePacketConn) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return nil
	}
	f.closed = true
	close(f.readCh)
	return nil
}

func (f *fakePacketConn) LocalAddr() net.Addr                { return DummyAddr{} }
func (f *fakePacketConn) SetDeadline(t time.Time) error      { return nil }
func (f *fakePacketConn) SetReadDeadline(t time.Time) error  { return nil }
func (f *fakePacketConn) SetWriteDeadline(t time.Time) error { return nil }

func (f *fakePacketConn) writtenAddrs() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	addrs := make([]string, 0, len(f.writes))
	for _, w := range f.writes {
		addrs = append(addrs, w.addr.String())
	}
	return addrs
}

// TestMultiResolverConnFansOut proves one WriteTo reaches every
// configured resolver, and a reply from any of them comes back
// through ReadFrom (first-response-wins: the tunnel no longer
// depends on a single resolver answering).
func TestMultiResolverConnFansOut(t *testing.T) {
	fake := newFakePacketConn()
	a1 := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 5353}
	a2 := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 5354}
	mc := &multiResolverConn{conn: fake, addrs: []net.Addr{a1, a2}}
	defer mc.Close()

	if _, err := mc.WriteTo([]byte("query"), a1); err != nil {
		t.Fatalf("WriteTo: %v", err)
	}
	addrs := fake.writtenAddrs()
	if len(addrs) != 2 || addrs[0] != a1.String() || addrs[1] != a2.String() {
		t.Fatalf("WriteTo fanned out to %v, want [%s %s]", addrs, a1, a2)
	}
	// A reply from the second resolver comes back through ReadFrom.
	fake.injectReply([]byte("reply"), a2)
	buf := make([]byte, 1024)
	type result struct {
		n    int
		addr net.Addr
		err  error
	}
	ch := make(chan result, 1)
	go func() {
		n, addr, err := mc.ReadFrom(buf)
		ch <- result{n, addr, err}
	}()
	select {
	case r := <-ch:
		if r.err != nil {
			t.Fatalf("ReadFrom: %v", r.err)
		}
		if string(buf[:r.n]) != "reply" {
			t.Fatalf("ReadFrom: got %q, want %q", buf[:r.n], "reply")
		}
		if r.addr.String() != a2.String() {
			t.Fatalf("ReadFrom: addr %v, want %v", r.addr, a2)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("ReadFrom: no reply within 2s")
	}
}

// TestMultiResolverConnSingleFailure proves one dead resolver does
// not fail the write: the live resolver still gets the query and
// WriteTo still succeeds.
func TestMultiResolverConnSingleFailure(t *testing.T) {
	fake := newFakePacketConn()
	a1 := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 5353}
	a2 := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 5354}
	fake.failAddr[a1.String()] = true
	mc := &multiResolverConn{conn: fake, addrs: []net.Addr{a1, a2}}
	defer mc.Close()

	if _, err := mc.WriteTo([]byte("query"), a1); err != nil {
		t.Fatalf("WriteTo with one dead resolver: %v", err)
	}
	addrs := fake.writtenAddrs()
	if len(addrs) != 2 || addrs[1] != a2.String() {
		t.Fatalf("WriteTo fanned out to %v, want the live resolver %s served", addrs, a2)
	}
}

// TestMultiResolverConnAllDead proves WriteTo fails when every
// resolver refuses the write.
func TestMultiResolverConnAllDead(t *testing.T) {
	fake := newFakePacketConn()
	a1 := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 5353}
	a2 := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 5354}
	fake.failAddr[a1.String()] = true
	fake.failAddr[a2.String()] = true
	mc := &multiResolverConn{conn: fake, addrs: []net.Addr{a1, a2}}
	defer mc.Close()

	if _, err := mc.WriteTo([]byte("query"), a1); err == nil {
		t.Fatal("WriteTo with all resolvers dead: expected error, got nil")
	}
}
