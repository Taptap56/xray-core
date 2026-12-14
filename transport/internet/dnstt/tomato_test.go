package dnstt

import (
	"errors"
	"net"
	"sync"
	"testing"
	"time"
)

// tomatoFakeConn is an in-memory net.PacketConn (the build VM
// blocks real UDP loopback).
type tomatoFakeConn struct {
	mu     sync.Mutex
	writes [][]byte
	in     chan []byte
	closed chan struct{}
	once   sync.Once
}

func newTomatoFakeConn() *tomatoFakeConn {
	return &tomatoFakeConn{in: make(chan []byte, 16), closed: make(chan struct{})}
}

func (f *tomatoFakeConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.writes = append(f.writes, append([]byte(nil), p...))
	return len(p), nil
}

func (f *tomatoFakeConn) ReadFrom(p []byte) (int, net.Addr, error) {
	select {
	case b := <-f.in:
		return copy(p, b), DummyAddr{}, nil
	case <-f.closed:
		return 0, nil, net.ErrClosed
	}
}

func (f *tomatoFakeConn) Close() error {
	f.once.Do(func() { close(f.closed) })
	return nil
}
func (f *tomatoFakeConn) LocalAddr() net.Addr              { return DummyAddr{} }
func (f *tomatoFakeConn) SetDeadline(time.Time) error      { return nil }
func (f *tomatoFakeConn) SetReadDeadline(time.Time) error  { return nil }
func (f *tomatoFakeConn) SetWriteDeadline(time.Time) error { return nil }
func (f *tomatoFakeConn) writeCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.writes)
}

// Multi-socket: writes round-robin over the sockets, reads merge.
func TestMultiSocketRoundRobin(t *testing.T) {
	var fakes []*tomatoFakeConn
	var conns []net.PacketConn
	for i := 0; i < 4; i++ {
		f := newTomatoFakeConn()
		fakes = append(fakes, f)
		conns = append(conns, f)
	}
	m := newMultiSocketConn(conns, false)
	defer m.Close()
	if isMultiResolverTransport(m) {
		t.Fatal("plain multi-socket is not multi-resolver")
	}
	if !isMultiResolverTransport(newMultiSocketConn(conns, true)) {
		t.Fatal("multi-socket over multi-resolver must report it")
	}
	for i := 0; i < 8; i++ {
		if _, err := m.WriteTo([]byte("q"), DummyAddr{}); err != nil {
			t.Fatal(err)
		}
	}
	for i, f := range fakes {
		if f.writeCount() != 2 {
			t.Fatalf("socket %d got %d writes, want 2 (round-robin)", i, f.writeCount())
		}
	}
	// A reply on any socket is read merged.
	fakes[2].in <- []byte("answer")
	buf := make([]byte, 64)
	type res struct {
		n   int
		err error
	}
	ch := make(chan res, 1)
	go func() {
		n, _, err := m.ReadFrom(buf)
		ch <- res{n, err}
	}()
	select {
	case r := <-ch:
		if r.err != nil || string(buf[:r.n]) != "answer" {
			t.Fatalf("merged read %q %v", buf[:r.n], r.err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("merged read timed out")
	}
	// Close closes every socket and unblocks ReadFrom.
	_ = m.Close()
	for i, f := range fakes {
		select {
		case <-f.closed:
		default:
			t.Fatalf("socket %d not closed", i)
		}
	}
	if _, _, err := m.ReadFrom(buf); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("read after close: %v", err)
	}
}

// In-flight limiter: cap grows on answers, shrinks on loss,
// wait blocks at cap and aborts on close.
func TestFlightLimiter(t *testing.T) {
	f := newFlightLimiter(512)
	if f.limit() != 64 {
		t.Fatalf("start cap %d want 64", f.limit())
	}
	done := make(chan struct{})
	for i := 0; i < 64; i++ {
		if !f.wait(done) {
			t.Fatal("wait aborted early")
		}
	}
	blocked := make(chan bool, 1)
	go func() { blocked <- f.wait(done) }()
	select {
	case <-blocked:
		t.Fatal("wait did not block at cap")
	case <-time.After(100 * time.Millisecond):
	}
	f.answered()
	select {
	case ok := <-blocked:
		if !ok {
			t.Fatal("wait aborted after answer")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("answer did not wake wait")
	}
	if f.limit() <= 64 {
		t.Fatalf("cap did not grow: %d", f.limit())
	}
	for len(f.sent) < f.limit() {
		if !f.wait(done) {
			t.Fatal("refill aborted")
		}
	}
	go func() { blocked <- f.wait(done) }()
	time.Sleep(50 * time.Millisecond)
	close(done)
	select {
	case ok := <-blocked:
		if ok {
			t.Fatal("wait should abort on close")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("close did not abort wait")
	}
	// Loss: >5% unanswered in a window cuts the cap.
	g := newFlightLimiter(512)
	now := time.Now()
	g.win = now.Add(-2 * flightTimeout)
	for i := 0; i < 20; i++ {
		g.sent = append(g.sent, now.Add(-2*flightTimeout))
	}
	g.winOK = 20 // 20 lost of 40 = 50% loss
	g.expire(now)
	if g.limit() >= 64 {
		t.Fatalf("cap did not shrink on loss: %d", g.limit())
	}
	// Cap never exceeds max.
	h := newFlightLimiter(64)
	for i := 0; i < 1000; i++ {
		h.answered()
	}
	if h.limit() > 64 {
		t.Fatalf("cap above max: %d", h.limit())
	}
}

func TestApplySockBufNoop(t *testing.T) {
	applySockBuf(newTomatoFakeConn(), 4096) // non-UDP: no-op
	applySockBuf(nil, 4096)
}
