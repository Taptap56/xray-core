package dnstt

import (
	"errors"
	"net"
	"sync"
	"sync/atomic"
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
	// Fresh fakes: a second multiSocketConn on the same conns would
	// spawn competing readers that can steal the answer below.
	other := newMultiSocketConn([]net.PacketConn{newTomatoFakeConn()}, true)
	defer other.Close()
	if !isMultiResolverTransport(other) {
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
	var ids []uint16
	for i := 0; i < 64; i++ {
		id, ok := f.wait(done)
		if !ok {
			t.Fatal("wait aborted early")
		}
		ids = append(ids, id)
	}
	if f.inflight() != 64 {
		t.Fatalf("inflight %d want 64 (ids must be unique)", f.inflight())
	}
	blocked := make(chan bool, 1)
	go func() {
		_, ok := f.wait(done)
		blocked <- ok
	}()
	select {
	case <-blocked:
		t.Fatal("wait did not block at cap")
	case <-time.After(100 * time.Millisecond):
	}
	f.answered(ids[0])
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
	for f.inflight() < f.limit() {
		if _, ok := f.wait(done); !ok {
			t.Fatal("refill aborted")
		}
	}
	go func() {
		_, ok := f.wait(done)
		blocked <- ok
	}()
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
		e := flightEntry{id: uint16(i), seq: uint64(i + 1), t: now.Add(-2 * flightTimeout)}
		g.live[e.id] = e
		g.order = append(g.order, e)
	}
	g.winOK = 20 // 20 lost of 40 = 50% loss
	g.expire(now)
	if g.limit() >= 64 {
		t.Fatalf("cap did not shrink on loss: %d", g.limit())
	}
	// Cap never exceeds max.
	h := newFlightLimiter(64)
	hd := make(chan struct{})
	for i := 0; i < 1000; i++ {
		id, ok := h.wait(hd)
		if !ok {
			t.Fatal("wait aborted")
		}
		h.answered(id)
	}
	if h.limit() > 64 {
		t.Fatalf("cap above max: %d", h.limit())
	}
}

// fix37: answers are matched by DNS ID. A duplicate answer (another
// resolver's copy) or one for a query that is not in flight must not
// retire another query nor grow the cap.
func TestFlightLimiterMatchesByID(t *testing.T) {
	f := newFlightLimiter(512)
	done := make(chan struct{})
	a, _ := f.wait(done)
	b, _ := f.wait(done)
	f.answered(a)
	if f.inflight() != 1 {
		t.Fatalf("inflight %d want 1", f.inflight())
	}
	capAfter, nAfter := f.limit(), f.inflight()
	f.answered(a) // duplicate from a second resolver
	f.answered(a)
	if f.inflight() != nAfter || f.limit() != capAfter {
		t.Fatalf("duplicate answer changed state: inflight %d cap %d", f.inflight(), f.limit())
	}
	f.answered(b)
	if f.inflight() != 0 {
		t.Fatalf("inflight %d want 0", f.inflight())
	}
	// A query that could not be sent is released without counting
	// as loss.
	c, _ := f.wait(done)
	f.cancel(c)
	if f.inflight() != 0 || f.winLo != 0 {
		t.Fatalf("cancel: inflight %d lost %d", f.inflight(), f.winLo)
	}
}

// If the path never echoes query IDs, the limiter falls back to
// FIFO accounting rather than braking on phantom loss.
func TestFlightLimiterIDlessFallback(t *testing.T) {
	f := newFlightLimiter(512)
	for i := 0; i < 40; i++ {
		f.answered(uint16(i))
	}
	if f.limit() <= 64 {
		t.Fatalf("cap did not grow without matching IDs: %d", f.limit())
	}
}

// The expiry follows the measured answer time but never drops below
// 1.6 s and never exceeds the cap.
func TestFlightTimeoutAdapts(t *testing.T) {
	f := newFlightLimiter(512)
	if f.timeout() != flightTimeout {
		t.Fatalf("base timeout %v", f.timeout())
	}
	f.srtt = 2 * time.Second
	if f.timeout() != 4*time.Second {
		t.Fatalf("timeout %v want 4s", f.timeout())
	}
	f.srtt = time.Minute
	if f.timeout() != flightTimeoutMax {
		t.Fatalf("timeout %v want max", f.timeout())
	}
	f.srtt = 100 * time.Millisecond
	if f.timeout() != flightTimeout {
		t.Fatalf("fast resolver must keep the 1.6 s floor: %v", f.timeout())
	}
}

// flakyReadConn fails its first read with a transient error.
type flakyReadConn struct {
	*tomatoFakeConn
	failed atomic.Bool
}

func (f *flakyReadConn) ReadFrom(p []byte) (int, net.Addr, error) {
	if f.failed.CompareAndSwap(false, true) {
		return 0, nil, errors.New("connection refused")
	}
	return f.tomatoFakeConn.ReadFrom(p)
}

// fix37: a transient read error on one socket must not end that
// socket's reader, nor reach the caller.
func TestMultiSocketSurvivesTransientReadError(t *testing.T) {
	flaky := &flakyReadConn{tomatoFakeConn: newTomatoFakeConn()}
	other := newTomatoFakeConn()
	m := newMultiSocketConn([]net.PacketConn{flaky, other}, false)
	defer m.Close()
	flaky.in <- []byte("after-error")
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
		if r.err != nil || string(buf[:r.n]) != "after-error" {
			t.Fatalf("read %q %v", buf[:r.n], r.err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("socket reader died after a transient error")
	}
}

// fix37: a failing socket does not lose the query while another
// socket can still send it.
type failWriteConn struct{ *tomatoFakeConn }

func (failWriteConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	return 0, errors.New("no buffer space")
}

func TestMultiSocketWriteFallsThrough(t *testing.T) {
	good := newTomatoFakeConn()
	m := newMultiSocketConn([]net.PacketConn{
		failWriteConn{newTomatoFakeConn()}, good,
	}, false)
	defer m.Close()
	for i := 0; i < 6; i++ {
		if _, err := m.WriteTo([]byte("q"), DummyAddr{}); err != nil {
			t.Fatalf("write %d: %v", i, err)
		}
	}
	if good.writeCount() != 6 {
		t.Fatalf("good socket got %d writes, want 6", good.writeCount())
	}
}

func TestApplySockBufNoop(t *testing.T) {
	applySockBuf(newTomatoFakeConn(), 4096) // non-UDP: no-op
	applySockBuf(nil, 4096)
}
