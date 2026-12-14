package dnstt

import (
	"math"
	"sync"
	"time"
)

// flightLimiter is Tomato Tunnel's adaptive in-flight query cap
// (tuning inflight=N): at most cap queries may be unanswered at
// once. The cap starts at 64, grows while answers come back
// (fast below ssthresh, +1/cap above it, TCP-style) and shrinks
// x0.85 when more than 5% of a 1.6 s window's queries go
// unanswered, so a resolver that starts dropping queries makes
// the client brake instead of flooding harder. Queries older
// than 1.6 s expire out of the in-flight count. Off unless the
// entry tuning sets inflight; nil limiter = old behaviour.
type flightLimiter struct {
	mu       sync.Mutex
	sent     []time.Time
	cap      float64
	min, max float64
	ssthresh float64
	cut      time.Time
	wake     chan struct{}

	win          time.Time
	winOK, winLo int
}

const (
	flightStart   = 64
	flightMin     = 32
	flightTimeout = 1600 * time.Millisecond
	// lossCut: the cap only shrinks when more than this share of
	// the queries in a window went unanswered. Public resolvers
	// drop a few percent all the time; cutting on every loss
	// walks the cap down to the minimum and keeps it there.
	lossCut = 0.05
	// regrowAfter: after this long without a cut the cap may
	// grow quickly again.
	regrowAfter = 10 * time.Second
)

func newFlightLimiter(maxCap int) *flightLimiter {
	if maxCap < flightMin {
		maxCap = flightMin
	}
	return &flightLimiter{
		cap:      flightStart,
		min:      flightMin,
		max:      float64(maxCap),
		ssthresh: float64(maxCap),
		wake:     make(chan struct{}, 1),
	}
}

// limit is the current in-flight cap (for tests/diagnostics).
func (f *flightLimiter) limit() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return int(f.cap)
}

func (f *flightLimiter) expire(now time.Time) {
	n := 0
	for n < len(f.sent) && now.Sub(f.sent[n]) > flightTimeout {
		n++
	}
	f.sent = f.sent[n:]
	f.winLo += n
	if now.Sub(f.win) < flightTimeout {
		return
	}
	total := f.winOK + f.winLo
	if total > 0 && float64(f.winLo) > lossCut*float64(total) {
		f.cut = now
		f.cap *= 0.85
		if f.cap < f.min {
			f.cap = f.min
		}
		f.ssthresh = f.cap
	} else if f.ssthresh < f.max && now.Sub(f.cut) > regrowAfter {
		f.cut = now
		f.ssthresh = math.Min(f.max, f.cap*2)
	}
	f.win, f.winOK, f.winLo = now, 0, 0
}

// answered records one response: one fewer query in flight, and
// the cap grows a step.
func (f *flightLimiter) answered() {
	f.mu.Lock()
	if len(f.sent) > 0 {
		f.sent = f.sent[1:]
	}
	f.winOK++
	if f.cap < f.ssthresh {
		f.cap++
	} else {
		f.cap += 1 / f.cap
	}
	if f.cap > f.max {
		f.cap = f.max
	}
	f.mu.Unlock()
	select {
	case f.wake <- struct{}{}:
	default:
	}
}

// wait blocks until sending one more query stays within the cap,
// records it as in flight, and returns true. It returns false if
// done closes first (session teardown), so sendLoop never hangs
// on a dead session.
func (f *flightLimiter) wait(done <-chan struct{}) bool {
	for {
		now := time.Now()
		f.mu.Lock()
		f.expire(now)
		if len(f.sent) < int(f.cap) {
			f.sent = append(f.sent, now)
			f.mu.Unlock()
			return true
		}
		d := flightTimeout - now.Sub(f.sent[0]) + time.Millisecond
		f.mu.Unlock()
		t := time.NewTimer(d)
		select {
		case <-done:
			t.Stop()
			return false
		case <-f.wake:
		case <-t.C:
		}
		t.Stop()
	}
}
