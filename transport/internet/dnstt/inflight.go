package dnstt

import (
	"crypto/rand"
	"encoding/binary"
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
// the client brake instead of flooding harder. Off unless the
// entry tuning sets inflight; nil limiter = old behaviour.
//
// fix37: queries are matched to answers by DNS message ID, not
// by position. The old FIFO accounting had three flaws:
//
//   - with several resolvers fanned out (multiResolverConn) one
//     query yields N answers, and each answer retired a different
//     query, so the real number in flight was understated and the
//     cap grew N times too fast;
//   - an answer that arrived after its query had expired retired
//     an unrelated newer query;
//   - answers reordered across sockets retired the wrong query.
//
// A duplicate or late answer now changes nothing. The expiry
// time also follows the measured answer time (2 x smoothed RTT,
// never below 1.6 s, at most 6 s) so a slow resolver, or a server
// that holds empty polls for about a second, is not counted as
// lossy just because it is slow.
//
// If the resolver path does not echo query IDs (no answer ever
// matched in the first 16), the limiter falls back to the old
// FIFO accounting instead of braking on phantom loss.
type flightLimiter struct {
	mu       sync.Mutex
	order    []flightEntry          // sent order, oldest first
	live     map[uint16]flightEntry // unanswered queries by ID
	seq      uint64
	cap      float64
	min, max float64
	ssthresh float64
	cut      time.Time
	wake     chan struct{}

	win          time.Time
	winOK, winLo int

	srtt               time.Duration
	matched, unmatched int
	fifo               bool
}

type flightEntry struct {
	id  uint16
	seq uint64
	t   time.Time
}

const (
	flightStart   = 64
	flightMin     = 32
	flightTimeout = 1600 * time.Millisecond
	// flightTimeoutMax bounds the RTT-adaptive expiry.
	flightTimeoutMax = 6 * time.Second
	// lossCut: the cap only shrinks when more than this share of
	// the queries in a window went unanswered. Public resolvers
	// drop a few percent all the time; cutting on every loss
	// walks the cap down to the minimum and keeps it there.
	lossCut = 0.05
	// regrowAfter: after this long without a cut the cap may
	// grow quickly again.
	regrowAfter = 10 * time.Second
	// flightIDless: this many answers in a row that match no
	// query, before any matched, switch to FIFO accounting.
	flightIDless = 16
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
		live:     make(map[uint16]flightEntry),
		wake:     make(chan struct{}, 1),
	}
}

// limit is the current in-flight cap (for tests/diagnostics).
func (f *flightLimiter) limit() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return int(f.cap)
}

// inflight is the number of unanswered queries (tests/diagnostics).
func (f *flightLimiter) inflight() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.live)
}

// timeout is how long a query may stay unanswered before it counts
// as lost. Caller holds f.mu.
func (f *flightLimiter) timeout() time.Duration {
	to := flightTimeout
	if d := 2 * f.srtt; d > to {
		to = d
	}
	if to > flightTimeoutMax {
		to = flightTimeoutMax
	}
	return to
}

// stale reports whether e no longer stands for an unanswered query
// (answered, cancelled, or its ID was reused). Caller holds f.mu.
func (f *flightLimiter) stale(e flightEntry) bool {
	cur, ok := f.live[e.id]
	return !ok || cur.seq != e.seq
}

func (f *flightLimiter) expire(now time.Time) {
	to := f.timeout()
	n := 0
	for n < len(f.order) {
		e := f.order[n]
		if f.stale(e) {
			n++
			continue
		}
		if now.Sub(e.t) <= to {
			break
		}
		delete(f.live, e.id)
		f.winLo++
		n++
	}
	f.order = f.order[n:]
	if now.Sub(f.win) < to {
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

// popOldest retires the oldest unanswered query (FIFO fallback).
// Caller holds f.mu.
func (f *flightLimiter) popOldest() {
	for len(f.order) > 0 {
		e := f.order[0]
		f.order = f.order[1:]
		if f.stale(e) {
			continue
		}
		delete(f.live, e.id)
		return
	}
}

// newID picks a random DNS message ID that no unanswered query is
// using, so an answer can be matched to exactly one query. Caller
// holds f.mu.
func (f *flightLimiter) newID() uint16 {
	var b [2]byte
	var id uint16
	for i := 0; i < 64; i++ {
		_, _ = rand.Read(b[:])
		id = binary.BigEndian.Uint16(b[:])
		if _, busy := f.live[id]; !busy {
			return id
		}
	}
	return id
}

// answered records one response carrying the DNS message ID id. It
// retires that query and grows the cap a step; a duplicate answer
// (another resolver's copy) or one for a query that already expired
// changes nothing.
func (f *flightLimiter) answered(id uint16) {
	now := time.Now()
	f.mu.Lock()
	ok := false
	if f.fifo {
		f.popOldest()
		ok = true
	} else if e, found := f.live[id]; found {
		delete(f.live, id)
		f.matched++
		if d := now.Sub(e.t); d > 0 {
			if f.srtt == 0 {
				f.srtt = d
			} else {
				f.srtt += (d - f.srtt) / 8
			}
		}
		ok = true
	} else if f.matched == 0 {
		f.unmatched++
		if f.unmatched >= flightIDless {
			f.fifo = true
		}
	}
	if !ok {
		f.mu.Unlock()
		return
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

// cancel retires a query that could not be sent at all, without
// counting it as lost.
func (f *flightLimiter) cancel(id uint16) {
	f.mu.Lock()
	delete(f.live, id)
	f.mu.Unlock()
	select {
	case f.wake <- struct{}{}:
	default:
	}
}

// wait blocks until sending one more query stays within the cap,
// records it as in flight, and returns the DNS message ID the query
// must carry. It returns false if done closes first (session
// teardown), so sendLoop never hangs on a dead session.
func (f *flightLimiter) wait(done <-chan struct{}) (uint16, bool) {
	for {
		now := time.Now()
		f.mu.Lock()
		f.expire(now)
		if len(f.live) < int(f.cap) {
			id := f.newID()
			f.seq++
			e := flightEntry{id: id, seq: f.seq, t: now}
			f.live[id] = e
			f.order = append(f.order, e)
			f.mu.Unlock()
			return id, true
		}
		d := f.timeout()
		if len(f.order) > 0 {
			d -= now.Sub(f.order[0].t)
		}
		d += time.Millisecond
		if d < time.Millisecond {
			d = time.Millisecond
		}
		f.mu.Unlock()
		t := time.NewTimer(d)
		select {
		case <-done:
			t.Stop()
			return 0, false
		case <-f.wake:
		case <-t.C:
		}
		t.Stop()
	}
}
