package dnstt

import (
	"bufio"
	"io"
	"sync/atomic"
	"time"
)

// r4: bounded datagram queue in front of every framed DNSTT stream.
//
// DNSTT (KCP) is a RELIABLE transport: it never drops, so when QUIC
// sends faster than the DNS path drains, the excess is not lost, it is
// parked (KCP window, smux buffer, pipe) and QUIC just sees the RTT
// grow. That standing queue is what r2/r3 measured (upload alone makes
// ping 5-15x, recovery 40-50 s) and why only a fixed-rate brake
// (brutal) helped. This queue turns delay back into loss: a datagram
// that waited longer than the sojourn target is dropped at dequeue,
// and a full queue drops the newest. QUIC then reacts as it was
// designed to, with BBR (no brutal cap).

const (
	// udpUpQueueBytes caps one lane's queue in bytes.
	udpUpQueueBytes = 48 << 10
	// udpUpQueueItems caps one lane's queue in datagrams.
	udpUpQueueItems = 512
	// udpUpBatch is how many queued datagrams are written per flush.
	udpUpBatch = 16
)

type upItem struct {
	b []byte
	t time.Time
}

type upQueue struct {
	ch       chan upItem
	bytes    atomic.Int64
	maxBytes int64
	target   time.Duration
	dropFull atomic.Int64
	dropAge  atomic.Int64
}

func newUpQueue(maxBytes int64, target time.Duration) *upQueue {
	return &upQueue{ch: make(chan upItem, udpUpQueueItems), maxBytes: maxBytes, target: target}
}

// push copies p into the queue. It reports false when p was dropped.
func (q *upQueue) push(p []byte) bool {
	n := int64(len(p))
	if q.bytes.Load()+n > q.maxBytes {
		q.dropFull.Add(1)
		return false
	}
	cp := make([]byte, len(p))
	copy(cp, p)
	select {
	case q.ch <- upItem{b: cp, t: time.Now()}:
		q.bytes.Add(n)
		return true
	default:
		q.dropFull.Add(1)
		return false
	}
}

// pop blocks for the next fresh datagram; stale ones are dropped.
// ok is false once done is closed.
func (q *upQueue) pop(done <-chan struct{}) ([]byte, bool) {
	for {
		select {
		case <-done:
			return nil, false
		case it := <-q.ch:
			q.bytes.Add(-int64(len(it.b)))
			if time.Since(it.t) > q.target {
				q.dropAge.Add(1)
				continue
			}
			return it.b, true
		}
	}
}

// popNow is pop without blocking.
func (q *upQueue) popNow() ([]byte, bool) {
	for {
		select {
		case it := <-q.ch:
			q.bytes.Add(-int64(len(it.b)))
			if time.Since(it.t) > q.target {
				q.dropAge.Add(1)
				continue
			}
			return it.b, true
		default:
			return nil, false
		}
	}
}

// drain discards everything queued (a dead lane's backlog is useless:
// QUIC has already declared those datagrams lost).
func (q *upQueue) drain() {
	for {
		select {
		case it := <-q.ch:
			q.bytes.Add(-int64(len(it.b)))
		default:
			return
		}
	}
}

// pumpUp writes queued datagrams to w as length-prefixed frames, a
// small batch per flush, until done closes or a write fails. progress
// is called with the payload bytes of each completed flush.
func pumpUp(w io.Writer, q *upQueue, done <-chan struct{}, progress func(n int)) error {
	bw := bufio.NewWriterSize(w, 16<<10)
	for {
		p, ok := q.pop(done)
		if !ok {
			return io.ErrClosedPipe
		}
		total := len(p)
		if err := writeFramedPacket(bw, p); err != nil {
			return err
		}
		for i := 1; i < udpUpBatch; i++ {
			p2, ok := q.popNow()
			if !ok {
				break
			}
			total += len(p2)
			if err := writeFramedPacket(bw, p2); err != nil {
				return err
			}
		}
		if err := bw.Flush(); err != nil {
			return err
		}
		if progress != nil {
			progress(total)
		}
	}
}
