package dnstt

import (
	"bufio"
	"context"
	"crypto/rand"
	"io"
	stdnet "net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/signal"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet/dnstt"
)

// r4: ONE QUIC connection spread over N DNSTT sessions ("lanes").
//
// Why: the xray lane reaches ~18 Mbps because a TCP load is divided
// over up to 8 DNSTT sessions (8 UDP sockets, 8 independent query
// clocks, 8 KCP windows). The r3 framing lane pushes everything
// through ONE session. Lanes give QUIC the same parallelism.
//
// Wire (all lanes, same framing as r3 plus one hello at stream start):
//
//	hello: FF FF 'H' '2' ver(1)=1 bundleID(8) laneIdx(1) lanes(1)
//	frame: len(2, BE) + QUIC datagram            (both directions)
//
// The relay maps every stream with the same bundleID to ONE UDP socket
// (one source port => one QUIC connection for Hysteria2). A lane may
// die and re-attach with the same bundleID and idx; QUIC never notices.
//
// Scheduling (uplink): per datagram, join-shortest-queue over lanes
// that are up and not stalled; each lane has a bounded sojourn-drop
// queue (udp_queue.go). QUIC tolerates the small reordering this
// causes (packet numbers); it does NOT tolerate unbounded delay, which
// is why queues are short. Downlink scheduling is the relay's mirror
// image. A lane that has queued data but made no write progress for
// laneStallAfter is skipped (its datagrams go to other lanes), and
// after laneKickAfter it is reset and redialled; other lanes keep
// flowing. Extra lanes (idx>0) are established only under load and
// closed after laneIdleClose of low rate, so idle stays at lane 0's
// ~1 query/s.

const (
	udpLaneStreamBuffer = 256 << 10 // smux per-stream window: bounds server-side standing queue
	laneStallAfter      = 3 * time.Second
	laneKickAfter       = 10 * time.Second
	bundleDeadAfter     = 90 * time.Second // < relay grace (150 s)
	laneIdleClose       = 20 * time.Second
	laneSpawnRate       = 256 << 10 // bytes/s (both directions) above which extra lanes start
	laneLowRate         = 32 << 10  // bytes/s below which extra lanes may close
	minLaneWindow       = 128
)

func writeHello(w io.Writer, id [8]byte, idx, lanes int) error {
	var h [15]byte
	h[0], h[1] = 0xFF, 0xFF
	h[2], h[3] = 'H', '2'
	h[4] = 1
	copy(h[5:13], id[:])
	h[13] = byte(idx)
	h[14] = byte(lanes)
	_, err := w.Write(h[:])
	return err
}

type udpLane struct {
	idx     int
	q       *upQueue
	up      atomic.Bool
	wanted  atomic.Bool
	running atomic.Bool
	lastOK  atomic.Int64 // unix nano: last completed write
	kick    chan struct{}
}

type udpBundle struct {
	ctx    context.Context
	cancel context.CancelFunc
	link   *transport.Link
	dest   net.Destination
	id     [8]byte
	lanes  []*udpLane
	mk     func() (*dnstt.Dialer, error)
	wg     sync.WaitGroup
	wmu    sync.Mutex // serialises link.Writer
	timer  *signal.ActivityTimer
	moved  atomic.Int64
	noLane atomic.Int64
	down0  atomic.Int64 // unix nano since when no lane is up (0 = some lane up)
	failCh chan error
}

func (b *udpBundle) fail(err error) {
	select {
	case b.failCh <- err:
	default:
	}
}

func (b *udpBundle) deliver(p *buf.Buffer) error {
	d := b.dest
	p.UDP = &d
	b.wmu.Lock()
	err := b.link.Writer.WriteMultiBuffer(buf.MultiBuffer{p})
	b.wmu.Unlock()
	return err
}

func (b *udpBundle) schedule(p []byte) {
	now := time.Now().UnixNano()
	var best *udpLane
	var bestQ int64
	for _, l := range b.lanes {
		if !l.up.Load() {
			continue
		}
		qb := l.q.bytes.Load()
		if qb > 0 && now-l.lastOK.Load() > int64(laneStallAfter) {
			continue // stalled: let the others take it
		}
		if best == nil || qb < bestQ {
			best, bestQ = l, qb
		}
	}
	if best == nil {
		b.noLane.Add(1)
		return
	}
	b.moved.Add(int64(len(p)))
	best.q.push(p)
}

func (b *udpBundle) ensure(l *udpLane) {
	if l.wanted.Load() && l.running.CompareAndSwap(false, true) {
		b.wg.Add(1)
		go l.run(b)
	}
}

func (l *udpLane) kickNow() {
	select {
	case l.kick <- struct{}{}:
	default:
	}
}

func (l *udpLane) run(b *udpBundle) {
	defer b.wg.Done()
	defer l.running.Store(false)
	dialer, err := b.mk()
	if err != nil {
		b.fail(errors.New("dnstt: lane dialer").Base(err))
		return
	}
	defer dialer.Close()
	backoff := time.Second
	for b.ctx.Err() == nil && l.wanted.Load() {
		stream, err := dialer.DialContext(b.ctx, "tcp", b.dest.NetAddr())
		if err == nil {
			if err = writeHello(stream, b.id, l.idx, len(b.lanes)); err != nil {
				_ = stream.Close()
			}
		}
		if err != nil {
			select {
			case <-b.ctx.Done():
				return
			case <-time.After(backoff):
			}
			if backoff < 8*time.Second {
				backoff *= 2
			}
			continue
		}
		backoff = time.Second
		l.serve(b, stream)
	}
}

func (l *udpLane) serve(b *udpBundle, stream stdnet.Conn) {
	select { // forget a kick aimed at the previous stream
	case <-l.kick:
	default:
	}
	l.lastOK.Store(time.Now().UnixNano())
	l.up.Store(true)
	done := make(chan struct{})
	var once sync.Once
	stop := func() {
		once.Do(func() {
			close(done)
			_ = stream.Close()
		})
	}
	go func() {
		select {
		case <-b.ctx.Done():
		case <-l.kick:
		case <-done:
		}
		stop()
	}()
	fin := make(chan struct{}, 2)
	go func() {
		_ = pumpUp(stream, l.q, done, func(int) {
			l.lastOK.Store(time.Now().UnixNano())
			b.timer.Update()
		})
		stop()
		fin <- struct{}{}
	}()
	go func() {
		r := bufio.NewReaderSize(stream, 16<<10)
		for {
			p, err := readFramedPacket(r)
			if err != nil {
				break
			}
			n := int64(p.Len())
			if err := b.deliver(p); err != nil {
				b.fail(err)
				break
			}
			b.moved.Add(n)
			b.timer.Update()
		}
		stop()
		fin <- struct{}{}
	}()
	<-fin
	<-fin
	l.up.Store(false)
	l.q.drain()
}

// manage spawns/retires extra lanes by load and watches for dead lanes.
func (b *udpBundle) manage() {
	t := time.NewTicker(500 * time.Millisecond)
	defer t.Stop()
	var last int64
	var lowSince time.Time
	var tick int
	for {
		select {
		case <-b.ctx.Done():
			return
		case <-t.C:
		}
		tick++
		now := time.Now()
		moved := b.moved.Load()
		rate := (moved - last) * 2 // bytes/s over the 500 ms tick
		last = moved
		if len(b.lanes) > 1 {
			switch {
			case rate > laneSpawnRate:
				lowSince = time.Time{}
				for _, l := range b.lanes[1:] {
					l.wanted.Store(true)
				}
			case rate < laneLowRate:
				if lowSince.IsZero() {
					lowSince = now
				} else if now.Sub(lowSince) > laneIdleClose {
					for _, l := range b.lanes[1:] {
						if l.wanted.CompareAndSwap(true, false) {
							l.kickNow()
						}
					}
				}
			default:
				lowSince = time.Time{}
			}
		}
		anyUp := false
		for _, l := range b.lanes {
			b.ensure(l)
			if l.up.Load() {
				anyUp = true
				if l.q.bytes.Load() > 0 && now.UnixNano()-l.lastOK.Load() > int64(laneKickAfter) {
					l.kickNow()
				}
			}
		}
		if anyUp {
			b.down0.Store(0)
		} else if d := b.down0.Load(); d == 0 {
			b.down0.Store(now.UnixNano())
		} else if now.UnixNano()-d > int64(bundleDeadAfter) {
			b.fail(errors.New("dnstt: all UDP lanes down"))
			return
		}
		if tick%20 == 0 && rate > laneLowRate {
			var drops, aged int64
			up := 0
			for _, l := range b.lanes {
				drops += l.q.dropFull.Load()
				aged += l.q.dropAge.Load()
				if l.up.Load() {
					up++
				}
			}
			errors.LogInfo(b.ctx, "dnstt: UDP lanes up=", up, "/", len(b.lanes), " rate=", rate/1024, "KB/s dropFull=", drops, " dropAged=", aged, " noLane=", b.noLane.Load())
		}
	}
}

// processUDPBundle carries one QUIC connection over n parallel DNSTT
// sessions. It replaces processUDP's single framed stream when the
// entry tuning has lanes=n (n>1).
func (c *Client) processUDPBundle(ctx context.Context, link *transport.Link, destination net.Destination, n int) error {
	p := c.policyManager.ForLevel(0)
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	// The entry's KCP window is the TOTAL budget, like sessions=N.
	win := int(c.config.KcpWindow)
	if win <= 0 {
		win = dnstt.DefaultKCPWindow
	}
	win /= n
	if win < minLaneWindow {
		win = minLaneWindow
	}
	b := &udpBundle{
		ctx:    ctx,
		cancel: cancel,
		link:   link,
		dest:   destination,
		failCh: make(chan error, 1),
	}
	b.mk = func() (*dnstt.Dialer, error) {
		d, err := dnstt.NewDialerWithSessions(c.config.Ns, c.config.Pubkey, c.config.Resolver, win, c.config.RecordType, 1)
		if err != nil {
			return nil, err
		}
		d.SetStreamBuffer(udpLaneStreamBuffer)
		return d, nil
	}
	if _, err := rand.Read(b.id[:]); err != nil {
		return errors.New("dnstt: bundle id").Base(err)
	}
	b.timer = signal.CancelAfterInactivity(ctx, cancel, p.Timeouts.ConnectionIdle)
	target := dnstt.CurrentTuning().QueueTarget()
	for i := 0; i < n; i++ {
		b.lanes = append(b.lanes, &udpLane{
			idx:  i,
			q:    newUpQueue(udpUpQueueBytes, target),
			kick: make(chan struct{}, 1),
		})
	}
	b.lanes[0].wanted.Store(true)
	b.ensure(b.lanes[0])

	b.wg.Add(1)
	go func() {
		defer b.wg.Done()
		b.manage()
	}()
	upErr := make(chan error, 1)
	go func() {
		for {
			mb, err := link.Reader.ReadMultiBuffer()
			if err != nil {
				upErr <- err
				return
			}
			for _, x := range mb {
				if !x.IsEmpty() {
					b.schedule(x.Bytes())
				}
			}
			buf.ReleaseMulti(mb)
			b.timer.Update()
		}
	}()

	var firstErr error
	select {
	case <-ctx.Done():
	case firstErr = <-upErr:
	case firstErr = <-b.failCh:
	}
	cancel()
	if closer, ok := link.Writer.(io.Closer); ok {
		_ = closer.Close()
	}
	common.Interrupt(link.Reader)
	b.wg.Wait()
	if firstErr != nil {
		return errors.New("dnstt: UDP bundle ends").Base(firstErr)
	}
	return nil
}
