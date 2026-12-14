package wireguard

// AmneziaWG support: when the config carries amnezia parameters
// (jc/jmin/jmax/s1/s2/h1-h4) the client runs the amneziawg-go
// device instead of the plain WireGuard device. amneziawg-go is a
// fork of wireguard-go with the same tun/conn shapes, so the
// existing netstack TUN and UDP bind are reused through thin
// adapters that only translate the fork's nominal types.
//
// The plain path is untouched: no amnezia params, no behavior
// change. Note the bind's reserved-byte rewriting (WARP) is
// disabled on the amnezia path, because h1-h4 replace the whole
// message-type word the reserved bytes live in.

import (
	"fmt"
	"strings"

	aconn "github.com/amnezia-vpn/amneziawg-go/conn"
	atun "github.com/amnezia-vpn/amneziawg-go/tun"
	zconn "golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/tun"
)

// amneziaEnabled reports whether any amnezia parameter is set.
func amneziaEnabled(p *AmneziaParams) bool {
	return p != nil && (p.Jc|p.Jmin|p.Jmax|p.S1|p.S2|p.H1|p.H2|p.H3|p.H4) != 0
}

// amneziaIPC renders the parameters as UAPI lines for IpcSet. Only
// non-zero values are sent, so unset parameters keep the device
// defaults (h1-h4 default to the plain WireGuard type words).
func amneziaIPC(p *AmneziaParams) string {
	var b strings.Builder
	for _, kv := range []struct {
		key string
		val uint32
	}{
		{"jc", p.Jc}, {"jmin", p.Jmin}, {"jmax", p.Jmax},
		{"s1", p.S1}, {"s2", p.S2},
		{"h1", p.H1}, {"h2", p.H2}, {"h3", p.H3}, {"h4", p.H4},
	} {
		if kv.val != 0 {
			fmt.Fprintf(&b, "%s=%d\n", kv.key, kv.val)
		}
	}
	return b.String()
}

// amneziaTun adapts a wireguard-go tun.Device (the netstack or
// kernel TUN, wrapped in blockup) to the amneziawg-go interface.
type amneziaTun struct {
	tun.Device
	events chan atun.Event
}

func newAmneziaTun(dev tun.Device) *amneziaTun {
	t := &amneziaTun{Device: dev, events: make(chan atun.Event, 10)}
	go func() {
		// Event values are identical in both forks (Up/Down/MTU).
		for e := range dev.Events() {
			t.events <- atun.Event(e)
		}
		close(t.events)
	}()
	return t
}

func (t *amneziaTun) Events() <-chan atun.Event { return t.events }

var _ atun.Device = (*amneziaTun)(nil)

// amneziaBind adapts the xray UDP bind to the amneziawg-go
// conn.Bind interface, translating endpoints between the forks.
type amneziaBind struct {
	b *bind
}

func (a *amneziaBind) Open(port uint16) ([]aconn.ReceiveFunc, uint16, error) {
	fns, actualPort, err := a.b.Open(port)
	if err != nil {
		return nil, 0, err
	}
	out := make([]aconn.ReceiveFunc, len(fns))
	for i, fn := range fns {
		fn := fn
		out[i] = func(bufs [][]byte, sizes []int, eps []aconn.Endpoint) (int, error) {
			zeps := make([]zconn.Endpoint, len(eps))
			n, err := fn(bufs, sizes, zeps)
			for j := 0; j < n; j++ {
				if ep, ok := zeps[j].(*zconn.StdNetEndpoint); ok {
					eps[j] = &aconn.StdNetEndpoint{AddrPort: ep.AddrPort}
				}
			}
			return n, err
		}
	}
	return out, actualPort, nil
}

func (a *amneziaBind) Close() error              { return a.b.Close() }
func (a *amneziaBind) SetMark(mark uint32) error { return a.b.SetMark(mark) }
func (a *amneziaBind) BatchSize() int            { return a.b.BatchSize() }

func (a *amneziaBind) Send(bufs [][]byte, ep aconn.Endpoint) error {
	std, ok := ep.(*aconn.StdNetEndpoint)
	if !ok {
		return aconn.ErrWrongEndpointType
	}
	return a.b.Send(bufs, &zconn.StdNetEndpoint{AddrPort: std.AddrPort})
}

func (a *amneziaBind) ParseEndpoint(s string) (aconn.Endpoint, error) {
	ep, err := a.b.ParseEndpoint(s)
	if err != nil {
		return nil, err
	}
	std, ok := ep.(*zconn.StdNetEndpoint)
	if !ok {
		return nil, aconn.ErrWrongEndpointType
	}
	return &aconn.StdNetEndpoint{AddrPort: std.AddrPort}, nil
}

var _ aconn.Bind = (*amneziaBind)(nil)
