// Package turbotunnel is facilities for embedding packet-based reliability
// protocols inside other protocols.
//
// https://github.com/net4people/bbs/issues/9
package dnstt

import "errors"

// QueueSize is the size of send and receive queues in QueuePacketConn and
// RemoteMap. v7-fix13: raised from 128 to 8192 (1FTunnel's libdnstt
// uses 8192 for both queues). The queues silently DROP when full, so
// they must stay well above the KCP window (default 4096), otherwise
// KCP bursts are cut and recover only through RTO.
const QueueSize = 16384

var errClosedPacketConn = errors.New("operation on closed connection")
var errNotImplemented = errors.New("not implemented")

// DummyAddr is a placeholder net.Addr, for when a programming interface
// requires a net.Addr but there is none relevant. All DummyAddrs compare equal
// to each other.
type DummyAddr struct{}

func (addr DummyAddr) Network() string { return "dummy" }
func (addr DummyAddr) String() string  { return "dummy" }
