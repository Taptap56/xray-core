// Package wire defines the thin TaptapDNS frame carried inside DNS
// queries (base36 labels) and responses (SvcParam 0xff00 / TXT):
//
//	[ver 1B][session 2B][flags 1B][seq 2B][payload...]
//
// The payload of a data frame is a bundle of length-prefixed KCP
// packets: [len 2B][packet]... so small KCP packets (ACKs, FEC parity)
// share one query/response instead of each eating a slot.
package wire

import (
	"encoding/binary"
	"errors"
)

const (
	Version    = 1
	HeaderSize = 6
)

const (
	FlagPoll     = 1 << 0 // client poll, no payload; server may long-poll
	FlagData     = 1 << 1 // payload is a KCP packet bundle
	FlagPong     = 1 << 2 // server answer with no data available
	FlagHello    = 1 << 3 // client session setup; payload = Hello
	FlagHelloAck = 1 << 4 // server session setup answer; payload = HelloAck
	FlagBye      = 1 << 5 // server does not know this session; re-hello
)

const knownFlags = FlagPoll | FlagData | FlagPong | FlagHello | FlagHelloAck | FlagBye

var ErrBadFrame = errors.New("bad taptapdns frame")

type Frame struct {
	Session uint16
	Flags   byte
	Seq     uint16
	Payload []byte
}

func (f Frame) Marshal() []byte {
	out := make([]byte, HeaderSize+len(f.Payload))
	out[0] = Version
	binary.BigEndian.PutUint16(out[1:3], f.Session)
	out[3] = f.Flags
	binary.BigEndian.PutUint16(out[4:6], f.Seq)
	copy(out[HeaderSize:], f.Payload)
	return out
}

func Parse(data []byte) (Frame, error) {
	if len(data) < HeaderSize || data[0] != Version {
		return Frame{}, ErrBadFrame
	}
	f := Frame{
		Session: binary.BigEndian.Uint16(data[1:3]),
		Flags:   data[3],
		Seq:     binary.BigEndian.Uint16(data[4:6]),
		Payload: data[HeaderSize:],
	}
	if f.Session == 0 || f.Flags&^knownFlags != 0 || f.Flags == 0 {
		return Frame{}, ErrBadFrame
	}
	return f, nil
}

// ValidPlaintext is the trial-decryption validator: a decrypted frame
// must parse and carry a plausible flag combination for its direction.
func ValidPlaintext(data []byte) bool {
	f, err := Parse(data)
	if err != nil {
		return false
	}
	switch {
	case f.Flags&FlagHello != 0:
		return len(f.Payload) == HelloSize
	case f.Flags&FlagData != 0:
		_, err := UnpackBundle(f.Payload)
		return err == nil && len(f.Payload) > 0
	case f.Flags == FlagPoll:
		return len(f.Payload) == 0
	default:
		return false
	}
}

// Hello is the client session-setup payload. FEC and DownMTU are
// proposals; the server answers with the authoritative values in
// HelloAck (KCP FEC must match on both ends, and the server owns the
// download packet size).
type Hello struct {
	Nonce   uint32 // distinguishes a restarted client reusing a session id
	DownMTU uint16 // requested max KCP packet size, server -> client
	FECData byte
	FECPar  byte
	Workers byte
	Record  uint16
}

const HelloSize = 4 + 2 + 1 + 1 + 1 + 2

func (h Hello) Marshal() []byte {
	out := make([]byte, HelloSize)
	binary.BigEndian.PutUint32(out[0:4], h.Nonce)
	binary.BigEndian.PutUint16(out[4:6], h.DownMTU)
	out[6] = h.FECData
	out[7] = h.FECPar
	out[8] = h.Workers
	binary.BigEndian.PutUint16(out[9:11], h.Record)
	return out
}

func ParseHello(data []byte) (Hello, error) {
	if len(data) != HelloSize {
		return Hello{}, ErrBadFrame
	}
	return Hello{
		Nonce:   binary.BigEndian.Uint32(data[0:4]),
		DownMTU: binary.BigEndian.Uint16(data[4:6]),
		FECData: data[6],
		FECPar:  data[7],
		Workers: data[8],
		Record:  binary.BigEndian.Uint16(data[9:11]),
	}, nil
}

// HelloAck is the server session-setup answer.
type HelloAck struct {
	Nonce   uint32
	DownMTU uint16 // authoritative max KCP packet size, server -> client
	FECData byte   // authoritative FEC (client must adopt)
	FECPar  byte
}

const HelloAckSize = 4 + 2 + 1 + 1

func (h HelloAck) Marshal() []byte {
	out := make([]byte, HelloAckSize)
	binary.BigEndian.PutUint32(out[0:4], h.Nonce)
	binary.BigEndian.PutUint16(out[4:6], h.DownMTU)
	out[6] = h.FECData
	out[7] = h.FECPar
	return out
}

func ParseHelloAck(data []byte) (HelloAck, error) {
	if len(data) != HelloAckSize {
		return HelloAck{}, ErrBadFrame
	}
	return HelloAck{
		Nonce:   binary.BigEndian.Uint32(data[0:4]),
		DownMTU: binary.BigEndian.Uint16(data[4:6]),
		FECData: data[6],
		FECPar:  data[7],
	}, nil
}

// PackBundle packs as many packets as fit in budget bytes.
// Returns the payload and how many packets were packed.
func PackBundle(packets [][]byte, budget int) ([]byte, int) {
	size := 0
	n := 0
	for _, p := range packets {
		if size+2+len(p) > budget {
			break
		}
		size += 2 + len(p)
		n++
	}
	if n == 0 {
		return nil, 0
	}
	out := make([]byte, 0, size)
	var lb [2]byte
	for _, p := range packets[:n] {
		binary.BigEndian.PutUint16(lb[:], uint16(len(p)))
		out = append(out, lb[:]...)
		out = append(out, p...)
	}
	return out, n
}

// BundleSize is the packed size of one packet.
func BundleSize(packetLen int) int { return 2 + packetLen }

func UnpackBundle(payload []byte) ([][]byte, error) {
	var out [][]byte
	for len(payload) > 0 {
		if len(payload) < 2 {
			return nil, ErrBadFrame
		}
		n := int(binary.BigEndian.Uint16(payload[:2]))
		payload = payload[2:]
		if n == 0 || n > len(payload) {
			return nil, ErrBadFrame
		}
		out = append(out, payload[:n])
		payload = payload[n:]
	}
	return out, nil
}

// Dedup is a sliding-window duplicate filter for 16-bit frame seqs.
// Resolvers occasionally deliver a query/response twice; KCP tolerates
// duplicates, but a duplicated payload also triggers duplicate ACKs and
// spurious fast retransmits, so each direction filters by seq.
type Dedup struct {
	highest int32 // highest seq seen, -1 initially (extended space)
	bits    [4096 / 64]uint64
	started bool
}

// Seen reports whether seq was already delivered; if not, it records it.
func (d *Dedup) Seen(seq uint16) bool {
	if !d.started {
		d.started = true
		d.highest = int32(seq)
		d.bits[seq%4096/64] |= 1 << (seq % 64)
		return false
	}
	// Map seq into the extended space near highest.
	ext := d.highest + int32(int16(seq-uint16(d.highest)))
	if ext > d.highest {
		// Advance: clear bits for the range we pass.
		for s := d.highest + 1; s <= ext && s <= d.highest+4096; s++ {
			d.bits[uint16(s)%4096/64] &^= 1 << (uint16(s) % 64)
		}
		if ext-d.highest > 4096 {
			d.bits = [4096 / 64]uint64{}
		}
		d.highest = ext
	} else if d.highest-ext >= 4096 {
		return false // too old to track; let KCP dedup it
	}
	idx := seq % 4096
	if d.bits[idx/64]&(1<<(idx%64)) != 0 {
		return true
	}
	d.bits[idx/64] |= 1 << (idx % 64)
	return false
}
