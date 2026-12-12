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
		return len(f.Payload) == HelloSize || len(f.Payload) == HelloSizeV2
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
//
// fix31 hello v2 appends Window (KCP window proposal, packets — the
// fix30 client tuning could not move the server's 512), Workers16
// (the old 1-byte field capped at 255) and EDNS. Parsers accept both
// sizes; a v2 client falls back to a v1 hello if a pre-fix31 server
// never answers.
type Hello struct {
	Nonce     uint32 // distinguishes a restarted client reusing a session id
	DownMTU   uint16 // requested max KCP packet size, server -> client
	FECData   byte
	FECPar    byte
	Workers   byte // legacy cap-255 copy of Workers16
	Record    uint16
	Window    uint16 // v2: KCP window proposal (0 = legacy/default)
	Workers16 uint16 // v2: parallel query cap, uncapped by the byte
	EDNS      uint16 // v2: advertised EDNS UDP size
}

const HelloSize = 4 + 2 + 1 + 1 + 1 + 2
const HelloSizeV2 = HelloSize + 2 + 2 + 2

func (h Hello) Marshal() []byte {
	size := HelloSize
	if h.Window > 0 || h.Workers16 > 255 || h.EDNS > 0 {
		size = HelloSizeV2
	}
	out := make([]byte, size)
	binary.BigEndian.PutUint32(out[0:4], h.Nonce)
	binary.BigEndian.PutUint16(out[4:6], h.DownMTU)
	out[6] = h.FECData
	out[7] = h.FECPar
	out[8] = h.Workers
	binary.BigEndian.PutUint16(out[9:11], h.Record)
	if size == HelloSizeV2 {
		binary.BigEndian.PutUint16(out[11:13], h.Window)
		binary.BigEndian.PutUint16(out[13:15], h.Workers16)
		binary.BigEndian.PutUint16(out[15:17], h.EDNS)
	}
	return out
}

func ParseHello(data []byte) (Hello, error) {
	if len(data) != HelloSize && len(data) != HelloSizeV2 {
		return Hello{}, ErrBadFrame
	}
	h := Hello{
		Nonce:   binary.BigEndian.Uint32(data[0:4]),
		DownMTU: binary.BigEndian.Uint16(data[4:6]),
		FECData: data[6],
		FECPar:  data[7],
		Workers: data[8],
		Record:  binary.BigEndian.Uint16(data[9:11]),
	}
	h.Workers16 = uint16(h.Workers)
	if len(data) == HelloSizeV2 {
		h.Window = binary.BigEndian.Uint16(data[11:13])
		if w := binary.BigEndian.Uint16(data[13:15]); w > 0 {
			h.Workers16 = w
		}
		h.EDNS = binary.BigEndian.Uint16(data[15:17])
	}
	return h, nil
}

// HelloAck is the server session-setup answer. fix31 appends the
// authoritative KCP Window (negotiated from the hello proposal,
// capped by the server) and MaxHeld; parsers accept both sizes.
type HelloAck struct {
	Nonce   uint32
	DownMTU uint16 // authoritative max KCP packet size, server -> client
	FECData byte   // authoritative FEC (client must adopt)
	FECPar  byte
	Window  uint16 // v2: authoritative KCP window, packets
	MaxHeld uint16 // v2: server held-query cap per session
}

const HelloAckSize = 4 + 2 + 1 + 1
const HelloAckSizeV2 = HelloAckSize + 2 + 2

func (h HelloAck) Marshal() []byte {
	size := HelloAckSize
	if h.Window > 0 || h.MaxHeld > 0 {
		size = HelloAckSizeV2
	}
	out := make([]byte, size)
	binary.BigEndian.PutUint32(out[0:4], h.Nonce)
	binary.BigEndian.PutUint16(out[4:6], h.DownMTU)
	out[6] = h.FECData
	out[7] = h.FECPar
	if size == HelloAckSizeV2 {
		binary.BigEndian.PutUint16(out[8:10], h.Window)
		binary.BigEndian.PutUint16(out[10:12], h.MaxHeld)
	}
	return out
}

func ParseHelloAck(data []byte) (HelloAck, error) {
	if len(data) != HelloAckSize && len(data) != HelloAckSizeV2 {
		return HelloAck{}, ErrBadFrame
	}
	ack := HelloAck{
		Nonce:   binary.BigEndian.Uint32(data[0:4]),
		DownMTU: binary.BigEndian.Uint16(data[4:6]),
		FECData: data[6],
		FECPar:  data[7],
	}
	if len(data) == HelloAckSizeV2 {
		ack.Window = binary.BigEndian.Uint16(data[8:10])
		ack.MaxHeld = binary.BigEndian.Uint16(data[10:12])
	}
	return ack, nil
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
