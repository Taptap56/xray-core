// Package dnsx builds and parses the DNS messages that carry
// TaptapDNS frames.
//
// Upload: the encrypted frame is lower-base36 encoded into query labels
// under the tunnel domain (same encoding as MasterDnsVPN, adapted from
// its internal/dnsparser transport, MIT).
//
// Download: for SVCB (64, "1F") and HTTPS (65, "1FT2") queries the
// encrypted frame rides raw (binary) in one SvcParam 0xff00 value in a
// single answer RR — the transport proven by our DNSTT/MasterDnsVPN
// forks on XL. For TXT (16) the frame is base64 split across
// character-strings of one RR.
package dnsx

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/xtls/xray-core/proxy/taptapdns/internal/basecodec"
)

const (
	TypeTXT   = 16
	TypeSVCB  = 64
	TypeHTTPS = 65
	TypeOPT   = 41
	classIN   = 1

	headerSize    = 12
	maxNameLen    = 253
	maxLabelLen   = 63
	svcParamKey   = 0xff00
	optRecordSize = 11
)

var (
	ErrInvalidName = errors.New("invalid dns name")
	ErrPacketShort = errors.New("dns packet too short")
	ErrNoAnswer    = errors.New("dns answer missing")
	ErrWrongDomain = errors.New("query not under tunnel domain")
	ErrBadMessage  = errors.New("malformed dns message")
)

// ParseRecordType maps "1ft2"/"https"/"65", "1f"/"svcb"/"64",
// "txt"/"16" to a qtype.
func ParseRecordType(s string) (uint16, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "1ft2", "https", "65":
		return TypeHTTPS, nil
	case "1f", "svcb", "64":
		return TypeSVCB, nil
	case "txt", "16":
		return TypeTXT, nil
	default:
		return 0, ErrInvalidName
	}
}

func RecordTypeName(t uint16) string {
	switch t {
	case TypeHTTPS:
		return "1FT2"
	case TypeSVCB:
		return "1F"
	case TypeTXT:
		return "TXT"
	default:
		return "?"
	}
}

var idCounter atomic.Uint32
var idInit sync.Once

func nextID() uint16 {
	idInit.Do(func() {
		var seed [4]byte
		if _, err := rand.Read(seed[:]); err == nil {
			idCounter.Store(binary.BigEndian.Uint32(seed[:]))
		}
	})
	return uint16(idCounter.Add(1))
}

func normalizeDomain(domain string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
}

func encodeName(name string) ([]byte, error) {
	name = normalizeDomain(name)
	if name == "" {
		return []byte{0}, nil
	}
	if len(name) > maxNameLen {
		return nil, ErrInvalidName
	}
	out := make([]byte, 0, len(name)+2)
	for _, label := range strings.Split(name, ".") {
		if len(label) == 0 || len(label) > maxLabelLen {
			return nil, ErrInvalidName
		}
		out = append(out, byte(len(label)))
		out = append(out, label...)
	}
	return append(out, 0), nil
}

// MaxEncodedChars is how many base36 chars fit in labels under domain.
func MaxEncodedChars(domain string) int {
	domainLen := len(normalizeDomain(domain))
	lo, hi, best := 0, maxNameLen, 0
	for lo <= hi {
		mid := (lo + hi) / 2
		nameLen := domainLen
		if mid > 0 {
			nameLen += mid + (mid-1)/maxLabelLen + 1
		}
		if nameLen <= maxNameLen {
			best = mid
			lo = mid + 1
		} else {
			hi = mid - 1
		}
	}
	return best
}

// MaxUpCipherBytes is the largest encrypted frame that fits in one
// query name under domain.
func MaxUpCipherBytes(domain string) int {
	chars := MaxEncodedChars(domain)
	// Invert base36 length: largest n with EncodedLen(n) <= chars.
	lo, hi, best := 0, chars, 0
	for lo <= hi {
		mid := (lo + hi) / 2
		if basecodec.EncodedLenLowerBase36(mid) <= chars {
			best = mid
			lo = mid + 1
		} else {
			hi = mid - 1
		}
	}
	return best
}

// BuildQuery builds a tunnel query carrying ciphertext in labels.
func BuildQuery(domain string, ciphertext []byte, qtype uint16, ednsUDPSize uint16) ([]byte, uint16, error) {
	encoded := basecodec.EncodeLowerBase36Bytes(ciphertext)
	domainWire, err := encodeName(domain)
	if err != nil {
		return nil, 0, err
	}
	if len(encoded) > MaxEncodedChars(domain) {
		return nil, 0, ErrInvalidName
	}
	qnameLen := len(domainWire)
	if len(encoded) > 0 {
		qnameLen += len(encoded) + (len(encoded)+maxLabelLen-1)/maxLabelLen
	}
	arCount, optLen := uint16(0), 0
	if ednsUDPSize > 0 {
		arCount, optLen = 1, optRecordSize
	}
	packet := make([]byte, headerSize+qnameLen+4+optLen)
	id := nextID()
	binary.BigEndian.PutUint16(packet[0:2], id)
	binary.BigEndian.PutUint16(packet[2:4], 0x0100) // RD
	binary.BigEndian.PutUint16(packet[4:6], 1)
	binary.BigEndian.PutUint16(packet[10:12], arCount)
	off := headerSize
	for start := 0; start < len(encoded); start += maxLabelLen {
		end := min(start+maxLabelLen, len(encoded))
		packet[off] = byte(end - start)
		off++
		off += copy(packet[off:], encoded[start:end])
	}
	off += copy(packet[off:], domainWire)
	binary.BigEndian.PutUint16(packet[off:off+2], qtype)
	binary.BigEndian.PutUint16(packet[off+2:off+4], classIN)
	off += 4
	if ednsUDPSize > 0 {
		packet[off] = 0
		binary.BigEndian.PutUint16(packet[off+1:off+3], TypeOPT)
		binary.BigEndian.PutUint16(packet[off+3:off+5], ednsUDPSize)
		// TTL + RDLEN stay zero.
	}
	return packet, id, nil
}

// Query is a parsed tunnel query (server side).
type Query struct {
	ID              uint16
	QType           uint16
	Encoded         string // base36 labels concatenated ("" if none)
	QuestionSection []byte // wire bytes of the question section
	HasOPT          bool
	EDNSSize        uint16
}

// ParseQuery parses a DNS query and extracts the tunnel labels under
// domain. Queries for other names return ErrWrongDomain.
func ParseQuery(packet []byte, domain string) (Query, error) {
	if len(packet) < headerSize {
		return Query{}, ErrPacketShort
	}
	flags := binary.BigEndian.Uint16(packet[2:4])
	if flags&0x8000 != 0 { // QR set: not a query
		return Query{}, ErrBadMessage
	}
	qd := int(binary.BigEndian.Uint16(packet[4:6]))
	if qd != 1 {
		return Query{}, ErrBadMessage
	}
	name, next, err := parseName(packet, headerSize)
	if err != nil {
		return Query{}, err
	}
	if next+4 > len(packet) {
		return Query{}, ErrPacketShort
	}
	q := Query{
		ID:              binary.BigEndian.Uint16(packet[0:2]),
		QType:           binary.BigEndian.Uint16(packet[next : next+2]),
		QuestionSection: packet[headerSize : next+4],
	}
	dom := normalizeDomain(domain)
	lname := strings.ToLower(name)
	switch {
	case lname == dom:
		q.Encoded = ""
	case strings.HasSuffix(lname, "."+dom):
		q.Encoded = strings.ReplaceAll(lname[:len(lname)-len(dom)-1], ".", "")
	default:
		return Query{}, ErrWrongDomain
	}
	// Scan additional section for OPT (echo it in the response and
	// learn the requester's EDNS size).
	ar := int(binary.BigEndian.Uint16(packet[10:12]))
	off := next + 4
	// Skip answer/authority (should be 0 in a query, but be tolerant).
	an := int(binary.BigEndian.Uint16(packet[6:8]))
	ns := int(binary.BigEndian.Uint16(packet[8:10]))
	for i := 0; i < an+ns && off < len(packet); i++ {
		off, err = skipRR(packet, off)
		if err != nil {
			return q, nil
		}
	}
	for i := 0; i < ar && off < len(packet); i++ {
		_, afterName, err := parseName(packet, off)
		if err != nil || afterName+10 > len(packet) {
			break
		}
		rrType := binary.BigEndian.Uint16(packet[afterName : afterName+2])
		rdLen := int(binary.BigEndian.Uint16(packet[afterName+8 : afterName+10]))
		if rrType == TypeOPT {
			q.HasOPT = true
			q.EDNSSize = binary.BigEndian.Uint16(packet[afterName+2 : afterName+4])
		}
		off = afterName + 10 + rdLen
	}
	return q, nil
}

// DecodeLabels base36-decodes the query labels into ciphertext.
func (q Query) Ciphertext() ([]byte, error) {
	if q.Encoded == "" {
		return nil, ErrBadMessage
	}
	return basecodec.DecodeLowerBase36String(q.Encoded)
}

// ResponseFrameBudget is how many ciphertext bytes fit in a response
// to this query without exceeding limit (the client's EDNS size).
func (q Query) ResponseFrameBudget(limit int) int {
	// header + question + answer(name ptr 2 + type/class/ttl/rdlen 10)
	// + OPT echo. SVCB rdata adds 7; TXT base64 expands by 4/3.
	overhead := headerSize + len(q.QuestionSection) + 2 + 10
	if q.HasOPT {
		overhead += optRecordSize
	}
	avail := limit - overhead
	if avail < 0 {
		return 0
	}
	switch q.QType {
	case TypeSVCB, TypeHTTPS:
		return max(avail-7, 0)
	case TypeTXT:
		// character-strings: 1 length byte per 255 chars.
		chars := avail - avail/256
		return chars * 3 / 4
	default:
		return 0
	}
}

// BuildResponse builds the answer carrying ciphertext frame bytes.
func BuildResponse(q Query, ciphertext []byte) []byte {
	var rdata []byte
	switch q.QType {
	case TypeSVCB, TypeHTTPS:
		rdata = make([]byte, 7+len(ciphertext))
		binary.BigEndian.PutUint16(rdata[0:2], 1) // SvcPriority
		rdata[2] = 0                              // TargetName "."
		binary.BigEndian.PutUint16(rdata[3:5], svcParamKey)
		binary.BigEndian.PutUint16(rdata[5:7], uint16(len(ciphertext)))
		copy(rdata[7:], ciphertext)
	case TypeTXT:
		enc := base64.RawStdEncoding.EncodeToString(ciphertext)
		for len(enc) > 0 {
			chunk := enc
			if len(chunk) > 255 {
				chunk = chunk[:255]
			}
			rdata = append(rdata, byte(len(chunk)))
			rdata = append(rdata, chunk...)
			enc = enc[len(chunk):]
		}
		if len(rdata) == 0 {
			rdata = []byte{0}
		}
	default:
		return BuildErrorResponse(q, 4) // NOTIMP
	}
	optLen := 0
	if q.HasOPT {
		optLen = optRecordSize
	}
	resp := make([]byte, headerSize+len(q.QuestionSection)+2+10+len(rdata)+optLen)
	binary.BigEndian.PutUint16(resp[0:2], q.ID)
	binary.BigEndian.PutUint16(resp[2:4], 0x8400) // QR + AA, NOERROR
	binary.BigEndian.PutUint16(resp[4:6], 1)
	binary.BigEndian.PutUint16(resp[6:8], 1)
	if q.HasOPT {
		binary.BigEndian.PutUint16(resp[10:12], 1)
	}
	off := headerSize
	off += copy(resp[off:], q.QuestionSection)
	binary.BigEndian.PutUint16(resp[off:off+2], 0xC00C) // name = question
	off += 2
	binary.BigEndian.PutUint16(resp[off:off+2], q.QType)
	binary.BigEndian.PutUint16(resp[off+2:off+4], classIN)
	binary.BigEndian.PutUint32(resp[off+4:off+8], 0) // TTL 0
	binary.BigEndian.PutUint16(resp[off+8:off+10], uint16(len(rdata)))
	off += 10
	off += copy(resp[off:], rdata)
	if q.HasOPT {
		resp[off] = 0
		binary.BigEndian.PutUint16(resp[off+1:off+3], TypeOPT)
		size := q.EDNSSize
		if size < 512 {
			size = 512
		}
		binary.BigEndian.PutUint16(resp[off+3:off+5], size)
	}
	return resp
}

// BuildErrorResponse builds an empty response with the given RCODE.
// q may be a zero Query when the packet could not be parsed at all;
// then packet ID/question are best-effort.
func BuildErrorResponse(q Query, rcode uint16) []byte {
	resp := make([]byte, headerSize+len(q.QuestionSection))
	binary.BigEndian.PutUint16(resp[0:2], q.ID)
	binary.BigEndian.PutUint16(resp[2:4], 0x8400|rcode)
	if len(q.QuestionSection) > 0 {
		binary.BigEndian.PutUint16(resp[4:6], 1)
		copy(resp[headerSize:], q.QuestionSection)
	}
	return resp
}

// ParseResponse extracts the ciphertext frame from a response packet.
// Returns the DNS ID, RCODE, and frame bytes (nil frame with NOERROR
// means NODATA).
func ParseResponse(packet []byte) (id uint16, rcode uint16, frame []byte, err error) {
	if len(packet) < headerSize {
		return 0, 0, nil, ErrPacketShort
	}
	id = binary.BigEndian.Uint16(packet[0:2])
	flags := binary.BigEndian.Uint16(packet[2:4])
	rcode = flags & 0x000F
	qd := int(binary.BigEndian.Uint16(packet[4:6]))
	an := int(binary.BigEndian.Uint16(packet[6:8]))
	off := headerSize
	for i := 0; i < qd; i++ {
		_, next, err := parseName(packet, off)
		if err != nil {
			return id, rcode, nil, err
		}
		off = next + 4
		if off > len(packet) {
			return id, rcode, nil, ErrPacketShort
		}
	}
	for i := 0; i < an; i++ {
		_, afterName, err := parseName(packet, off)
		if err != nil || afterName+10 > len(packet) {
			return id, rcode, nil, ErrBadMessage
		}
		rrType := binary.BigEndian.Uint16(packet[afterName : afterName+2])
		rdLen := int(binary.BigEndian.Uint16(packet[afterName+8 : afterName+10]))
		rdataStart := afterName + 10
		if rdataStart+rdLen > len(packet) {
			return id, rcode, nil, ErrPacketShort
		}
		rdata := packet[rdataStart : rdataStart+rdLen]
		switch rrType {
		case TypeSVCB, TypeHTTPS:
			if v := extractSvcParam(rdata); v != nil {
				return id, rcode, append([]byte(nil), v...), nil
			}
		case TypeTXT:
			if v := extractTXT(rdata); v != nil {
				decoded, derr := base64.RawStdEncoding.DecodeString(string(v))
				if derr == nil {
					return id, rcode, decoded, nil
				}
			}
		}
		off = rdataStart + rdLen
	}
	return id, rcode, nil, nil
}

func extractSvcParam(rdata []byte) []byte {
	if len(rdata) < 3 {
		return nil
	}
	off := 2 // SvcPriority
	for {    // TargetName labels
		if off >= len(rdata) {
			return nil
		}
		l := int(rdata[off])
		off++
		if l == 0 {
			break
		}
		if l&0xC0 != 0 || off+l > len(rdata) {
			return nil
		}
		off += l
	}
	for off+4 <= len(rdata) {
		key := binary.BigEndian.Uint16(rdata[off : off+2])
		vlen := int(binary.BigEndian.Uint16(rdata[off+2 : off+4]))
		off += 4
		if off+vlen > len(rdata) {
			return nil
		}
		if key == svcParamKey {
			return rdata[off : off+vlen]
		}
		off += vlen
	}
	return nil
}

func extractTXT(rdata []byte) []byte {
	var out []byte
	for off := 0; off < len(rdata); {
		l := int(rdata[off])
		off++
		if off+l > len(rdata) {
			return nil
		}
		out = append(out, rdata[off:off+l]...)
		off += l
	}
	return out
}

func parseName(packet []byte, off int) (string, int, error) {
	var labels []string
	next := -1
	jumps := 0
	for {
		if off >= len(packet) {
			return "", 0, ErrPacketShort
		}
		l := int(packet[off])
		switch {
		case l == 0:
			if next < 0 {
				next = off + 1
			}
			return strings.Join(labels, "."), next, nil
		case l&0xC0 == 0xC0:
			if off+1 >= len(packet) {
				return "", 0, ErrPacketShort
			}
			ptr := int(binary.BigEndian.Uint16(packet[off:off+2]) & 0x3FFF)
			if next < 0 {
				next = off + 2
			}
			off = ptr
			jumps++
			if jumps > 10 {
				return "", 0, ErrBadMessage
			}
		case l&0xC0 == 0:
			if off+1+l > len(packet) {
				return "", 0, ErrPacketShort
			}
			labels = append(labels, string(packet[off+1:off+1+l]))
			off += 1 + l
		default:
			return "", 0, ErrBadMessage
		}
	}
}

func skipRR(packet []byte, off int) (int, error) {
	_, afterName, err := parseName(packet, off)
	if err != nil || afterName+10 > len(packet) {
		return 0, ErrBadMessage
	}
	rdLen := int(binary.BigEndian.Uint16(packet[afterName+8 : afterName+10]))
	return afterName + 10 + rdLen, nil
}
