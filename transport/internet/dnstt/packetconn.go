package dnstt

import (
	"bytes"
	"crypto/rand"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"sync/atomic"
	"time"
)

const (
	// How many bytes of random padding to insert into queries.
	numPadding = 3
	// In an otherwise empty polling query, insert even more random padding,
	// to reduce the chance of a cache hit. Cannot be greater than 31,
	// because the prefix codes indicating padding start at 224.
	numPaddingForPoll = 8

	// sendLoop has a poll timer that automatically sends an empty polling
	// query when a certain amount of time has elapsed without a send. The
	// poll timer is initially set to initPollDelay. It increases by a
	// factor of pollDelayMultiplier every time the poll timer expires, up
	// to a maximum of maxPollDelay. The poll timer is reset to
	// initPollDelay whenever an a send occurs that is not the result of the
	// poll timer expiring.
	initPollDelay = 500 * time.Millisecond
	maxPollDelay  = 10 * time.Second
	// pollActiveWindow: how long after the last data (either way)
	// the session counts as active for tuning pollactive.
	pollActiveWindow    = 30 * time.Second
	pollDelayMultiplier = 2.0

	// A limit on the number of empty poll requests we may send in a burst
	// as a result of receiving data.
	pollLimit = 256

	// v7-fix14: after a response, SuryaTunnel's engine sends as many
	// polls as the response carried packets, clamped to 1..4
	// (recvLoop). With several resolvers fanned out (multiResolverConn)
	// every query already gets N responses, so the cap drops to 2 to
	// avoid an N-fold query storm.
	maxPollsSingle = 4
	maxPollsMulti  = 2

	// ednsUDPPayloadSize is the UDP payload size advertised in the
	// query's EDNS(0) OPT record. v7-fix18: 1232 as in 1FTunnel's
	// libdnstt (v0.7.23 and v0.7.25 both build the OPT RR with
	// Class=1232); stock dnstt advertises 4096. A server that sizes
	// its answers by what the client advertises would otherwise send
	// responses that fragment, and fragmented UDP is dropped on many
	// mobile paths.
	ednsUDPPayloadSize = 1232
)

// base32Encoding is a base32 encoding without padding.
var base32Encoding = base32.StdEncoding.WithPadding(base32.NoPadding)

// DNSPacketConn provides a packet-sending and -receiving interface over various
// forms of DNS. It handles the details of how packets and padding are encoded
// as a DNS name in the Question section of an upstream query, and as a TXT RR
// in downstream responses.
//
// DNSPacketConn does not handle the mechanics of actually sending and receiving
// encoded DNS messages. That is rather the responsibility of some other
// net.PacketConn such as net.UDPConn, HTTPPacketConn, or TLSPacketConn, one of
// which must be provided to NewDNSPacketConn.
//
// We don't have a need to match up a query and a response by ID. Queries and
// responses are vehicles for carrying data and for our purposes don't need to
// be correlated. When sending a query, we generate a random ID, and when
// receiving a response, we ignore the ID.
type DNSPacketConn struct {
	clientID ClientID
	domain   Name
	// recordType is the DNS RR type for tunnel queries/responses
	// (TXT default, NULL for servers that only answer NULL,
	// SVCB/TYPE 64 for 1F, HTTPS/TYPE 65 for 1FT2).
	recordType uint16
	// Sending on pollChan permits sendLoop to send an empty polling query.
	// sendLoop also does its own polling according to a time schedule.
	pollChan chan struct{}
	// lastActive is the time (UnixNano) data last crossed the
	// session in either direction; see tuning pollactive.
	lastActive atomic.Int64
	// flight is the adaptive in-flight query limiter (tuning
	// inflight=N, Tomato trick); nil = off, old behaviour.
	flight *flightLimiter
	// QueuePacketConn is the direct receiver of ReadFrom and WriteTo calls.
	// recvLoop and sendLoop take the messages out of the receive and send
	// queues and actually put them on the network.
	*QueuePacketConn
}

// NewDNSPacketConn creates a new DNSPacketConn. transport, through its WriteTo
// and ReadFrom methods, handles the actual sending and receiving the DNS
// messages encoded by DNSPacketConn. addr is the address to be passed to
// transport.WriteTo whenever a message needs to be sent.
func NewDNSPacketConn(transport net.PacketConn, addr net.Addr, domain Name) *DNSPacketConn {
	return NewDNSPacketConnWithRecordType(transport, addr, domain, RRTypeTXT)
}

// NewDNSPacketConnWithRecordType is NewDNSPacketConn with an explicit
// record type (RRTypeTXT, RRTypeNULL, RRTypeSVCB or RRTypeHTTPS;
// anything else falls back to TXT).
// (1F/1FT2: SVCB/HTTPS diterima — port dari sing-box/mihomo fork,
// TB v1.0.120, TaptapApp-Go v1.0.16. Sebelumnya hanya NULL yang
// lolos; 64/65 diam-diam jatuh ke TXT, jadi query HTTPS/SVCB
// tidak pernah terkirim.)
func NewDNSPacketConnWithRecordType(transport net.PacketConn, addr net.Addr, domain Name, recordType uint16) *DNSPacketConn {
	if recordType != RRTypeNULL && recordType != RRTypeHTTPS && recordType != RRTypeSVCB {
		recordType = RRTypeTXT
	}
	// Generate a new random ClientID.
	clientID := NewClientID()
	c := &DNSPacketConn{
		clientID:        clientID,
		domain:          domain,
		recordType:      recordType,
		pollChan:        make(chan struct{}, pollLimit),
		QueuePacketConn: NewQueuePacketConn(clientID, 0),
	}
	if n := currentTuning().Inflight; n > 0 {
		c.flight = newFlightLimiter(n)
	}
	go func() {
		err := c.recvLoop(transport)
		if err != nil {
		}
	}()
	go func() {
		err := c.sendLoop(transport, addr)
		if err != nil {
		}
	}()
	return c
}

// dnsResponsePayload extracts the downstream payload of a DNS response.
// For TXT, payload is TXT-DATA (character-strings concatenated). For NULL,
// payload is the raw RDATA bytes (no TXT decoding). For HTTPS/SVCB,
// payload is the DNSTT payload carried in the 0xff00 SvcParam value
// of the HTTPS/SVCB RDATA (see DecodeRDataHTTPS; an HTTPS/SVCB
// record without that param, or with a value that parses as
// neither segment shape, is not tunnel data and is rejected). It
// returns nil if the message doesn't pass format checks, or if the
// name in its Question entry is not a subdomain of domain.
// (1F/1FT2: cabang HTTPS/SVCB — port dari sing-box/mihomo fork,
// TB v1.0.120, TaptapApp-Go v1.0.16.)
func dnsResponsePayload(resp *Message, domain Name, recordType uint16) []byte {
	if resp.Flags&0x8000 != 0x8000 {
		// QR != 1, this is not a response.
		return nil
	}
	if resp.Flags&0x000f != RcodeNoError {
		return nil
	}

	if len(resp.Answer) != 1 {
		return nil
	}
	answer := resp.Answer[0]

	_, ok := answer.Name.TrimSuffix(domain)
	if !ok {
		// Not the name we are expecting.
		return nil
	}

	if recordType == RRTypeNULL {
		if answer.Type != RRTypeNULL {
			return nil
		}
		// NULL RDATA is raw binary: no TXT character-string decoding.
		return answer.Data
	}
	if recordType == RRTypeHTTPS {
		if answer.Type != RRTypeHTTPS {
			return nil
		}
		// HTTPS RDATA is NOT raw tunnel data and NOT TXT: the
		// payload rides in the 0xff00 SvcParam value (see
		// DecodeRDataHTTPS). Anything else-shaped is rejected.
		payload, err := DecodeRDataHTTPS(answer.Data)
		if err != nil {
			return nil
		}
		return payload
	}
	if recordType == RRTypeSVCB {
		if answer.Type != RRTypeSVCB {
			return nil
		}
		// SVCB RDATA has the same shape as HTTPS (SvcPriority +
		// TargetName + SvcParam 0xff00); the payload is decoded
		// the same way (see DecodeRDataSVCB).
		payload, err := DecodeRDataSVCB(answer.Data)
		if err != nil {
			return nil
		}
		return payload
	}
	if answer.Type != RRTypeTXT {
		return nil
	}
	payload, err := DecodeRDataTXT(answer.Data)
	if err != nil {
		return nil
	}

	return payload
}

// nextPacket reads the next length-prefixed packet from r. It returns a nil
// error only when a complete packet was read. It returns io.EOF only when there
// were 0 bytes remaining to read from r. It returns io.ErrUnexpectedEOF when
// EOF occurs in the middle of an encoded packet.
func nextPacket(r *bytes.Reader) ([]byte, error) {
	for {
		var n uint16
		err := binary.Read(r, binary.BigEndian, &n)
		if err != nil {
			// We may return a real io.EOF only here.
			return nil, err
		}
		p := make([]byte, n)
		_, err = io.ReadFull(r, p)
		// Here we must change io.EOF to io.ErrUnexpectedEOF.
		if err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
		return p, err
	}
}

// recvLoop repeatedly calls transport.ReadFrom to receive a DNS message,
// extracts its payload and breaks it into packets, and stores the packets in a
// queue to be returned from a future call to c.ReadFrom.
//
// Whenever we receive a DNS response containing at least one data packet, we
// send on c.pollChan to permit sendLoop to send an immediate polling queries.
// KCP itself will also send an ACK packet for incoming data, which is
// effectively a second poll. Therefore, each time we receive data, we send up
// to 2 polling queries (or 1 + f polling queries, if KCP only ACKs an f
// fraction of incoming data). We say "up to" because sendLoop will discard an
// empty polling query if it has an organic non-empty packet to send (this goes
// also for KCP's organic ACK packets).
//
// The intuition behind polling immediately after receiving is that if server
// has just had something to send, it may have more to send, and in order for
// the server to send anything, we must give it a query to respond to. The
// intuition behind polling *2 times* (or 1 + f times) is similar to TCP slow
// start: we want to maintain some number of queries "in flight", and the faster
// the server is sending, the higher that number should be. If we polled only
// once for each received packet, we would tend to have only one query in flight
// at a time, ping-pong style. The first polling query replaces the in-flight
// query that has just finished its duty in returning data to us; the second
// grows the effective in-flight window proportional to the rate at which
// data-carrying responses are being received. Compare to Eq. (2) of
// https://tools.ietf.org/html/rfc5681#section-3.1. The differences are that we
// count messages, not bytes, and we don't maintain an explicit window. If a
// response comes back without data, or if a query or response is dropped by the
// network, then we don't poll again, which decreases the effective in-flight
// window.
func (c *DNSPacketConn) recvLoop(transport net.PacketConn) error {
	maxPolls := currentTuning().MaxPolls
	if isMultiResolverTransport(transport) && maxPolls > maxPollsMulti {
		maxPolls = maxPollsMulti
	}
	for {
		var buf [4096]byte
		n, addr, err := transport.ReadFrom(buf[:])
		if err != nil {
			// A deliberate Close (Session.Close closes both c and
			// transport) is the only case where this loop should
			// actually stop; check for it directly instead of
			// trusting net.Error.Temporary(), which no longer
			// reliably flags common transient conditions (e.g.
			// ECONNREFUSED from an ICMP port-unreachable bounce) on
			// modern Go. Misclassifying one of those as permanent
			// silently killed this goroutine for the rest of the
			// session's life — sendLoop keeps sending into the void
			// and nothing is ever received again, until the idle
			// timeout notices and the dialer builds a new session.
			select {
			case <-c.closed:
				return err
			default:
			}
			time.Sleep(10 * time.Millisecond)
			continue
		}

		// Got a response. Try to parse it as a DNS message.
		resp, err := MessageFromWireFormat(buf[:n])
		if err != nil {
			continue
		}

		if c.flight != nil {
			// Any DNS response proves one query got through,
			// even an empty poll answer.
			c.flight.answered(resp.ID)
		}
		payload := dnsResponsePayload(&resp, c.domain, c.recordType)

		// Pull out the packets contained in the payload.
		r := bytes.NewReader(payload)
		any := false
		npkt := 0
		for {
			p, err := nextPacket(r)
			if err != nil {
				break
			}
			any = true
			npkt++
			c.QueuePacketConn.QueueIncoming(p, addr)
		}

		// If the payload contained one or more packets, permit sendLoop
		// to poll immediately. ACKs on received data will effectively
		// serve as another stream of polls whose rate is proportional
		// to the rate of incoming packets.
		if any {
			c.lastActive.Store(time.Now().UnixNano())
			// v7-fix14: polls = packets in this response, 1..maxPolls
			// (SuryaTunnel dtclDNSPacketConn.recvLoop: clamp(n,1,4)).
			polls := npkt
			if polls < 1 {
				polls = 1
			}
			if polls > maxPolls {
				polls = maxPolls
			}
			for i := 0; i < polls; i++ {
				select {
				case c.pollChan <- struct{}{}:
				default:
				}
			}
		}
	}
}

// chunks breaks p into non-empty subslices of at most n bytes, greedily so that
// only final subslice has length < n.
func chunks(p []byte, n int) [][]byte {
	var result [][]byte
	for len(p) > 0 {
		sz := len(p)
		if sz > n {
			sz = n
		}
		result = append(result, p[:sz])
		p = p[sz:]
	}
	return result
}

// send sends p as a single packet encoded into a DNS query, using
// transport.WriteTo(query, addr). The length of p must be less than 224 bytes.
//
// Here is an example of how a packet is encoded into a DNS name, using
//
//	p = "supercalifragilisticexpialidocious"
//	c.clientID = "CLIENTID"
//	domain = "t.example.com"
//
// as the input.
//
//  0. Start with the raw packet contents.
//
//     supercalifragilisticexpialidocious
//
//  1. Length-prefix the packet and add random padding. A length prefix L < 0xe0
//     means a data packet of L bytes. A length prefix L ≥ 0xe0 means padding
//     of L − 0xe0 bytes (not counting the length of the length prefix itself).
//
//     \xe3\xd9\xa3\x15\x22supercalifragilisticexpialidocious
//
//  2. Prefix the ClientID.
//
//     CLIENTID\xe3\xd9\xa3\x15\x22supercalifragilisticexpialidocious
//
//  3. Base32-encode, without padding and in lower case.
//
//     ingesrkokreujy6zumkse43vobsxey3bnruwm4tbm5uwy2ltoruwgzlyobuwc3djmrxwg2lpovzq
//
//  4. Break into labels of at most 63 octets.
//
//     ingesrkokreujy6zumkse43vobsxey3bnruwm4tbm5uwy2ltoruwgzlyobuwc3d.jmrxwg2lpovzq
//
//  5. Append the domain.
//
//     ingesrkokreujy6zumkse43vobsxey3bnruwm4tbm5uwy2ltoruwgzlyobuwc3d.jmrxwg2lpovzq.t.example.com
func (c *DNSPacketConn) send(transport net.PacketConn, p []byte, addr net.Addr) error {
	var id uint16
	binary.Read(rand.Reader, binary.BigEndian, &id)
	return c.sendID(transport, p, addr, id)
}

// sendID is send with an explicit DNS message ID. The in-flight
// limiter picks the ID itself so it can match the answer to the
// query (fix37).
func (c *DNSPacketConn) sendID(transport net.PacketConn, p []byte, addr net.Addr, id uint16) error {
	var decoded []byte
	{
		if len(p) >= 224 {
			return fmt.Errorf("too long")
		}
		var buf bytes.Buffer
		// ClientID
		buf.Write(c.clientID[:])
		n := numPadding
		if len(p) == 0 {
			n = numPaddingForPoll
		}
		// Padding / cache inhibition
		buf.WriteByte(byte(224 + n))
		io.CopyN(&buf, rand.Reader, int64(n))
		// Packet contents
		if len(p) > 0 {
			buf.WriteByte(byte(len(p)))
			buf.Write(p)
		}
		decoded = buf.Bytes()
	}

	encoded := make([]byte, base32Encoding.EncodedLen(len(decoded)))
	base32Encoding.Encode(encoded, decoded)
	encoded = bytes.ToLower(encoded)
	labels := chunks(encoded, 63)
	labels = append(labels, c.domain...)
	name, err := NewName(labels)
	if err != nil {
		return err
	}

	query := &Message{
		ID:    id,
		Flags: 0x0100, // QR = 0, RD = 1
		Question: []Question{
			{
				Name:  name,
				Type:  c.recordType,
				Class: ClassIN,
			},
		},
		// EDNS(0)
		Additional: []RR{
			{
				Name:  Name{},
				Type:  RRTypeOPT,
				Class: uint16(currentTuning().EDNS), // requester's UDP payload size
				TTL:   0,                            // extended RCODE and flags
				Data:  []byte{},
			},
		},
	}
	buf, err := query.WireFormat()
	if err != nil {
		return err
	}

	_, err = transport.WriteTo(buf, addr)
	return err
}

// sendLoop takes packets that have been written using c.WriteTo, and sends them
// on the network using send. It also does polling with empty packets when
// requested by pollChan or after a timeout.
func (c *DNSPacketConn) sendLoop(transport net.PacketConn, addr net.Addr) error {
	pollDelay := initPollDelay
	pollTimer := time.NewTimer(pollDelay)
	for {
		var p []byte
		outgoing := c.QueuePacketConn.OutgoingQueue(addr)
		pollTimerExpired := false
		// Prioritize sending an actual data packet from outgoing. Only
		// consider a poll when outgoing is empty.
		select {
		case p = <-outgoing:
		default:
			select {
			case p = <-outgoing:
			case <-c.pollChan:
			case <-pollTimer.C:
				pollTimerExpired = true
			}
		}

		if len(p) > 0 {
			c.lastActive.Store(time.Now().UnixNano())
			// A data-carrying packet displaces one pending poll
			// opportunity, if any.
			select {
			case <-c.pollChan:
			default:
			}
		}

		if pollTimerExpired {
			// We're polling because it's been a while since we last
			// polled. Increase the poll delay.
			pollDelay = time.Duration(float64(pollDelay) * pollDelayMultiplier)
			ceil := maxPollDelay
			if pa := currentTuning().PollActive; pa > 0 &&
				time.Since(time.Unix(0, c.lastActive.Load())) < pollActiveWindow {
				ceil = time.Duration(pa) * time.Millisecond
			}
			if pollDelay > ceil {
				pollDelay = ceil
			}
		} else {
			// We're sending an actual data packet, or we're polling
			// in response to a received packet. Reset the poll
			// delay to initial.
			if !pollTimer.Stop() {
				<-pollTimer.C
			}
			pollDelay = initPollDelay
		}
		pollTimer.Reset(pollDelay)

		// Adaptive in-flight limiter (tuning inflight=N): brake
		// when too many queries are unanswered. Polls wait too —
		// they are queries like any other.
		if c.flight != nil {
			id, ok := c.flight.wait(c.closed)
			if !ok {
				return nil
			}
			// fix37: the wait may have been long. If an empty
			// poll was picked before it and data has been queued
			// meanwhile, the slot goes to the data (data always
			// displaces a poll; the poll is dropped).
			if len(p) == 0 {
				select {
				case q := <-outgoing:
					p = q
				default:
				}
			}
			if err := c.sendID(transport, p, addr, id); err != nil {
				c.flight.cancel(id)
			}
			continue
		}

		// Unlike in the server, in the client we assume that because
		// the data capacity of queries is so limited, it's not worth
		// trying to send more than one packet per query.
		err := c.send(transport, p, addr)
		if err != nil {
			continue
		}
	}
}
