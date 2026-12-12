// Package socks5 is a minimal SOCKS5 (RFC 1928) implementation shared
// by the TaptapDNS client and server: no-auth greeting, CONNECT and
// UDP ASSOCIATE requests, and UDP datagram headers.
package socks5

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
)

const (
	CmdConnect      = 1
	CmdUDPAssociate = 3

	RepSuccess          = 0
	RepGeneralFailure   = 1
	RepNotAllowed       = 2
	RepNetUnreachable   = 3
	RepHostUnreachable  = 4
	RepConnRefused      = 5
	RepCmdNotSupported  = 7
	RepAddrNotSupported = 8
)

var ErrBadRequest = errors.New("bad socks5 request")

type Request struct {
	Cmd  byte
	Host string // domain or IP literal
	Port uint16
}

func (r Request) Addr() string {
	return net.JoinHostPort(r.Host, strconv.Itoa(int(r.Port)))
}

// ReadGreeting consumes the client greeting, selecting no-auth.
// Returns false if the client does not offer no-auth.
func ReadGreeting(c io.ReadWriter) bool {
	var hdr [2]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil || hdr[0] != 5 {
		return false
	}
	methods := make([]byte, int(hdr[1]))
	if _, err := io.ReadFull(c, methods); err != nil {
		return false
	}
	for _, m := range methods {
		if m == 0 {
			c.Write([]byte{5, 0})
			return true
		}
	}
	c.Write([]byte{5, 0xFF})
	return false
}

// ReadRequest reads one SOCKS5 request after the greeting.
func ReadRequest(c io.Reader) (Request, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil {
		return Request{}, err
	}
	if hdr[0] != 5 {
		return Request{}, ErrBadRequest
	}
	host, port, err := ReadAddr(c, hdr[3])
	if err != nil {
		return Request{}, err
	}
	return Request{Cmd: hdr[1], Host: host, Port: port}, nil
}

// ReadAddr reads ATYP-specific address + port (atyp already consumed).
func ReadAddr(c io.Reader, atyp byte) (string, uint16, error) {
	var host string
	switch atyp {
	case 1: // IPv4
		var b [4]byte
		if _, err := io.ReadFull(c, b[:]); err != nil {
			return "", 0, err
		}
		host = net.IP(b[:]).String()
	case 3: // domain
		var lb [1]byte
		if _, err := io.ReadFull(c, lb[:]); err != nil {
			return "", 0, err
		}
		b := make([]byte, int(lb[0]))
		if _, err := io.ReadFull(c, b); err != nil {
			return "", 0, err
		}
		host = string(b)
	case 4: // IPv6
		var b [16]byte
		if _, err := io.ReadFull(c, b[:]); err != nil {
			return "", 0, err
		}
		host = net.IP(b[:]).String()
	default:
		return "", 0, ErrBadRequest
	}
	var pb [2]byte
	if _, err := io.ReadFull(c, pb[:]); err != nil {
		return "", 0, err
	}
	return host, binary.BigEndian.Uint16(pb[:]), nil
}

// WriteReply writes a SOCKS5 reply with the given bind address
// (may be nil for 0.0.0.0:0).
func WriteReply(c io.Writer, rep byte, bind net.Addr) error {
	out := []byte{5, rep, 0}
	if bind != nil {
		if ta, ok := bind.(*net.TCPAddr); ok {
			out = appendAddr(out, ta.IP, uint16(ta.Port))
			_, err := c.Write(out)
			return err
		}
		if ua, ok := bind.(*net.UDPAddr); ok {
			out = appendAddr(out, ua.IP, uint16(ua.Port))
			_, err := c.Write(out)
			return err
		}
	}
	out = appendAddr(out, net.IPv4zero, 0)
	_, err := c.Write(out)
	return err
}

func appendAddr(out []byte, ip net.IP, port uint16) []byte {
	if ip4 := ip.To4(); ip4 != nil {
		out = append(out, 1)
		out = append(out, ip4...)
	} else {
		out = append(out, 4)
		out = append(out, ip.To16()...)
	}
	var pb [2]byte
	binary.BigEndian.PutUint16(pb[:], port)
	return append(out, pb[:]...)
}

// EncodeAddr encodes host:port as ATYP+ADDR+PORT.
func EncodeAddr(host string, port uint16) []byte {
	if ip := net.ParseIP(host); ip != nil {
		return appendAddr(nil, ip, port)
	}
	out := []byte{3, byte(len(host))}
	out = append(out, host...)
	var pb [2]byte
	binary.BigEndian.PutUint16(pb[:], port)
	return append(out, pb[:]...)
}

// Handshake performs the client side over an established stream:
// greeting + request, verifies success reply. Returns bind address.
func Handshake(c io.ReadWriter, cmd byte, host string, port uint16) (string, error) {
	if _, err := c.Write([]byte{5, 1, 0}); err != nil {
		return "", err
	}
	var greet [2]byte
	if _, err := io.ReadFull(c, greet[:]); err != nil {
		return "", err
	}
	if greet[0] != 5 || greet[1] != 0 {
		return "", fmt.Errorf("socks5 greeting rejected: %v", greet)
	}
	req := []byte{5, cmd, 0}
	req = append(req, EncodeAddr(host, port)...)
	if _, err := c.Write(req); err != nil {
		return "", err
	}
	var hdr [4]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil {
		return "", err
	}
	if hdr[0] != 5 {
		return "", ErrBadRequest
	}
	bindHost, bindPort, err := ReadAddr(c, hdr[3])
	if err != nil {
		return "", err
	}
	if hdr[1] != RepSuccess {
		return "", fmt.Errorf("socks5 request failed: rep=%d", hdr[1])
	}
	return net.JoinHostPort(bindHost, strconv.Itoa(int(bindPort))), nil
}

// ParseUDPHeader parses a SOCKS5 UDP datagram header.
// Returns host, port, header length.
func ParseUDPHeader(pkt []byte) (string, uint16, int, error) {
	if len(pkt) < 4 || pkt[2] != 0 { // RSV + FRAG must be 0
		return "", 0, 0, ErrBadRequest
	}
	off := 3
	atyp := pkt[off]
	off++
	var host string
	switch atyp {
	case 1:
		if len(pkt) < off+4+2 {
			return "", 0, 0, ErrBadRequest
		}
		host = net.IP(pkt[off : off+4]).String()
		off += 4
	case 3:
		if len(pkt) < off+1 {
			return "", 0, 0, ErrBadRequest
		}
		l := int(pkt[off])
		off++
		if len(pkt) < off+l+2 {
			return "", 0, 0, ErrBadRequest
		}
		host = string(pkt[off : off+l])
		off += l
	case 4:
		if len(pkt) < off+16+2 {
			return "", 0, 0, ErrBadRequest
		}
		host = net.IP(pkt[off : off+16]).String()
		off += 16
	default:
		return "", 0, 0, ErrBadRequest
	}
	port := binary.BigEndian.Uint16(pkt[off : off+2])
	return host, port, off + 2, nil
}

// BuildUDPHeader builds a SOCKS5 UDP datagram header for host:port.
func BuildUDPHeader(host string, port uint16) []byte {
	out := []byte{0, 0, 0}
	return append(out, EncodeAddr(host, port)...)
}
