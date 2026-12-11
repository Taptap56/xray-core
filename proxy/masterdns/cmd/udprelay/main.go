// Command udprelay is the server-side half of the MasterDnsVPN
// outbound's general UDP support (see proxy/masterdns/udp.go).
//
// The MasterDnsVPN server refuses CONNECTs to loopback/private
// destinations, so the relay must listen on the server's public
// address (0.0.0.0:7301 when the public IP is NAT-mapped) and the
// client CONNECTs to that public IP through the tunnel. To keep
// the public port from becoming an open UDP relay, only streams
// whose source is the server itself are accepted: loopback, any
// local interface address, or an explicitly allowed source IP
// (-allow-source, for the NAT-mapped public IP the server dials
// from). Everyone else is disconnected before the hello. Each
// stream gets one UDP socket; framed datagrams are forwarded to
// their destination and replies are framed back with their source.
//
// Private/loopback/link-local destinations are refused so the relay
// cannot be used to reach services on the server itself or its LAN
// over UDP. Idle streams close after masterdns.UDPRelayIdleTimeout.
package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/proxy/masterdns"
)

var allowPrivate bool

// allowedSources holds extra source IPs accepted besides loopback
// and local interface addresses (see package comment).
var allowedSources map[string]bool

func main() {
	listen := flag.String("listen", masterdns.UDPRelayAddr, "TCP listen address (loopback only by design)")
	maxConns := flag.Int("max-conns", 64, "maximum concurrent relay streams")
	// Off by default and never set by the systemd unit: only for
	// local testing against a loopback UDP echo server.
	flag.BoolVar(&allowPrivate, "allow-private", false, "allow private/loopback destinations (local testing only)")
	allowSource := flag.String("allow-source", "", "comma-separated extra source IPs to accept (e.g. the server public IP)")
	flag.Parse()
	allowedSources = map[string]bool{}
	for _, ip := range strings.Split(*allowSource, ",") {
		if ip = strings.TrimSpace(ip); ip != "" {
			allowedSources[ip] = true
		}
	}

	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		log.Fatalf("udprelay: listen %s: %v", *listen, err)
	}
	log.Printf("udprelay: listening on %s (max %d streams, idle %s)", ln.Addr(), *maxConns, masterdns.UDPRelayIdleTimeout)

	sem := make(chan struct{}, *maxConns)
	for {
		conn, err := ln.Accept()
		if err != nil {
			log.Printf("udprelay: accept: %v", err)
			time.Sleep(time.Second)
			continue
		}
		if !sourceAllowed(conn.RemoteAddr()) {
			log.Printf("udprelay: rejecting stream from non-local source %s", conn.RemoteAddr())
			_ = conn.Close()
			continue
		}
		select {
		case sem <- struct{}{}:
			go func() {
				defer func() { <-sem }()
				handle(conn)
			}()
		default:
			log.Printf("udprelay: stream limit reached, rejecting %s", conn.RemoteAddr())
			_ = conn.Close()
		}
	}
}

func handle(conn net.Conn) {
	defer conn.Close()
	remote := conn.RemoteAddr().String()

	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	reader := bufio.NewReader(conn)
	hello, err := reader.ReadString('\n')
	if err != nil || hello != masterdns.UDPHello {
		log.Printf("udprelay: %s: bad hello %q err=%v", remote, hello, err)
		return
	}
	if _, err := io.WriteString(conn, masterdns.UDPHelloReply); err != nil {
		return
	}
	_ = conn.SetDeadline(time.Time{})

	udp, err := net.ListenPacket("udp", ":0")
	if err != nil {
		log.Printf("udprelay: %s: udp socket: %v", remote, err)
		return
	}
	defer udp.Close()
	log.Printf("udprelay: %s: stream open, udp %s", remote, udp.LocalAddr())
	defer log.Printf("udprelay: %s: stream closed", remote)

	var lastActivity atomic.Int64
	lastActivity.Store(time.Now().UnixNano())
	touch := func() { lastActivity.Store(time.Now().UnixNano()) }

	done := make(chan struct{})
	var once sync.Once
	closeAll := func() {
		once.Do(func() {
			close(done)
			_ = conn.Close()
			_ = udp.Close()
		})
	}
	defer closeAll()

	// Idle watchdog.
	go func() {
		ticker := time.NewTicker(15 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-done:
				return
			case now := <-ticker.C:
				if now.Sub(time.Unix(0, lastActivity.Load())) > masterdns.UDPRelayIdleTimeout {
					log.Printf("udprelay: %s: idle timeout", remote)
					closeAll()
					return
				}
			}
		}
	}()

	// UDP -> TCP (replies, framed with their source).
	go func() {
		defer closeAll()
		buf := make([]byte, masterdns.MaxUDPPayload)
		var writeMu sync.Mutex
		for {
			n, src, err := udp.ReadFrom(buf)
			if err != nil {
				return
			}
			udpAddr, ok := src.(*net.UDPAddr)
			if !ok {
				continue
			}
			touch()
			writeMu.Lock()
			err = masterdns.WriteUDPFrame(conn, xnet.IPAddress(udpAddr.IP), uint16(udpAddr.Port), buf[:n])
			writeMu.Unlock()
			if err != nil {
				return
			}
		}
	}()

	// TCP -> UDP (requests, framed with their destination).
	for {
		frame, err := masterdns.ReadUDPFrame(reader)
		if err != nil {
			if err != io.EOF {
				log.Printf("udprelay: %s: read frame: %v", remote, err)
			}
			return
		}
		touch()
		dest, err := resolveDest(frame)
		if err != nil {
			log.Printf("udprelay: %s: drop packet: %v", remote, err)
			continue
		}
		if _, err := udp.WriteTo(frame.Payload, dest); err != nil {
			log.Printf("udprelay: %s: udp write to %s: %v", remote, dest, err)
		}
	}
}

// resolveDest turns a frame destination into a UDP address,
// refusing anything that is not a public unicast address.
func resolveDest(frame masterdns.UDPFrame) (*net.UDPAddr, error) {
	if frame.Port == 0 {
		return nil, fmt.Errorf("destination port 0")
	}
	var ip net.IP
	if frame.Address.Family().IsIP() {
		ip = frame.Address.IP()
	} else {
		ips, err := net.DefaultResolver.LookupIP(context.Background(), "ip", frame.Address.Domain())
		if err != nil {
			return nil, fmt.Errorf("resolve %s: %w", frame.Address.Domain(), err)
		}
		if len(ips) == 0 {
			return nil, fmt.Errorf("resolve %s: no addresses", frame.Address.Domain())
		}
		ip = ips[0]
	}
	if !allowPrivate && !isPublicIP(ip) {
		return nil, fmt.Errorf("destination %s is not a public address", ip)
	}
	return &net.UDPAddr{IP: ip, Port: int(frame.Port)}, nil
}

func isPublicIP(ip net.IP) bool {
	return ip != nil && !ip.IsLoopback() && !ip.IsPrivate() &&
		!ip.IsLinkLocalUnicast() && !ip.IsLinkLocalMulticast() &&
		!ip.IsMulticast() && !ip.IsUnspecified()
}

// sourceAllowed reports whether a stream's source is the server
// itself: loopback, a local interface address, or -allow-source.
func sourceAllowed(addr net.Addr) bool {
	tcpAddr, ok := addr.(*net.TCPAddr)
	if !ok || tcpAddr.IP == nil {
		return false
	}
	ip := tcpAddr.IP
	if ip.IsLoopback() || allowedSources[ip.String()] {
		return true
	}
	ifaces, err := net.InterfaceAddrs()
	if err != nil {
		return false
	}
	for _, iface := range ifaces {
		if ipNet, ok := iface.(*net.IPNet); ok && ipNet.IP.Equal(ip) {
			return true
		}
	}
	return false
}
