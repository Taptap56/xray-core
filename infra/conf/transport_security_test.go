package conf

import (
	"testing"

	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/common/net"
)

// TestValidateOutboundTransportSecurityVlessNoTLS is a TAPTAP-FORK
// regression test: VLESS without TLS/encryption to a public address
// must be allowed, diverging from upstream PR #6303 ("Forbid
// unencrypted outbounds on public Internet for VLESS and Trojan").
// The user runs plain-WS VLESS entries behind Cloudflare edge IPs
// (e.g. 104.17.3.81) where TLS is not available on the server port.
// Trojan is allowed the same way (see
// TestValidateOutboundTransportSecurityTrojanNoTLS).
func TestValidateOutboundTransportSecurityVlessNoTLS(t *testing.T) {
	noSecurity := &proxyman.SenderConfig{}

	// VLESS, encryption "none", public IP, no TLS: allowed by the fork.
	vlessPublicIP := &VLessOutboundConfig{
		Address:    &Address{Address: net.ParseAddress("104.17.3.81")},
		Port:       2052,
		Encryption: "none",
	}
	if err := validateOutboundTransportSecurity(vlessPublicIP, noSecurity); err != nil {
		t.Fatalf("VLESS without TLS to public IP should be allowed by the fork, got error: %v", err)
	}

	// VLESS, encryption "none", public domain, no TLS: allowed by the fork.
	vlessPublicDomain := &VLessOutboundConfig{
		Address:    &Address{Address: net.ParseAddress("eu02.123450908.xyz")},
		Port:       2052,
		Encryption: "none",
	}
	if err := validateOutboundTransportSecurity(vlessPublicDomain, noSecurity); err != nil {
		t.Fatalf("VLESS without TLS to public domain should be allowed by the fork, got error: %v", err)
	}
}

// TestValidateOutboundTransportSecurityTrojanNoTLS is a TAPTAP-FORK
// regression test: Trojan without TLS to a public address must be
// allowed, same as VLESS above, diverging from upstream PR #6303.
// The user's Trojan entries run plain WS without TLS on the server
// port (e.g. coba1-slowdns: idbiz3.feristore.my.id:80, SlowDNS) and
// upstream's check rejects exactly that pattern.
func TestValidateOutboundTransportSecurityTrojanNoTLS(t *testing.T) {
	noSecurity := &proxyman.SenderConfig{}

	// Trojan, no TLS, public domain, no TLS: allowed by the fork.
	// This is the exact shape of the failing entry (coba1-slowdns).
	trojanPublicDomain := &TrojanClientConfig{
		Servers: []*TrojanServerTarget{
			{Address: &Address{Address: net.ParseAddress("idbiz3.feristore.my.id")}, Port: 80},
		},
	}
	if err := validateOutboundTransportSecurity(trojanPublicDomain, noSecurity); err != nil {
		t.Fatalf("Trojan without TLS to public domain should be allowed by the fork, got error: %v", err)
	}

	// Trojan, no TLS, public IP: allowed by the fork.
	trojanPublicIP := &TrojanClientConfig{
		Servers: []*TrojanServerTarget{
			{Address: &Address{Address: net.ParseAddress("104.17.3.81")}, Port: 443},
		},
	}
	if err := validateOutboundTransportSecurity(trojanPublicIP, noSecurity); err != nil {
		t.Fatalf("Trojan without TLS to public IP should be allowed by the fork, got error: %v", err)
	}

	// Trojan, no TLS, private IP: allowed, as upstream.
	trojanPrivateIP := &TrojanClientConfig{
		Servers: []*TrojanServerTarget{
			{Address: &Address{Address: net.ParseAddress("192.168.1.1")}, Port: 443},
		},
	}
	if err := validateOutboundTransportSecurity(trojanPrivateIP, noSecurity); err != nil {
		t.Fatalf("Trojan without TLS to private IP should be allowed, got error: %v", err)
	}
}
