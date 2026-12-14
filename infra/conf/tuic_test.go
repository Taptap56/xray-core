package conf_test

import (
	"encoding/json"
	"strings"
	"testing"

	. "github.com/xtls/xray-core/infra/conf"
	"github.com/xtls/xray-core/proxy/juicity"
	"github.com/xtls/xray-core/proxy/openvpn"
	"github.com/xtls/xray-core/proxy/tuic"
	"github.com/xtls/xray-core/proxy/wireguard"
)

const quicSettingsJSON = `{
	"address": "example.com",
	"port": 443,
	"uuid": "00112233-4455-6677-8899-aabbccddeeff",
	"password": "secret",
	"sni": "cdn.example.com",
	"pinnedPeerCertSha256": "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
	"congestion": "bbr",
	"alpn": ["h3"],
	"params": "udp_relay_mode=native"
}`

func TestTUICConfigBuild(t *testing.T) {
	config := new(TUICClientConfig)
	if err := json.Unmarshal([]byte(quicSettingsJSON), config); err != nil {
		t.Fatal(err)
	}
	msg, err := config.Build()
	if err != nil {
		t.Fatal(err)
	}
	got := msg.(*tuic.Config)
	if got.Address != "example.com" || got.Port != 443 || got.Password != "secret" ||
		got.Sni != "cdn.example.com" || got.Congestion != "bbr" ||
		len(got.Alpn) != 1 || got.Alpn[0] != "h3" || got.Params != "udp_relay_mode=native" {
		t.Fatalf("unexpected tuic config: %+v", got)
	}
}

func TestJuicityConfigBuild(t *testing.T) {
	config := new(JuicityClientConfig)
	if err := json.Unmarshal([]byte(quicSettingsJSON), config); err != nil {
		t.Fatal(err)
	}
	msg, err := config.Build()
	if err != nil {
		t.Fatal(err)
	}
	got := msg.(*juicity.Config)
	if got.Uuid != "00112233-4455-6677-8899-aabbccddeeff" || got.Port != 443 {
		t.Fatalf("unexpected juicity config: %+v", got)
	}
}

func TestOpenVPNConfigBuild(t *testing.T) {
	// "uuid" doubles as the username for the uniform settings shape.
	config := new(OpenVPNClientConfig)
	if err := json.Unmarshal([]byte(quicSettingsJSON), config); err != nil {
		t.Fatal(err)
	}
	msg, err := config.Build()
	if err != nil {
		t.Fatal(err)
	}
	got := msg.(*openvpn.Config)
	if got.Username != "00112233-4455-6677-8899-aabbccddeeff" || got.Password != "secret" {
		t.Fatalf("unexpected openvpn config: %+v", got)
	}
}

// TestQuicProxyOutboundLoader proves the three protocol ids are
// registered in the outbound JSON loader.
func TestQuicProxyOutboundLoader(t *testing.T) {
	for _, protocol := range []string{"tuic", "juicity", "openvpn"} {
		raw := `{"protocol":"` + protocol + `","tag":"x","settings":` + quicSettingsJSON + `}`
		config := new(OutboundDetourConfig)
		if err := json.Unmarshal([]byte(raw), config); err != nil {
			t.Fatalf("%s: %v", protocol, err)
		}
		handler, err := config.Build()
		if err != nil {
			t.Fatalf("%s build: %v", protocol, err)
		}
		if handler.ProxySettings == nil || !strings.Contains(handler.ProxySettings.Type, "xray.proxy."+protocol+".Config") {
			t.Fatalf("%s: proxy settings are not the %s config: %+v", protocol, protocol, handler.ProxySettings)
		}
	}
}

func TestWireGuardAmneziaConfigBuild(t *testing.T) {
	secretKey := "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	peerKey := "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	for name, settings := range map[string]string{
		"nested": `{"secretKey":"` + secretKey + `","address":["10.0.0.2/32"],
			"peers":[{"publicKey":"` + peerKey + `","endpoint":"example.com:51820"}],
			"amnezia":{"jc":4,"jmin":40,"jmax":70,"s1":15,"s2":23,"h1":111111,"h2":222222,"h3":333333,"h4":444444}}`,
		"flat": `{"secretKey":"` + secretKey + `","address":["10.0.0.2/32"],
			"peers":[{"publicKey":"` + peerKey + `","endpoint":"example.com:51820"}],
			"jc":4,"jmin":40,"jmax":70,"s1":15,"s2":23,"h1":111111,"h2":222222,"h3":333333,"h4":444444}`,
	} {
		config := &WireGuardConfig{IsClient: true}
		if err := json.Unmarshal([]byte(settings), config); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		msg, err := config.Build()
		if err != nil {
			t.Fatalf("%s build: %v", name, err)
		}
		amnezia := msg.(*wireguard.DeviceConfig).Amnezia
		if amnezia == nil || amnezia.Jc != 4 || amnezia.Jmin != 40 || amnezia.Jmax != 70 ||
			amnezia.S1 != 15 || amnezia.S2 != 23 || amnezia.H1 != 111111 || amnezia.H4 != 444444 {
			t.Fatalf("%s: unexpected amnezia params: %+v", name, amnezia)
		}
	}
}
