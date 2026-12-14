package conf

import (
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/proxy/juicity"
	"github.com/xtls/xray-core/proxy/openvpn"
	"github.com/xtls/xray-core/proxy/tuic"
	"google.golang.org/protobuf/proto"
)

// QuicProxyClientConfig is the shared JSON settings shape of the
// "tuic", "juicity" and "openvpn" outbounds, so the app can emit
// one settings object for all three:
//
//	{"address":"...","port":443,"uuid":"...","password":"...",
//	 "sni":"...","pinnedPeerCertSha256":"...","congestion":"bbr",
//	 "alpn":["h3"],"params":"key=value;key=value"}
//
// For OpenVPN, "uuid" is accepted as the username (or use
// "username"), congestion/alpn are ignored, and certificates ride
// in params (ca/cert/key/tls_auth/tls_crypt/static_key).
type QuicProxyClientConfig struct {
	Address              string     `json:"address"`
	Port                 uint32     `json:"port"`
	UUID                 string     `json:"uuid"`
	Username             string     `json:"username"`
	Password             string     `json:"password"`
	SNI                  string     `json:"sni"`
	PinnedPeerCertSha256 string     `json:"pinnedPeerCertSha256"`
	Congestion           string     `json:"congestion"`
	ALPN                 StringList `json:"alpn"`
	Params               string     `json:"params"`
}

func (v *QuicProxyClientConfig) validate(name string, needUUID bool) error {
	if v.Address == "" {
		return errors.New(name, ` settings: "address" is required`)
	}
	if needUUID && v.UUID == "" {
		return errors.New(name, ` settings: "uuid" is required`)
	}
	return nil
}

// TUICClientConfig is the JSON configuration of the "tuic" outbound.
type TUICClientConfig struct {
	QuicProxyClientConfig
}

// Build implements Buildable.
func (v *TUICClientConfig) Build() (proto.Message, error) {
	if err := v.validate("TUIC", true); err != nil {
		return nil, err
	}
	return &tuic.Config{
		Address:              v.Address,
		Port:                 v.Port,
		Uuid:                 v.UUID,
		Password:             v.Password,
		Sni:                  v.SNI,
		PinnedPeerCertSha256: v.PinnedPeerCertSha256,
		Congestion:           v.Congestion,
		Alpn:                 []string(v.ALPN),
		Params:               v.Params,
	}, nil
}

// JuicityClientConfig is the JSON configuration of the "juicity"
// outbound.
type JuicityClientConfig struct {
	QuicProxyClientConfig
}

// Build implements Buildable.
func (v *JuicityClientConfig) Build() (proto.Message, error) {
	if err := v.validate("Juicity", true); err != nil {
		return nil, err
	}
	return &juicity.Config{
		Address:              v.Address,
		Port:                 v.Port,
		Uuid:                 v.UUID,
		Password:             v.Password,
		Sni:                  v.SNI,
		PinnedPeerCertSha256: v.PinnedPeerCertSha256,
		Congestion:           v.Congestion,
		Alpn:                 []string(v.ALPN),
		Params:               v.Params,
	}, nil
}

// OpenVPNClientConfig is the JSON configuration of the "openvpn"
// outbound.
type OpenVPNClientConfig struct {
	QuicProxyClientConfig
}

// Build implements Buildable.
func (v *OpenVPNClientConfig) Build() (proto.Message, error) {
	if err := v.validate("OpenVPN", false); err != nil {
		return nil, err
	}
	username := v.Username
	if username == "" {
		username = v.UUID
	}
	return &openvpn.Config{
		Address:              v.Address,
		Port:                 v.Port,
		Username:             username,
		Password:             v.Password,
		Sni:                  v.SNI,
		PinnedPeerCertSha256: v.PinnedPeerCertSha256,
		Congestion:           v.Congestion,
		Alpn:                 []string(v.ALPN),
		Params:               v.Params,
	}, nil
}
