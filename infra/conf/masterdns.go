package conf

import (
	"strings"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/proxy/masterdns"
	"google.golang.org/protobuf/proto"
)

// MasterDnsClientConfig is the JSON configuration of the "masterdns"
// outbound (in-process MasterDnsVPN client, see proxy/masterdns).
//
//	{"domain":"mdns.example.com","key":"<key>","method":2,
//	 "resolvers":["1.1.1.1","1.0.0.1"]}
//
// method: 0=NONE, 1=XOR, 2=ChaCha20, 3=AES-128-GCM, 4=AES-192-GCM,
// 5=AES-256-GCM. Empty resolvers means the default trio (applied by the
// outbound handler).
type MasterDnsClientConfig struct {
	Domain    string   `json:"domain"`
	Key       string   `json:"key"`
	Method    uint32   `json:"method"`
	Resolvers []string `json:"resolvers"`
	Relay     string   `json:"relay"`
}

// Build implements Buildable.
func (v *MasterDnsClientConfig) Build() (proto.Message, error) {
	if strings.TrimSpace(v.Domain) == "" {
		return nil, errors.New(`MasterDnsVPN settings: "domain" is required`)
	}
	if strings.TrimSpace(v.Key) == "" {
		return nil, errors.New(`MasterDnsVPN settings: "key" is required`)
	}
	if v.Method > 5 {
		return nil, errors.New(`MasterDnsVPN settings: "method" must be 0..5 (0=NONE, 1=XOR, 2=ChaCha20, 3=AES-128-GCM, 4=AES-192-GCM, 5=AES-256-GCM)`)
	}
	config := &masterdns.Config{
		Domain:    v.Domain,
		Key:       v.Key,
		Method:    v.Method,
		Resolvers: v.Resolvers,
		Relay:     v.Relay,
	}
	return config, nil
}
