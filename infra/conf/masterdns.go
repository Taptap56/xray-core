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
	// RecordType: 0 or 65 = HTTPS ("1FT2", default), 64 = SVCB
	// ("1F"), 16 = TXT. XL filters TXT tunnel queries; SVCB/HTTPS pass.
	RecordType uint32 `json:"record_type"`
	// Tuning: optional per-entry client tuning,
	// "key=value;key=value" (fix25; see proxy/masterdns
	// tuning.go for keys/ranges). Empty = fix25 defaults
	// (batch=1, dup=1, setupdup=2, maxdown=1200).
	Tuning string `json:"tuning"`
}

// Build implements Buildable.
func (v *MasterDnsClientConfig) Build() (proto.Message, error) {
	if strings.TrimSpace(v.Domain) == "" {
		return nil, errors.New(`MasterDnsVPN settings: "domain" is required`)
	}
	if strings.TrimSpace(v.Key) == "" {
		return nil, errors.New(`MasterDnsVPN settings: "key" is required`)
	}
	if v.RecordType != 0 && v.RecordType != 16 && v.RecordType != 64 && v.RecordType != 65 {
		return nil, errors.New(`MasterDnsVPN settings: "record_type" must be 0/65 (HTTPS 1FT2), 64 (SVCB 1F) or 16 (TXT)`)
	}
	if v.Method > 5 {
		return nil, errors.New(`MasterDnsVPN settings: "method" must be 0..5 (0=NONE, 1=XOR, 2=ChaCha20, 3=AES-128-GCM, 4=AES-192-GCM, 5=AES-256-GCM)`)
	}
	config := &masterdns.Config{
		Domain:     v.Domain,
		Key:        v.Key,
		Method:     v.Method,
		Resolvers:  v.Resolvers,
		Relay:      v.Relay,
		RecordType: v.RecordType,
		Tuning:     v.Tuning,
	}
	return config, nil
}
