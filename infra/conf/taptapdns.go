package conf

import (
	"strings"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/proxy/taptapdns"
	"google.golang.org/protobuf/proto"
)

// TaptapDnsClientConfig is the JSON configuration of the
// "taptapdns" outbound (in-process TaptapDNS client, see
// proxy/taptapdns). It replaces the former "masterdns" outbound
// with the same settings fields, so a migrated entry only changes
// its protocol id (and ideally its tuning string).
//
//	{"domain":"mdns.example.com","key":"<key>","method":2,
//	 "resolvers":["1.1.1.1","1.0.0.1"]}
//
// method: 0=NONE, 1=XOR, 2=ChaCha20, 3=AES-128-GCM, 4=AES-192-GCM,
// 5=AES-256-GCM. Empty resolvers means the default quartet (applied
// by the outbound handler).
type TaptapDnsClientConfig struct {
	Domain    string   `json:"domain"`
	Key       string   `json:"key"`
	Method    uint32   `json:"method"`
	Resolvers []string `json:"resolvers"`
	// Relay is accepted and ignored: it was the MasterDnsVPN UDP
	// relay address. TaptapDNS carries UDP via the server's native
	// SOCKS5 UDP ASSOCIATE, so no relay exists. Kept so migrated
	// entries carrying the field keep parsing verbatim.
	Relay string `json:"relay"`
	// RecordType: 0 or 65 = HTTPS ("1FT2", default), 64 = SVCB
	// ("1F"), 16 = TXT. XL filters TXT tunnel queries; SVCB/HTTPS pass.
	RecordType uint32 `json:"record_type"`
	// Tuning: optional per-entry client tuning,
	// "key=value;key=value" (see proxy/taptapdns tuning.go for
	// keys/ranges: workers, fecdata, fecparity, window, interval,
	// resend, downmtu, upmtu, hold, balanced, blockquic). Empty =
	// engine defaults. Unknown keys (e.g. a leftover MasterDnsVPN
	// tuning string) are ignored by the handler.
	Tuning string `json:"tuning"`
}

// Build implements Buildable.
func (v *TaptapDnsClientConfig) Build() (proto.Message, error) {
	if strings.TrimSpace(v.Domain) == "" {
		return nil, errors.New(`TaptapDNS settings: "domain" is required`)
	}
	if strings.TrimSpace(v.Key) == "" {
		return nil, errors.New(`TaptapDNS settings: "key" is required`)
	}
	if v.RecordType != 0 && v.RecordType != 16 && v.RecordType != 64 && v.RecordType != 65 {
		return nil, errors.New(`TaptapDNS settings: "record_type" must be 0/65 (HTTPS 1FT2), 64 (SVCB 1F) or 16 (TXT)`)
	}
	if v.Method > 5 {
		return nil, errors.New(`TaptapDNS settings: "method" must be 0..5 (0=NONE, 1=XOR, 2=ChaCha20, 3=AES-128-GCM, 4=AES-192-GCM, 5=AES-256-GCM)`)
	}
	config := &taptapdns.Config{
		Domain:     v.Domain,
		Key:        v.Key,
		Method:     v.Method,
		Resolvers:  v.Resolvers,
		RecordType: v.RecordType,
		Tuning:     v.Tuning,
	}
	return config, nil
}
