package conf_test

import (
	"encoding/json"
	"strings"
	"testing"

	. "github.com/xtls/xray-core/infra/conf"
	"github.com/xtls/xray-core/proxy/taptapdns"
)

func TestTaptapDnsConfig(t *testing.T) {
	creator := func() Buildable {
		return new(TaptapDnsClientConfig)
	}

	runMultiTestCase(t, []TestCase{
		{
			Input: `{
				"domain": "mdns.example.com",
				"key": "test-key",
				"method": 2,
				"resolvers": ["1.1.1.1", "1.0.0.1"]
			}`,
			Parser: loadJSON(creator),
			Output: &taptapdns.Config{
				Domain:    "mdns.example.com",
				Key:       "test-key",
				Method:    2,
				Resolvers: []string{"1.1.1.1", "1.0.0.1"},
			},
		},
		{
			// Tuning passes through untouched (parsed and clamped
			// by the outbound handler, not here).
			Input: `{
				"domain": "mdns.example.com",
				"key": "test-key",
				"method": 2,
				"record_type": 65,
				"tuning": "workers=32;fecparity=2;window=256"
			}`,
			Parser: loadJSON(creator),
			Output: &taptapdns.Config{
				Domain:     "mdns.example.com",
				Key:        "test-key",
				Method:     2,
				RecordType: 65,
				Tuning:     "workers=32;fecparity=2;window=256",
			},
		},
		{
			// Migrated MasterDnsVPN entry verbatim: the old "relay"
			// field is accepted and ignored, the old tuning string
			// passes through (handler ignores its unknown keys).
			Input: `{
				"domain": "mdns.example.com",
				"key": "test-key",
				"method": 2,
				"relay": "203.0.113.7:7301",
				"tuning": "batch=1;dup=1;maxdown=1200"
			}`,
			Parser: loadJSON(creator),
			Output: &taptapdns.Config{
				Domain: "mdns.example.com",
				Key:    "test-key",
				Method: 2,
				Tuning: "batch=1;dup=1;maxdown=1200",
			},
		},
		{
			// Empty resolvers: the outbound handler defaults to the
			// quartet; Build keeps them empty.
			Input: `{
				"domain": "mdns.example.com",
				"key": "test-key",
				"method": 2
			}`,
			Parser: loadJSON(creator),
			Output: &taptapdns.Config{
				Domain: "mdns.example.com",
				Key:    "test-key",
				Method: 2,
			},
		},
	})
}

func TestTaptapDnsConfigValidation(t *testing.T) {
	for _, raw := range []string{
		`{"key": "test-key", "method": 2}`,                        // missing domain
		`{"domain": "mdns.example.com", "method": 2}`,             // missing key
		`{"domain": "mdns.example.com", "key": "k", "method": 6}`, // method out of range
		`{"domain": "mdns.example.com", "key": "k", "record_type": 1}`,
	} {
		config := new(TaptapDnsClientConfig)
		if err := json.Unmarshal([]byte(raw), config); err != nil {
			t.Fatal(err)
		}
		if _, err := config.Build(); err == nil {
			t.Fatalf("expected an error for %s, got nil", raw)
		}
	}
}

// TestTaptapDnsOutboundDetour proves the "taptapdns" protocol id is
// registered in the outbound JSON config loader.
func TestTaptapDnsOutboundDetour(t *testing.T) {
	raw := `{
		"protocol": "taptapdns",
		"tag": "taptapdns",
		"settings": {
			"domain": "mdns.example.com",
			"key": "test-key",
			"method": 2,
			"resolvers": ["1.1.1.1", "1.0.0.1"]
		}
	}`
	config := new(OutboundDetourConfig)
	if err := json.Unmarshal([]byte(raw), config); err != nil {
		t.Fatal(err)
	}
	handler, err := config.Build()
	if err != nil {
		t.Fatal(err)
	}
	if handler.Tag != "taptapdns" {
		t.Fatalf("unexpected tag: %s", handler.Tag)
	}
	if handler.ProxySettings == nil || !strings.Contains(handler.ProxySettings.Type, "xray.proxy.taptapdns.Config") {
		t.Fatalf("proxy settings are not the taptapdns config: %+v", handler.ProxySettings)
	}
}
