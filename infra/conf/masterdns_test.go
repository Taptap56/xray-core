package conf_test

import (
	"encoding/json"
	"strings"
	"testing"

	. "github.com/xtls/xray-core/infra/conf"
	"github.com/xtls/xray-core/proxy/masterdns"
)

func TestMasterDnsConfig(t *testing.T) {
	creator := func() Buildable {
		return new(MasterDnsClientConfig)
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
			Output: &masterdns.Config{
				Domain:    "mdns.example.com",
				Key:       "test-key",
				Method:    2,
				Resolvers: []string{"1.1.1.1", "1.0.0.1"},
			},
		},
		{
			// fix25: tuning passes through untouched (parsed and
			// clamped by the outbound handler, not here).
			Input: `{
				"domain": "mdns.example.com",
				"key": "test-key",
				"method": 2,
				"record_type": 65,
				"tuning": "batch=1;dup=1;maxdown=1200"
			}`,
			Parser: loadJSON(creator),
			Output: &masterdns.Config{
				Domain:     "mdns.example.com",
				Key:        "test-key",
				Method:     2,
				RecordType: 65,
				Tuning:     "batch=1;dup=1;maxdown=1200",
			},
		},
		{
			// Empty resolvers: the outbound handler defaults to
			// ["1.1.1.1"]; Build keeps them empty.
			Input: `{
				"domain": "mdns.example.com",
				"key": "test-key",
				"method": 2
			}`,
			Parser: loadJSON(creator),
			Output: &masterdns.Config{
				Domain: "mdns.example.com",
				Key:    "test-key",
				Method: 2,
			},
		},
	})
}

func TestMasterDnsConfigValidation(t *testing.T) {
	for _, raw := range []string{
		`{"key": "test-key", "method": 2}`,                        // missing domain
		`{"domain": "mdns.example.com", "method": 2}`,             // missing key
		`{"domain": "mdns.example.com", "key": "k", "method": 6}`, // method out of range
	} {
		config := new(MasterDnsClientConfig)
		if err := json.Unmarshal([]byte(raw), config); err != nil {
			t.Fatal(err)
		}
		if _, err := config.Build(); err == nil {
			t.Fatalf("expected an error for %s, got nil", raw)
		}
	}
}

// TestMasterDnsOutboundDetour proves the "masterdns" protocol id is
// registered in the outbound JSON config loader.
func TestMasterDnsOutboundDetour(t *testing.T) {
	raw := `{
		"protocol": "masterdns",
		"tag": "masterdns",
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
	if handler.Tag != "masterdns" {
		t.Fatalf("unexpected tag: %s", handler.Tag)
	}
	if handler.ProxySettings == nil || !strings.Contains(handler.ProxySettings.Type, "xray.proxy.masterdns.Config") {
		t.Fatalf("proxy settings are not the masterdns config: %+v", handler.ProxySettings)
	}
}
