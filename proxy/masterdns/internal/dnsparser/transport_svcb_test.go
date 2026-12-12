package dnsparser

import (
	"bytes"
	"testing"

	Enums "github.com/xtls/xray-core/proxy/masterdns/internal/enums"
	VpnProto "github.com/xtls/xray-core/proxy/masterdns/internal/vpnproto"
)

// TAPTAP-FORK: SVCB/HTTPS (1F/1FT2) transport roundtrip — response
// payload carried in SvcParam 0xff00 must extract identically to TXT,
// including multi-chunk frames.
func TestSVCBHTTPSResponseRoundtrip(t *testing.T) {
	for _, qType := range []uint16{Enums.DNS_RECORD_TYPE_SVCB, Enums.DNS_RECORD_TYPE_HTTPS} {
		for _, payloadLen := range []int{10, 300, 900} {
			payload := bytes.Repeat([]byte{0xAB}, payloadLen)
			question, err := BuildTunnelTXTQuestionPacket("mdns.example.com", []byte("abc123"), qType, 1232)
			if err != nil {
				t.Fatalf("qtype %d len %d: question: %v", qType, payloadLen, err)
			}
			response, err := BuildVPNResponsePacket(question, "abc123.mdns.example.com", VpnProto.Packet{
				SessionID:  7,
				PacketType: 1,
				Payload:    payload,
			}, false)
			if err != nil {
				t.Fatalf("qtype %d len %d: response: %v", qType, payloadLen, err)
			}
			parsed, err := ParsePacket(response)
			if err != nil {
				t.Fatalf("qtype %d len %d: parse: %v", qType, payloadLen, err)
			}
			for _, answer := range parsed.Answers {
				if answer.Type != qType {
					t.Fatalf("qtype %d len %d: answer type %d", qType, payloadLen, answer.Type)
				}
			}
			got, err := ExtractVPNResponse(response, false)
			if err != nil {
				t.Fatalf("qtype %d len %d: extract: %v", qType, payloadLen, err)
			}
			if !bytes.Equal(got.Payload, payload) {
				t.Fatalf("qtype %d len %d: payload mismatch (%d bytes)", qType, payloadLen, len(got.Payload))
			}
		}
	}
}
