package dnsparser

import (
	"bytes"
	"testing"

	"github.com/xtls/xray-core/proxy/masterdns/internal/compression"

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

// TAPTAP-FORK (fix26) test helper: raw frame exactly as
// BuildVPNResponsePacket builds it, for legacy-chunk simulation.
func buildLegacyRawFrame(packet VpnProto.Packet) ([]byte, error) {
	return VpnProto.BuildRawAuto(VpnProto.BuildOptions{
		SessionID:       packet.SessionID,
		PacketType:      packet.PacketType,
		SessionCookie:   packet.SessionCookie,
		StreamID:        packet.StreamID,
		SequenceNum:     packet.SequenceNum,
		FragmentID:      packet.FragmentID,
		TotalFragments:  packet.TotalFragments,
		CompressionType: packet.CompressionType,
		Payload:         packet.Payload,
	}, compression.DefaultMinSize)
}

// TAPTAP-FORK (fix26): incompressible payload so the raw frame
// really exceeds 255 bytes (a repeated byte would compress away).
func incompressiblePayload(n int) []byte {
	out := make([]byte, n)
	state := uint32(0x12345678)
	for i := range out {
		state = state*1664525 + 1013904223
		out[i] = byte(state >> 24)
	}
	return out
}

// TAPTAP-FORK (fix26): SVCB/HTTPS answers are one RR with the
// whole frame in one SvcParam (no 255-byte chunking), raw and
// base64 alike; old multi-RR chunked answers still assemble; TXT
// keeps its old multi-RR chunking.
func TestSVCBOneRRAndLegacyChunkAssembly(t *testing.T) {
	payload := incompressiblePayload(900)
	packet := VpnProto.Packet{SessionID: 7, PacketType: 1, Payload: payload}

	for _, qType := range []uint16{Enums.DNS_RECORD_TYPE_SVCB, Enums.DNS_RECORD_TYPE_HTTPS} {
		for _, baseEncode := range []bool{false, true} {
			question, err := BuildTunnelTXTQuestionPacket("mdns.example.com", []byte("abc123"), qType, 1232)
			if err != nil {
				t.Fatalf("qtype %d base %v: question: %v", qType, baseEncode, err)
			}
			response, err := BuildVPNResponsePacket(question, "abc123.mdns.example.com", packet, baseEncode)
			if err != nil {
				t.Fatalf("qtype %d base %v: response: %v", qType, baseEncode, err)
			}
			parsed, err := ParsePacket(response)
			if err != nil {
				t.Fatalf("qtype %d base %v: parse: %v", qType, baseEncode, err)
			}
			if len(parsed.Answers) != 1 {
				t.Fatalf("qtype %d base %v: %d answers, want exactly 1 RR", qType, baseEncode, len(parsed.Answers))
			}
			if value := extractSVCBPayload(parsed.Answers[0].RData); len(value) <= 255 {
				t.Fatalf("qtype %d base %v: SvcParam value %d bytes, want whole >255 frame", qType, baseEncode, len(value))
			}
			got, err := ExtractVPNResponse(response, baseEncode)
			if err != nil {
				t.Fatalf("qtype %d base %v: extract: %v", qType, baseEncode, err)
			}
			if !bytes.Equal(got.Payload, payload) {
				t.Fatalf("qtype %d base %v: payload mismatch (%d bytes)", qType, baseEncode, len(got.Payload))
			}

			// Legacy (pre-fix26) server: same frame split into
			// 255-byte chunks, one RR per chunk. Must still assemble.
			rawFrame, err := buildLegacyRawFrame(packet)
			if err != nil {
				t.Fatalf("qtype %d base %v: raw frame: %v", qType, baseEncode, err)
			}
			chunks, err := buildRawAnswerChunks(rawFrame, baseEncode)
			if err != nil {
				t.Fatalf("qtype %d base %v: chunks: %v", qType, baseEncode, err)
			}
			if len(chunks) < 2 {
				t.Fatalf("qtype %d base %v: legacy chunks = %d, want >1 for a 900-byte frame", qType, baseEncode, len(chunks))
			}
			rdata := make([][]byte, 0, len(chunks))
			for _, chunk := range chunks {
				rdata = append(rdata, buildSVCBAnswerRData(chunk))
			}
			legacy, err := buildAnswerResponsePacket(question, "abc123.mdns.example.com", qType, rdata)
			if err != nil {
				t.Fatalf("qtype %d base %v: legacy response: %v", qType, baseEncode, err)
			}
			got, err = ExtractVPNResponse(legacy, baseEncode)
			if err != nil {
				t.Fatalf("qtype %d base %v: legacy extract: %v", qType, baseEncode, err)
			}
			if !bytes.Equal(got.Payload, payload) {
				t.Fatalf("qtype %d base %v: legacy payload mismatch (%d bytes)", qType, baseEncode, len(got.Payload))
			}
		}
	}

	// TXT unchanged: a >255 frame is still chunked over several RRs.
	question, err := BuildTunnelTXTQuestionPacket("mdns.example.com", []byte("abc123"), Enums.DNS_RECORD_TYPE_TXT, 1232)
	if err != nil {
		t.Fatalf("txt question: %v", err)
	}
	response, err := BuildVPNResponsePacket(question, "abc123.mdns.example.com", packet, false)
	if err != nil {
		t.Fatalf("txt response: %v", err)
	}
	parsed, err := ParsePacket(response)
	if err != nil {
		t.Fatalf("txt parse: %v", err)
	}
	if len(parsed.Answers) < 2 {
		t.Fatalf("txt answers = %d, want old multi-RR chunking", len(parsed.Answers))
	}
	got, err := ExtractVPNResponse(response, false)
	if err != nil {
		t.Fatalf("txt extract: %v", err)
	}
	if !bytes.Equal(got.Payload, payload) {
		t.Fatalf("txt payload mismatch (%d bytes)", len(got.Payload))
	}
}
