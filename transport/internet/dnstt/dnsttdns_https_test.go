package dnstt

import (
	"bytes"
	"encoding/binary"
	"testing"
)

// Port tes HTTPS/SVCB dari sing-box/mihomo fork (TB v1.0.120,
// TaptapApp-Go v1.0.16/v1.0.25).
// DecodeRDataHTTPS menerima DUA bentuk value 0xff00:
//   - bentuk asli (stok/AutoSC, 1FTunnel 1F/1FT2): segmen langsung,
//     tanpa marker 0x01 — terbukti dari pcap user 2026-12-02
//     (value diawali 0x00/0x02/0x03, bukan 0x01).
//   - bentuk HC/RX lama: 0x01 + segmen (marker di-strip).
// Tes-tes ini GAGAL di kode sebelum port ini (tidak ada
// DecodeRDataHTTPS / RRTypeHTTPS sama sekali).

// segments builds a DNSTT payload from raw segments.
func segments(t *testing.T, datas ...[]byte) []byte {
	t.Helper()
	var out []byte
	for _, d := range datas {
		if len(d) > 0xffff {
			t.Fatalf("segment too long: %d", len(d))
		}
		out = binary.BigEndian.AppendUint16(out, uint16(len(d)))
		out = append(out, d...)
	}
	return out
}

// httpsRDATA builds an HTTPS/SVCB RDATA: SvcPriority 1 + TargetName "."
// + SvcParams. params maps key -> value (first match wins in Decode).
func httpsRDATA(t *testing.T, params map[uint16][]byte) []byte {
	t.Helper()
	out := []byte{0x00, 0x01, 0x00} // SvcPriority 1, TargetName "."
	for key, value := range params {
		out = binary.BigEndian.AppendUint16(out, key)
		out = binary.BigEndian.AppendUint16(out, uint16(len(value)))
		out = append(out, value...)
	}
	return out
}

func TestDecodeRDataHTTPSNoMarker(t *testing.T) {
	payload := segments(t, []byte("kcp-packet-1"), []byte("kcp-packet-2"))
	rdata := httpsRDATA(t, map[uint16][]byte{0xff00: payload})
	got, err := DecodeRDataHTTPS(rdata)
	if err != nil {
		t.Fatalf("DecodeRDataHTTPS (no marker): %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("DecodeRDataHTTPS (no marker) = %x, want %x", got, payload)
	}
	// SVCB: RDATA sama bentuknya, decode yang sama.
	got, err = DecodeRDataSVCB(rdata)
	if err != nil {
		t.Fatalf("DecodeRDataSVCB (no marker): %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("DecodeRDataSVCB (no marker) = %x, want %x", got, payload)
	}
}

func TestDecodeRDataHTTPSWithMarker(t *testing.T) {
	payload := segments(t, []byte("kcp-packet-1"), []byte("kcp-packet-2"))
	marked := append([]byte{0x01}, payload...)
	rdata := httpsRDATA(t, map[uint16][]byte{0xff00: marked})
	got, err := DecodeRDataHTTPS(rdata)
	if err != nil {
		t.Fatalf("DecodeRDataHTTPS (marker): %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("DecodeRDataHTTPS (marker) = %x, want %x", got, payload)
	}
}

func TestDecodeRDataHTTPSMarkerOnlyAndEmpty(t *testing.T) {
	// 0x01 saja (bentuk HC lama untuk poll/payload kosong).
	rdata := httpsRDATA(t, map[uint16][]byte{0xff00: {0x01}})
	got, err := DecodeRDataHTTPS(rdata)
	if err != nil {
		t.Fatalf("DecodeRDataHTTPS (marker only): %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("DecodeRDataHTTPS (marker only) = %x, want empty", got)
	}
	// Value kosong (bentuk asli tanpa marker, payload kosong).
	rdata = httpsRDATA(t, map[uint16][]byte{0xff00: {}})
	got, err = DecodeRDataHTTPS(rdata)
	if err != nil {
		t.Fatalf("DecodeRDataHTTPS (empty value): %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("DecodeRDataHTTPS (empty value) = %x, want empty", got)
	}
}

func TestDecodeRDataHTTPSRejects(t *testing.T) {
	// Tanpa param 0xff00.
	rdata := httpsRDATA(t, map[uint16][]byte{0x0001: []byte("alpn")})
	if _, err := DecodeRDataHTTPS(rdata); err == nil {
		t.Fatal("DecodeRDataHTTPS (no 0xff00): expected error, got nil")
	}
	// Value 0xff00 yang bukan segmen length-prefix (dan bukan marker).
	rdata = httpsRDATA(t, map[uint16][]byte{0xff00: []byte("not-segments")})
	if _, err := DecodeRDataHTTPS(rdata); err == nil {
		t.Fatal("DecodeRDataHTTPS (garbage value): expected error, got nil")
	}
}
