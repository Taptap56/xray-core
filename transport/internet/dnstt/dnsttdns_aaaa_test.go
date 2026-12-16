package dnstt

import (
	"bytes"
	"errors"
	"net"
	"sync"
	"testing"
	"time"
)

// Tipe AAAA eksperimen SlowDNS: downstream payload P (rangkaian
// segmen length-prefixed, sama seperti HTTPS/TH) dipecah server
// ke banyak record AAAA 16 byte:
//   - record indeks 0: [0][u16BE total panjang P][13 byte pertama P]
//   - record indeks i>0: [i][15 byte P berikutnya]
//   - padding nol di record terakhir; P kosong = satu record
//     indeks 0 dengan total 0.
// Tes ini mengunci bentuk wire itu persis (byte demi byte untuk
// kasus kecil), supaya implementasi server terpisah yang meniru
// spec yang sama tidak bergeser diam-diam.

// aaaaAnswers wraps encoded RDATA slices as answer RRs.
func aaaaAnswers(t *testing.T, records [][]byte) []RR {
	t.Helper()
	answers := make([]RR, len(records))
	for i, data := range records {
		answers[i] = RR{Type: RRTypeAAAA, Class: ClassIN, Data: data}
	}
	return answers
}

func TestRecordTypeCodeAAAA(t *testing.T) {
	if RRTypeAAAA != 28 {
		t.Fatalf("RRTypeAAAA = %d, want 28", RRTypeAAAA)
	}
	for _, in := range []string{"aaaa", "AAAA", " aaaa "} {
		got, err := recordTypeCode(in)
		if err != nil {
			t.Fatalf("recordTypeCode(%q): unexpected error: %v", in, err)
		}
		if got != RRTypeAAAA {
			t.Fatalf("recordTypeCode(%q) = %d, want %d", in, got, RRTypeAAAA)
		}
	}
	// AAAA eksplisit saja: tidak masuk tangga AUTO.
	if isAutoRecordType("aaaa") {
		t.Fatal("isAutoRecordType(aaaa): got true, want false")
	}
	d := &Dialer{resolver: "1.1.1.1:53", recordType: "otomatis"}
	for _, rt := range d.autoCandidateOrder() {
		if rt == "aaaa" {
			t.Fatal("autoCandidateOrder must not contain aaaa")
		}
	}
}

func TestEncodeDecodeRDataAAAAEmpty(t *testing.T) {
	records, err := EncodeRDataAAAAForTest(nil)
	if err != nil {
		t.Fatalf("EncodeRDataAAAAForTest(nil): %v", err)
	}
	// P kosong: satu record indeks 0, total 0, semua nol.
	if len(records) != 1 || !bytes.Equal(records[0], make([]byte, 16)) {
		t.Fatalf("empty payload records = %x, want one all-zero record", records)
	}
	got, err := DecodeRDataAAAA(aaaaAnswers(t, records))
	if err != nil {
		t.Fatalf("DecodeRDataAAAA(empty): %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("DecodeRDataAAAA(empty) = %x, want empty", got)
	}
}

func TestEncodeDecodeRDataAAAASmall(t *testing.T) {
	payload := segments(t, []byte("abc")) // 00 03 61 62 63
	records, err := EncodeRDataAAAAForTest(payload)
	if err != nil {
		t.Fatalf("EncodeRDataAAAAForTest(small): %v", err)
	}
	// Bentuk wire persis: [0][00 05][payload][padding nol].
	want := []byte{0x00, 0x00, 0x05, 0x00, 0x03, 'a', 'b', 'c',
		0, 0, 0, 0, 0, 0, 0, 0}
	if len(records) != 1 || !bytes.Equal(records[0], want) {
		t.Fatalf("small payload records = %x, want [%x]", records, want)
	}
	got, err := DecodeRDataAAAA(aaaaAnswers(t, records))
	if err != nil {
		t.Fatalf("DecodeRDataAAAA(small): %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("DecodeRDataAAAA(small) = %x, want %x", got, payload)
	}

	// Batas record pertama: 13 byte pas satu record, 14 byte
	// tumpah 1 byte ke record indeks 1.
	for _, tc := range []struct {
		size    int
		records int
	}{
		{13, 1},
		{14, 2},
		{28, 2}, // 13 + 15 pas
		{29, 3},
	} {
		p := bytes.Repeat([]byte{0x5a}, tc.size)
		recs, err := EncodeRDataAAAAForTest(p)
		if err != nil {
			t.Fatalf("EncodeRDataAAAAForTest(%d bytes): %v", tc.size, err)
		}
		if len(recs) != tc.records {
			t.Fatalf("%d bytes: got %d records, want %d", tc.size, len(recs), tc.records)
		}
		got, err := DecodeRDataAAAA(aaaaAnswers(t, recs))
		if err != nil {
			t.Fatalf("DecodeRDataAAAA(%d bytes): %v", tc.size, err)
		}
		if !bytes.Equal(got, p) {
			t.Fatalf("DecodeRDataAAAA(%d bytes) = %x, want %x", tc.size, got, p)
		}
	}
}

func TestEncodeDecodeRDataAAAAMultiRecordShuffled(t *testing.T) {
	// Payload multi-segmen yang jauh melebihi satu record.
	payload := segments(t,
		bytes.Repeat([]byte{0x11}, 40),
		bytes.Repeat([]byte{0x22}, 40),
		[]byte("tail"),
	)
	records, err := EncodeRDataAAAAForTest(payload)
	if err != nil {
		t.Fatalf("EncodeRDataAAAAForTest(multi): %v", err)
	}
	if len(records) < 3 {
		t.Fatalf("multi payload: got %d records, want >= 3", len(records))
	}
	for i, rec := range records {
		if len(rec) != 16 || int(rec[0]) != i {
			t.Fatalf("record %d = %x, want 16 bytes with index %d", i, rec, i)
		}
	}

	answers := aaaaAnswers(t, records)
	got, err := DecodeRDataAAAA(answers)
	if err != nil {
		t.Fatalf("DecodeRDataAAAA(multi): %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("DecodeRDataAAAA(multi) = %x, want %x", got, payload)
	}

	// Urutan acak dari resolver: dibalik total harus tetap
	// terekonstruksi persis (diurutkan per indeks).
	shuffled := make([]RR, len(answers))
	for i, a := range answers {
		shuffled[len(answers)-1-i] = a
	}
	got, err = DecodeRDataAAAA(shuffled)
	if err != nil {
		t.Fatalf("DecodeRDataAAAA(shuffled): %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("DecodeRDataAAAA(shuffled) = %x, want %x", got, payload)
	}

	// Kapasitas maksimum: 256 record = 3838 byte pas lolos,
	// 3839 ditolak encode.
	maxPayload := bytes.Repeat([]byte{0x7f}, aaaaMaxPayload)
	recs, err := EncodeRDataAAAAForTest(maxPayload)
	if err != nil {
		t.Fatalf("EncodeRDataAAAAForTest(max): %v", err)
	}
	if len(recs) != aaaaMaxRecords {
		t.Fatalf("max payload: got %d records, want %d", len(recs), aaaaMaxRecords)
	}
	got, err = DecodeRDataAAAA(aaaaAnswers(t, recs))
	if err != nil {
		t.Fatalf("DecodeRDataAAAA(max): %v", err)
	}
	if !bytes.Equal(got, maxPayload) {
		t.Fatal("DecodeRDataAAAA(max) != payload")
	}
	if _, err := EncodeRDataAAAAForTest(make([]byte, aaaaMaxPayload+1)); err == nil {
		t.Fatal("EncodeRDataAAAAForTest(max+1): expected error, got nil")
	}
}

func TestDecodeRDataAAAARejects(t *testing.T) {
	payload := segments(t, bytes.Repeat([]byte{0x33}, 40))
	records, err := EncodeRDataAAAAForTest(payload)
	if err != nil {
		t.Fatal(err)
	}
	good := aaaaAnswers(t, records)

	clone := func(answers []RR) []RR {
		out := make([]RR, len(answers))
		for i, a := range answers {
			out[i] = a
			out[i].Data = append([]byte(nil), a.Data...)
		}
		return out
	}

	cases := map[string][]RR{
		"no answers": nil,
		// Bukan AAAA.
		"txt answer": {{Type: RRTypeTXT, Class: ClassIN, Data: records[0]}},
		// RDATA bukan 16 byte.
		"rdata 15": {{Type: RRTypeAAAA, Class: ClassIN, Data: records[0][:15]}},
		"rdata 17": {{Type: RRTypeAAAA, Class: ClassIN, Data: append(append([]byte(nil), records[0]...), 0)}},
		// Indeks 0 hilang (hanya record indeks 1).
		"missing index 0": {good[1]},
		// Indeks tengah hilang: 0 dan 2 tanpa 1.
		"missing index 1": {good[0], good[2]},
		// Indeks duplikat.
		"duplicate index": {good[0], good[0]},
	}
	// Total melebihi kapasitas: satu record (kapasitas 13)
	// mengaku total 14.
	over := clone(good[:1])
	over[0].Data[1], over[0].Data[2] = 0x00, 14
	cases["total exceeds one-record capacity"] = over
	// Dua record (kapasitas 28) mengaku total 29.
	over2 := clone(good[:2])
	over2[0].Data[1], over2[0].Data[2] = 0x00, 29
	cases["total exceeds two-record capacity"] = over2

	for name, answers := range cases {
		if _, err := DecodeRDataAAAA(answers); err == nil {
			t.Errorf("DecodeRDataAAAA(%s): expected error, got nil", name)
		}
	}
}

// aaaaFakePacketConn captures WriteTo datagrams; ReadFrom always
// errors so recvLoop idles until the conn is closed.
type aaaaFakePacketConn struct {
	mu   sync.Mutex
	sent [][]byte
}

func (f *aaaaFakePacketConn) ReadFrom([]byte) (int, net.Addr, error) {
	return 0, nil, errors.New("fake: no data")
}
func (f *aaaaFakePacketConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sent = append(f.sent, append([]byte(nil), p...))
	return len(p), nil
}
func (f *aaaaFakePacketConn) Close() error                     { return nil }
func (f *aaaaFakePacketConn) LocalAddr() net.Addr              { return &net.UDPAddr{} }
func (f *aaaaFakePacketConn) SetDeadline(time.Time) error      { return nil }
func (f *aaaaFakePacketConn) SetReadDeadline(time.Time) error  { return nil }
func (f *aaaaFakePacketConn) SetWriteDeadline(time.Time) error { return nil }

// TestAAAAQueryTypeAndResponsePayload proves the whole client
// path: the constructor keeps RRTypeAAAA (no silent TXT
// fallback), the upload query carries QTYPE AAAA with the EDNS
// OPT record as before, and a multi-answer shuffled AAAA
// response reassembles through dnsResponsePayload while
// malformed answer sets are dropped whole.
func TestAAAAQueryTypeAndResponsePayload(t *testing.T) {
	domain, err := ParseName("dns.example.id")
	if err != nil {
		t.Fatal(err)
	}
	transport := &aaaaFakePacketConn{}
	addr := &net.UDPAddr{IP: net.ParseIP("1.1.1.1"), Port: 53}
	c := NewDNSPacketConnWithRecordType(transport, addr, domain, RRTypeAAAA)
	defer c.Close()
	if c.recordType != RRTypeAAAA {
		t.Fatalf("recordType = %d, want AAAA (%d); constructor fell back", c.recordType, RRTypeAAAA)
	}

	// Upload tetap nama query; QTYPE harus AAAA, EDNS tetap ada.
	if err := c.send(transport, []byte{0x01, 0x02, 0x03}, addr); err != nil {
		t.Fatalf("send: %v", err)
	}
	transport.mu.Lock()
	sent := transport.sent
	transport.mu.Unlock()
	if len(sent) == 0 {
		t.Fatal("send captured no query")
	}
	query, err := MessageFromWireFormat(sent[len(sent)-1])
	if err != nil {
		t.Fatalf("parse query: %v", err)
	}
	if len(query.Question) != 1 || query.Question[0].Type != RRTypeAAAA {
		t.Fatalf("query question = %+v, want one AAAA question", query.Question)
	}
	if len(query.Additional) != 1 || query.Additional[0].Type != RRTypeOPT {
		t.Fatalf("query additional = %+v, want one EDNS OPT", query.Additional)
	}

	// Downstream: banyak answer AAAA urutan acak (dibalik).
	payload := segments(t, bytes.Repeat([]byte{0x44}, 50), []byte("x"))
	records, err := EncodeRDataAAAAForTest(payload)
	if err != nil {
		t.Fatal(err)
	}
	name, err := ParseName("abc.dns.example.id")
	if err != nil {
		t.Fatal(err)
	}
	answers := make([]RR, len(records))
	for i, rec := range records {
		answers[len(records)-1-i] = RR{Name: name, Type: RRTypeAAAA, Class: ClassIN, Data: rec}
	}
	resp := &Message{Flags: 0x8000, Answer: answers}
	if got := dnsResponsePayload(resp, domain, RRTypeAAAA); !bytes.Equal(got, payload) {
		t.Fatalf("dnsResponsePayload(AAAA shuffled) = %x, want %x", got, payload)
	}

	// Payload kosong: satu answer indeks 0 total 0.
	emptyRecs, err := EncodeRDataAAAAForTest(nil)
	if err != nil {
		t.Fatal(err)
	}
	resp = &Message{Flags: 0x8000, Answer: []RR{
		{Name: name, Type: RRTypeAAAA, Class: ClassIN, Data: emptyRecs[0]},
	}}
	if got := dnsResponsePayload(resp, domain, RRTypeAAAA); len(got) != 0 {
		t.Fatalf("dnsResponsePayload(AAAA empty) = %x, want empty", got)
	}

	// Bentuk rusak dibuang utuh (nil), bukan dibaca sebagian.
	badName, err := ParseName("abc.other.example.id")
	if err != nil {
		t.Fatal(err)
	}
	bad := map[string]*Message{
		"no answers": {Flags: 0x8000},
		"txt answer": {Flags: 0x8000, Answer: []RR{
			{Name: name, Type: RRTypeTXT, Class: ClassIN, Data: records[0]},
		}},
		"wrong name": {Flags: 0x8000, Answer: []RR{
			{Name: badName, Type: RRTypeAAAA, Class: ClassIN, Data: records[0]},
		}},
		"missing index": {Flags: 0x8000, Answer: answers[:len(answers)-1]},
	}
	for caseName, msg := range bad {
		if got := dnsResponsePayload(msg, domain, RRTypeAAAA); got != nil {
			t.Errorf("dnsResponsePayload(AAAA %s) = %x, want nil", caseName, got)
		}
	}
}

// TestHandshakeReplyTimeoutAAAA proves AAAA joins the 8 s
// UDP set with SVCB/HTTPS, while DoH keeps the legacy 60 s.
func TestHandshakeReplyTimeoutAAAA(t *testing.T) {
	udp, err := parseResolverSpec("1.1.1.1:53")
	if err != nil {
		t.Fatal(err)
	}
	doh, err := parseResolverSpec("https://dns.google/dns-query")
	if err != nil {
		t.Fatal(err)
	}
	if got := handshakeReplyTimeout(udp, "aaaa", false); got != 8*time.Second {
		t.Errorf("handshakeReplyTimeout(udp, aaaa): got %v, want 8s", got)
	}
	if got := handshakeReplyTimeout(doh, "aaaa", false); got != 60*time.Second {
		t.Errorf("handshakeReplyTimeout(doh, aaaa): got %v, want 60s", got)
	}
}
