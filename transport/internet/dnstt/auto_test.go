package dnstt

import (
	"errors"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// TestAutoCandidateOrder proves the AUTO probe ladders mirror
// 1FTunnel's (w3/m.java), restricted to the carriers this fork can
// send and decode: the typed-resolver ladder f6271d starts NULL,
// TXT, SVCB, HTTPS; the auto-resolver ladder f6272e (a
// comma-separated resolver list, produced only by operator
// discovery) starts SVCB, HTTPS, NULL, TXT.
func TestAutoCandidateOrder(t *testing.T) {
	typed := &Dialer{resolver: "1.1.1.1:53", recordType: "otomatis"}
	wantTyped := []string{"null", "txt", "svcb", "https"}
	if got := typed.autoCandidateOrder(); !equalStrings(got, wantTyped) {
		t.Fatalf("typed resolver: got %v, want %v", got, wantTyped)
	}

	auto := &Dialer{resolver: "1.1.1.1:53,8.8.8.8:53", recordType: "otomatis"}
	wantAuto := []string{"svcb", "https", "null", "txt"}
	if got := auto.autoCandidateOrder(); !equalStrings(got, wantAuto) {
		t.Fatalf("multi resolver: got %v, want %v", got, wantAuto)
	}
}

// TestAutoCandidateOrderMemory proves the remembered working type
// goes first while fresh (within 10 minutes, like 1FTunnel) and
// second after it goes stale (after the ladder's first type).
func TestAutoCandidateOrderMemory(t *testing.T) {
	d := &Dialer{resolver: "1.1.1.1:53", recordType: "otomatis"}
	d.rememberAutoType("https")
	// Fresh memory: the remembered type leads.
	want := []string{"https", "null", "txt", "svcb"}
	if got := d.autoCandidateOrder(); !equalStrings(got, want) {
		t.Fatalf("fresh memory: got %v, want %v", got, want)
	}
	// Stale memory (11 minutes): ladder-first, remembered second.
	d.lastAutoAt = time.Now().Add(-11 * time.Minute)
	want = []string{"null", "https", "txt", "svcb"}
	if got := d.autoCandidateOrder(); !equalStrings(got, want) {
		t.Fatalf("stale memory: got %v, want %v", got, want)
	}
	// A remembered type the ladder does not contain is ignored.
	d.rememberAutoType("aaaa")
	want = []string{"null", "txt", "svcb", "https"}
	if got := d.autoCandidateOrder(); !equalStrings(got, want) {
		t.Fatalf("unknown remembered type: got %v, want %v", got, want)
	}
}

// TestIsAutoRecordType proves only the explicit AUTO spellings
// probe; empty keeps the legacy TXT default and explicit types
// stay explicit.
func TestIsAutoRecordType(t *testing.T) {
	for _, rt := range []string{"otomatis", "auto", "OTOMATIS", "Auto", " otomatis "} {
		if !isAutoRecordType(rt) {
			t.Errorf("isAutoRecordType(%q): got false, want true", rt)
		}
	}
	for _, rt := range []string{"", "txt", "null", "1f", "svcb", "https", "1ft2"} {
		if isAutoRecordType(rt) {
			t.Errorf("isAutoRecordType(%q): got true, want false", rt)
		}
	}
}

// TestHandshakeReplyTimeout proves the -reply-timeout equivalent:
// 8 s for UDP + SVCB/HTTPS (1FTunnel's f6285k set is AAAA/SVCB/
// HTTPS; AAAA is unreachable here) and for every AUTO-probe
// attempt; the legacy 60 s for UDP TXT/NULL and for DoH/DoT,
// which 1FTunnel runs without -reply-timeout.
func TestHandshakeReplyTimeout(t *testing.T) {
	udp, err := parseResolverSpec("1.1.1.1:53")
	if err != nil {
		t.Fatal(err)
	}
	doh, err := parseResolverSpec("https://dns.google/dns-query")
	if err != nil {
		t.Fatal(err)
	}
	dot, err := parseResolverSpec("tls://1.1.1.1:853")
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		spec    resolverSpec
		record  string
		probing bool
		want    time.Duration
	}{
		{udp, "svcb", false, 8 * time.Second},
		{udp, "1f", false, 8 * time.Second},
		{udp, "https", false, 8 * time.Second},
		{udp, "1ft2", false, 8 * time.Second},
		{udp, "txt", false, 60 * time.Second},
		{udp, "null", false, 60 * time.Second},
		{udp, "", false, 60 * time.Second},
		{doh, "https", false, 60 * time.Second},
		{dot, "svcb", false, 60 * time.Second},
		{udp, "txt", true, 8 * time.Second},
		{udp, "null", true, 8 * time.Second},
		{doh, "txt", true, 8 * time.Second},
	}
	for _, c := range cases {
		if got := handshakeReplyTimeout(c.spec, c.record, c.probing); got != c.want {
			t.Errorf("handshakeReplyTimeout(%+v, %q, probing=%v): got %v, want %v",
				c.spec, c.record, c.probing, got, c.want)
		}
	}
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !strings.EqualFold(a[i], b[i]) {
			return false
		}
	}
	return true
}

// TestRaceAutoCandidates proves the AUTO race returns the first
// candidate that succeeds (not the first in ladder order), closes
// later successes, and reports an error when every candidate
// fails.
func TestRaceAutoCandidates(t *testing.T) {
	var closed atomic.Int32
	closeLoser := func(*Session, net.PacketConn) { closed.Add(1) }

	// https answers first, txt also succeeds later (must be
	// closed), null/https-fast fail.
	try := func(rt string) (*Session, net.PacketConn, error) {
		switch rt {
		case "https":
			return &Session{}, nil, nil
		case "txt":
			time.Sleep(50 * time.Millisecond)
			return &Session{}, nil, nil
		default:
			return nil, nil, errors.New("nope " + rt)
		}
	}
	rt, sess, _, err := raceAutoCandidates(
		[]string{"null", "txt", "svcb", "https"}, try, closeLoser)
	if err != nil {
		t.Fatal(err)
	}
	if rt != "https" || sess == nil {
		t.Fatalf("winner: got %q sess=%v, want https", rt, sess)
	}
	deadline := time.Now().Add(2 * time.Second)
	for closed.Load() != 1 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if closed.Load() != 1 {
		t.Fatalf("losers closed: got %d, want 1", closed.Load())
	}

	// All fail: error, no winner.
	rt, sess, _, err = raceAutoCandidates(
		[]string{"null", "txt"},
		func(string) (*Session, net.PacketConn, error) {
			return nil, nil, errors.New("down")
		}, closeLoser)
	if err == nil || rt != "" || sess != nil {
		t.Fatalf("all fail: got rt=%q sess=%v err=%v", rt, sess, err)
	}

	// No candidates: error.
	if _, _, _, err = raceAutoCandidates(nil, try, closeLoser); err == nil {
		t.Fatal("empty candidates must error")
	}
}

// TestAutoCache proves the process-wide AUTO cache is keyed by
// domain+resolver and eviction only removes the matching type.
func TestAutoCache(t *testing.T) {
	d := &Dialer{ns: "DNS.Example.ID", resolver: "1.1.1.1:53", recordType: "otomatis"}
	key := d.autoCacheKey()
	if key != "dns.example.id|1.1.1.1:53" {
		t.Fatalf("cache key: got %q", key)
	}
	autoCacheEvict(key, "https")
	if got := autoCacheGet(key); got != "" {
		t.Fatalf("cache before put: got %q", got)
	}
	d.rememberAutoType("https")
	if got := autoCacheGet(key); got != "https" {
		t.Fatalf("cache after remember: got %q", got)
	}
	// Evicting a different type keeps the entry; evicting the
	// stored type removes it.
	autoCacheEvict(key, "txt")
	if got := autoCacheGet(key); got != "https" {
		t.Fatalf("cache after wrong evict: got %q", got)
	}
	autoCacheEvict(key, "https")
	if got := autoCacheGet(key); got != "" {
		t.Fatalf("cache after evict: got %q", got)
	}
}
