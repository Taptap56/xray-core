package dnstt

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// TestHTTPPacketConnRoundTrip proves a DoH transport carries a DNS
// message to an HTTPS endpoint and returns the response: a local
// test server echoes the request body back as
// application/dns-message, and the packet conn delivers it through
// ReadFrom.
func TestHTTPPacketConnRoundTrip(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("method: got %s, want POST", r.Method)
		}
		if ct := r.Header.Get("Content-Type"); ct != "application/dns-message" {
			t.Errorf("Content-Type: got %q, want application/dns-message", ct)
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
			return
		}
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(body)
	}))
	defer server.Close()

	pconn, err := NewHTTPPacketConn(server.Client().Transport, server.URL+"/dns-query", 2)
	if err != nil {
		t.Fatal(err)
	}
	defer pconn.Close()

	if _, err := pconn.WriteTo([]byte("dns-query-bytes"), DummyAddr{}); err != nil {
		t.Fatalf("WriteTo: %v", err)
	}
	// QueuePacketConn has no read deadlines, so wait for the reply
	// in a goroutine and bound the wait here.
	type result struct {
		n   int
		buf []byte
		err error
	}
	ch := make(chan result, 1)
	go func() {
		buf := make([]byte, 1024)
		n, _, err := pconn.ReadFrom(buf)
		ch <- result{n, buf[:n], err}
	}()
	select {
	case r := <-ch:
		if r.err != nil {
			t.Fatalf("ReadFrom: %v", r.err)
		}
		if string(r.buf) != "dns-query-bytes" {
			t.Fatalf("ReadFrom: got %q, want %q", r.buf, "dns-query-bytes")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("ReadFrom: no reply within 5s")
	}
}

// TestHTTPPacketConnRateLimit proves a 429 response with
// Retry-After makes the transport stop sending until the delay
// passes (the packet is dropped, not queued forever).
func TestHTTPPacketConnRateLimit(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "120")
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer server.Close()

	pconn, err := NewHTTPPacketConn(server.Client().Transport, server.URL+"/dns-query", 1)
	if err != nil {
		t.Fatal(err)
	}
	defer pconn.Close()

	if _, err := pconn.WriteTo([]byte("q1"), DummyAddr{}); err != nil {
		t.Fatalf("WriteTo: %v", err)
	}
	// Give the sender a moment to hit the 429 and arm notBefore.
	time.Sleep(500 * time.Millisecond)
	pconn.notBeforeLock.RLock()
	notBefore := pconn.notBefore
	pconn.notBeforeLock.RUnlock()
	if notBefore.IsZero() || time.Until(notBefore) < 60*time.Second {
		t.Fatalf("notBefore not armed after 429: %v", notBefore)
	}
}

// TestParseRetryAfter proves Retry-After parsing (ported from
// upstream dnstt-client).
func TestParseRetryAfter(t *testing.T) {
	now, _ := time.Parse(time.RFC3339, "2000-01-01T06:00:00Z")
	for _, test := range []struct {
		value    string
		expected string
	}{
		{"", "error"},
		{"0", "2000-01-01T06:00:00Z"},
		{"100", "2000-01-01T06:01:40Z"},
		{"0100", "2000-01-01T06:01:40Z"},
		{"-100", "error"},
		{"9999999999999", "error"},
		{"Fri, 31 Dec 1999 23:59:59 GMT", "1999-12-31T23:59:59Z"},
		{"xxx", "error"},
	} {
		result, err := parseRetryAfter(test.value, now)
		if test.expected == "error" {
			if err == nil {
				t.Errorf("%+q returned (%v, %v), expected error", test.value, result, err)
			}
		} else {
			expected, _ := time.Parse(time.RFC3339, test.expected)
			if err != nil || !result.Equal(expected) {
				t.Errorf("%+q returned (%v, %v), expected (%v, %v)", test.value, result, err, expected, nil)
			}
		}
	}
}
