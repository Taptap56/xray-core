package dnsx

import (
	"bytes"
	"crypto/rand"
	"testing"
)

func TestQueryResponseRoundTrip(t *testing.T) {
	for _, qtype := range []uint16{TypeHTTPS, TypeSVCB, TypeTXT} {
		ciphertext := make([]byte, 100)
		rand.Read(ciphertext)
		query, id, err := BuildQuery("mdns.taptapapp.my.id", ciphertext, qtype, 1232)
		if err != nil {
			t.Fatal(err)
		}
		q, err := ParseQuery(query, "mdns.taptapapp.my.id")
		if err != nil {
			t.Fatal(err)
		}
		ct, err := q.Ciphertext()
		if err != nil || !bytes.Equal(ct, ciphertext) {
			t.Fatalf("qtype %d ciphertext mismatch %v", qtype, err)
		}
		downSize := 860
		if qtype == TypeTXT {
			downSize = 640
		}
		down := make([]byte, downSize)
		rand.Read(down)
		resp := BuildResponse(q, down)
		if len(resp) > 1232 {
			t.Fatalf("qtype %d response %d > 1232", qtype, len(resp))
		}
		rid, rcode, frame, err := ParseResponse(resp)
		if err != nil || rid != id || rcode != 0 || !bytes.Equal(frame, down) {
			t.Fatalf("qtype %d response mismatch rid=%d rcode=%d err=%v", qtype, rid, rcode, err)
		}
		t.Logf("qtype %d budget=%d respLen=%d", qtype, q.ResponseFrameBudget(1232), len(resp))
	}
}

func TestMTU(t *testing.T) {
	up := MaxUpCipherBytes("mdns.taptapapp.my.id")
	t.Logf("max up cipher bytes mdns.taptapapp.my.id = %d (chars %d)", up, MaxEncodedChars("mdns.taptapapp.my.id"))
	if up < 140 || up > 150 {
		t.Fatalf("unexpected up MTU %d", up)
	}
}
