package dnstt

import "testing"

// recordTypeCode: 1F = SVCB (TYPE 64), 1FT2 = HTTPS (TYPE 65).
// Port dari sing-box/mihomo fork (TB v1.0.120, TaptapApp-Go
// v1.0.16/v1.0.25).
func TestRecordTypeCode1F1FT2(t *testing.T) {
	cases := map[string]uint16{
		"":         RRTypeTXT,
		"otomatis": RRTypeTXT,
		"auto":     RRTypeTXT,
		"txt":      RRTypeTXT,
		"null":     RRTypeNULL,
		"1f":       RRTypeSVCB,
		"svcb":     RRTypeSVCB,
		"https":    RRTypeHTTPS,
		"1ft2":     RRTypeHTTPS,
	}
	for in, want := range cases {
		got, err := recordTypeCode(in)
		if err != nil {
			t.Fatalf("recordTypeCode(%q): unexpected error: %v", in, err)
		}
		if got != want {
			t.Fatalf("recordTypeCode(%q) = %d, want %d", in, got, want)
		}
	}
	if _, err := recordTypeCode("bogus"); err == nil {
		t.Fatal("recordTypeCode(bogus): expected error, got nil")
	}
}
