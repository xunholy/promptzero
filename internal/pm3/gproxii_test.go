package pm3

import "testing"

func TestParseGProxII_Found(t *testing.T) {
	raw := "[+] G-Prox-II - Len: 26, FC: 96 Card: 40426, Raw: 0F0123456789ABCDEF012345\n"
	r := ParseGProxII(raw)
	if !r.Online || !r.Found {
		t.Fatalf("unexpected %+v", r)
	}
	if r.FacilityCode == nil || *r.FacilityCode != 96 || r.CardNumber == nil || *r.CardNumber != 40426 {
		t.Errorf("fc/cn wrong: %+v", r)
	}
	if r.Raw != "0F0123456789ABCDEF012345" {
		t.Errorf("raw wrong: %q", r.Raw)
	}
	if r.Report != raw {
		t.Error("report not preserved verbatim")
	}
}

func TestParseGProxII_ANSIHex(t *testing.T) {
	r := ParseGProxII("\x1b[32m[+]\x1b[0m G-Prox-II - FC: 0x10 Card: 9\n")
	if !r.Found || r.FacilityCode == nil || *r.FacilityCode != 16 || r.Raw != "" {
		t.Errorf("unexpected %+v", r)
	}
}

func TestParseGProxII_NoTag(t *testing.T) {
	r := ParseGProxII("[!] no tag found\n")
	if r.Found || len(r.Notes) == 0 {
		t.Errorf("found=%v notes=%v", r.Found, r.Notes)
	}
}

func TestParseGProxII_EmptyAndGarbage(t *testing.T) {
	for _, in := range []string{"", "\x1b[0m", "banana", "FC: 12 Card: 3"} {
		if r := ParseGProxII(in); r.Found {
			t.Errorf("%q: unexpected %+v", in, r)
		}
	}
}
