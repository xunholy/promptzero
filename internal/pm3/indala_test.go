package pm3

import "testing"

func TestParseIndala_Found(t *testing.T) {
	raw := "[+] Indala (len 64)  Raw: a0000000a0002021\n[=]    Fmt 26 bit  FC: 3  Card: 1\n"
	r := ParseIndala(raw)
	if !r.Online || !r.Found {
		t.Fatalf("online=%v found=%v", r.Online, r.Found)
	}
	if r.Raw != "A0000000A0002021" || r.Bits != 64 {
		t.Errorf("unexpected %+v", r)
	}
	if r.FacilityCode == nil || *r.FacilityCode != 3 || r.CardNumber == nil || *r.CardNumber != 1 {
		t.Errorf("fc/cn wrong: %+v", r)
	}
	if r.Report != raw {
		t.Error("report not preserved verbatim")
	}
}

func TestParseIndala_RawOnlyANSI(t *testing.T) {
	r := ParseIndala("\x1b[32m[+]\x1b[0m Indala - len 224, Raw: a0000000a0002021a0000000a0002021a0000000a0002021a0000000\n")
	if !r.Found || r.Bits != 224 || r.FacilityCode != nil || r.CardNumber != nil {
		t.Errorf("unexpected %+v", r)
	}
}

func TestParseIndala_NoTag(t *testing.T) {
	r := ParseIndala("[!] no tag found\n")
	if r.Found || len(r.Notes) == 0 {
		t.Errorf("found=%v notes=%v", r.Found, r.Notes)
	}
}

func TestParseIndala_EmptyAndGarbage(t *testing.T) {
	for _, in := range []string{"", "\x1b[0m", "banana", "FC: 12"} {
		r := ParseIndala(in)
		if r.Found || r.Raw != "" {
			t.Errorf("%q: unexpected %+v", in, r)
		}
	}
}
