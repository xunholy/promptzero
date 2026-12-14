package pm3

import "testing"

func TestParseSecurakey_Found(t *testing.T) {
	raw := "[+] Securakey - len: 26 FC: 0x60 Card: 40426, Raw: 7FCB400001ADEA5344300000\n"
	r := ParseSecurakey(raw)
	if !r.Online || !r.Found {
		t.Fatalf("unexpected %+v", r)
	}
	if r.FacilityCode == nil || *r.FacilityCode != 96 || r.CardNumber == nil || *r.CardNumber != 40426 {
		t.Errorf("fc/cn wrong: %+v", r)
	}
	if r.Raw != "7FCB400001ADEA5344300000" {
		t.Errorf("raw wrong: %q", r.Raw)
	}
	if r.Report != raw {
		t.Error("report not preserved verbatim")
	}
}

func TestParseSecurakey_ANSIHex(t *testing.T) {
	r := ParseSecurakey("\x1b[32m[+]\x1b[0m Securakey - FC: 0x10 Card: 9\n")
	if !r.Found || r.FacilityCode == nil || *r.FacilityCode != 16 || r.Raw != "" {
		t.Errorf("unexpected %+v", r)
	}
}

func TestParseSecurakey_NoTag(t *testing.T) {
	r := ParseSecurakey("[!] no tag found\n")
	if r.Found || len(r.Notes) == 0 {
		t.Errorf("found=%v notes=%v", r.Found, r.Notes)
	}
}

func TestParseSecurakey_EmptyAndGarbage(t *testing.T) {
	for _, in := range []string{"", "\x1b[0m", "banana", "FC: 12 Card: 3"} {
		if r := ParseSecurakey(in); r.Found {
			t.Errorf("%q: unexpected %+v", in, r)
		}
	}
}
