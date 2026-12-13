package pm3

import "testing"

func TestParseAWID_Found(t *testing.T) {
	raw := "[+] AWID - len: 26 FC: 123 Card: 4567 - Wiegand: 2007b6c4f, Raw: 011db2a8b2c4f3d5e6f70809\n"
	r := ParseAWID(raw)
	if !r.Online || !r.Found || r.Format != 26 {
		t.Fatalf("unexpected %+v", r)
	}
	if r.FacilityCode == nil || *r.FacilityCode != 123 || r.CardNumber == nil || *r.CardNumber != 4567 {
		t.Errorf("fc/cn wrong: %+v", r)
	}
	if r.Raw != "011DB2A8B2C4F3D5E6F70809" {
		t.Errorf("raw wrong: %q", r.Raw)
	}
	if r.Report != raw {
		t.Error("report not preserved verbatim")
	}
}

func TestParseAWID_ANSIFormatOnly(t *testing.T) {
	r := ParseAWID("\x1b[32m[+]\x1b[0m AWID - len: 50 FC: 0x10 Card: 9\n")
	if !r.Found || r.Format != 50 || r.FacilityCode == nil || *r.FacilityCode != 16 || r.Raw != "" {
		t.Errorf("unexpected %+v", r)
	}
}

func TestParseAWID_NoTag(t *testing.T) {
	r := ParseAWID("[!] no tag found\n")
	if r.Found || len(r.Notes) == 0 {
		t.Errorf("found=%v notes=%v", r.Found, r.Notes)
	}
}

func TestParseAWID_EmptyAndGarbage(t *testing.T) {
	for _, in := range []string{"", "\x1b[0m", "banana", "FC: 12 Card: 3"} {
		r := ParseAWID(in)
		if r.Found || r.Format != 0 {
			t.Errorf("%q: unexpected %+v", in, r)
		}
	}
}
