package pm3

import "testing"

func TestParseKeri_Found(t *testing.T) {
	raw := "[+] KERI - Internal ID: 1234567, Raw: E0000000012D687F\n"
	r := ParseKeri(raw)
	if !r.Online || !r.Found || r.InternalID == nil || *r.InternalID != 1234567 || r.Raw != "E0000000012D687F" {
		t.Fatalf("unexpected %+v", r)
	}
	if r.FacilityCode != nil || r.CardNumber != nil {
		t.Errorf("unexpected FC/CN: %+v", r)
	}
	if r.Report != raw {
		t.Error("report not preserved verbatim")
	}
}

func TestParseKeri_MSFormatANSI(t *testing.T) {
	r := ParseKeri("\x1b[32m[+]\x1b[0m KERI - Internal ID: 99, Format: MS, FC: 12, Card #: 3456, Raw: e0000000000000ff\n")
	if !r.Found || r.FacilityCode == nil || *r.FacilityCode != 12 || r.CardNumber == nil || *r.CardNumber != 3456 {
		t.Errorf("unexpected %+v", r)
	}
}

func TestParseKeri_NoTag(t *testing.T) {
	r := ParseKeri("[!] no tag found\n")
	if r.Found || len(r.Notes) == 0 {
		t.Errorf("found=%v notes=%v", r.Found, r.Notes)
	}
}

func TestParseKeri_EmptyAndGarbage(t *testing.T) {
	for _, in := range []string{"", "\x1b[0m", "banana", "Internal ID: 12"} {
		if r := ParseKeri(in); r.Found {
			t.Errorf("%q: unexpected %+v", in, r)
		}
	}
}
