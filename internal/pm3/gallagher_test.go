package pm3

import "testing"

func TestParseGallagher_Found(t *testing.T) {
	raw := "[+] GALLAGHER Tag Found -- Region: 1 Facility: 4660 Card No.: 12345 Issue Level: 2\n"
	r := ParseGallagher(raw)
	if !r.Online || !r.Found {
		t.Fatalf("unexpected %+v", r)
	}
	if r.Region == nil || *r.Region != 1 || r.FacilityCode == nil || *r.FacilityCode != 4660 ||
		r.CardNumber == nil || *r.CardNumber != 12345 || r.IssueLevel == nil || *r.IssueLevel != 2 {
		t.Errorf("fields wrong: %+v", r)
	}
	if r.Report != raw {
		t.Error("report not preserved verbatim")
	}
}

func TestParseGallagher_ANSIHexRaw(t *testing.T) {
	r := ParseGallagher("\x1b[32m[+]\x1b[0m GALLAGHER - Region: 0x1 FC: 0x10 CN: 9 Raw: 0f0123456789abcdef012345\n")
	if !r.Found || r.FacilityCode == nil || *r.FacilityCode != 16 || r.Raw != "0F0123456789ABCDEF012345" {
		t.Errorf("unexpected %+v", r)
	}
}

func TestParseGallagher_NoTag(t *testing.T) {
	r := ParseGallagher("[!] no tag found\n")
	if r.Found || len(r.Notes) == 0 {
		t.Errorf("found=%v notes=%v", r.Found, r.Notes)
	}
}

func TestParseGallagher_EmptyAndGarbage(t *testing.T) {
	for _, in := range []string{"", "\x1b[0m", "banana", "Region: 1 FC: 12 Card: 3"} {
		if r := ParseGallagher(in); r.Found {
			t.Errorf("%q: unexpected %+v", in, r)
		}
	}
}
