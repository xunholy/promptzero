package pm3

import "testing"

func TestParseFDXB_Found(t *testing.T) {
	raw := "[+] Animal ID          0999-000000012345\n[+] National Code      000000012345\n[+] CountryCode        999\n"
	r := ParseFDXB(raw)
	if !r.Online || !r.Found {
		t.Fatalf("unexpected %+v", r)
	}
	if r.AnimalID != "0999-000000012345" || r.CountryCode != "999" || r.NationalCode != "000000012345" {
		t.Errorf("fields wrong: %+v", r)
	}
	if r.Report != raw {
		t.Error("report not preserved verbatim")
	}
}

func TestParseFDXB_DerivedID(t *testing.T) {
	r := ParseFDXB("\x1b[32m[+]\x1b[0m National Code 000000012345\n[+] Country Code 826\n")
	if !r.Found || r.AnimalID != "826-000000012345" {
		t.Errorf("unexpected %+v", r)
	}
}

func TestParseFDXB_NoTag(t *testing.T) {
	r := ParseFDXB("[!] no tag found\n")
	if r.Found || len(r.Notes) == 0 {
		t.Errorf("found=%v notes=%v", r.Found, r.Notes)
	}
}

func TestParseFDXB_EmptyAndGarbage(t *testing.T) {
	for _, in := range []string{"", "\x1b[0m", "banana", "Country Code 999"} {
		if r := ParseFDXB(in); r.Found {
			t.Errorf("%q: unexpected %+v", in, r)
		}
	}
}
