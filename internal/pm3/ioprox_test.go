package pm3

import "testing"

func TestParseIOProx_Found(t *testing.T) {
	raw := "[+] IO Prox - XSF(01)3B:12345, Raw: 007840603d5a05a2 (ok)\n"
	r := ParseIOProx(raw)
	if !r.Online || !r.Found {
		t.Fatalf("unexpected %+v", r)
	}
	if r.Version == nil || *r.Version != 1 || r.FacilityCode == nil || *r.FacilityCode != 0x3B ||
		r.CardNumber == nil || *r.CardNumber != 12345 || r.Raw != "007840603D5A05A2" {
		t.Errorf("fields wrong: %+v", r)
	}
	if r.Report != raw {
		t.Error("report not preserved verbatim")
	}
}

func TestParseIOProx_RawOnlyANSI(t *testing.T) {
	r := ParseIOProx("\x1b[32m[+]\x1b[0m IO Prox Raw: 007840603d5a05a2\n")
	if !r.Found || r.CardNumber != nil || r.Raw == "" {
		t.Errorf("unexpected %+v", r)
	}
}

func TestParseIOProx_NoTag(t *testing.T) {
	r := ParseIOProx("[!] no tag found\n")
	if r.Found || len(r.Notes) == 0 {
		t.Errorf("found=%v notes=%v", r.Found, r.Notes)
	}
}

func TestParseIOProx_EmptyAndGarbage(t *testing.T) {
	for _, in := range []string{"", "\x1b[0m", "banana", "Raw: 007840603d5a05a2"} {
		if r := ParseIOProx(in); r.Found {
			t.Errorf("%q: unexpected %+v", in, r)
		}
	}
}
