package pm3

import "testing"

func TestParsePAC_Found(t *testing.T) {
	raw := "[+] PAC/Stanley - Card: 1A2B3C, Raw: FF204D49AB00112233445566\n"
	r := ParsePAC(raw)
	if !r.Online || !r.Found {
		t.Fatalf("unexpected %+v", r)
	}
	if r.CardID != "1A2B3C" {
		t.Errorf("card wrong: %+v", r)
	}
	if r.Raw != "FF204D49AB00112233445566" {
		t.Errorf("raw wrong: %q", r.Raw)
	}
	if r.Report != raw {
		t.Error("report not preserved verbatim")
	}
}

func TestParsePAC_ANSIHex(t *testing.T) {
	r := ParsePAC("\x1b[32m[+]\x1b[0m PAC/Stanley - Card: 12345678\n")
	if !r.Found || r.CardID != "12345678" || r.Raw != "" {
		t.Errorf("unexpected %+v", r)
	}
}

func TestParsePAC_NoTag(t *testing.T) {
	r := ParsePAC("[!] no tag found\n")
	if r.Found || len(r.Notes) == 0 {
		t.Errorf("found=%v notes=%v", r.Found, r.Notes)
	}
}

func TestParsePAC_EmptyAndGarbage(t *testing.T) {
	for _, in := range []string{"", "\x1b[0m", "banana", "Card 12", "PAC reader ready"} {
		if r := ParsePAC(in); r.Found {
			t.Errorf("%q: unexpected %+v", in, r)
		}
	}
}
