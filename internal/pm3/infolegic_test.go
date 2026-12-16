package pm3

import "testing"

func TestParseLegic_Found(t *testing.T) {
	raw := "[=] CDF: System Area\n[+] MCD: 7a\n[+] MSN: 12 34 56\n[+] MCC: 9c\n"
	r := ParseLegic(raw)
	if !r.Online || !r.Found {
		t.Fatalf("online=%v found=%v", r.Online, r.Found)
	}
	if r.MCD != "7A" || r.MSN != "12 34 56" || r.MCC != "9C" {
		t.Errorf("unexpected %+v", r)
	}
	if r.Report != raw {
		t.Error("report not preserved verbatim")
	}
}

func TestParseLegic_NoTag(t *testing.T) {
	r := ParseLegic("[!] no tag found\n")
	if r.Found || len(r.Notes) == 0 {
		t.Errorf("found=%v notes=%v", r.Found, r.Notes)
	}
}

func TestParseLegic_EmptyAndGarbage(t *testing.T) {
	for _, in := range []string{"", "\x1b[0m", "banana", "MSN 12"} {
		r := ParseLegic(in)
		if r.Found || r.MSN != "" {
			t.Errorf("%q: unexpected %+v", in, r)
		}
	}
}
