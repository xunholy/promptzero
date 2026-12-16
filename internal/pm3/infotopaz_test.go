package pm3

import "testing"

func TestParseTopaz_Found(t *testing.T) {
	raw := "[+] ATQA: 0c 00\n[+] UID: 12 34 56 78 9a bc de\n[+] HR0: 11 48\n"
	r := ParseTopaz(raw)
	if !r.Online || !r.Found {
		t.Fatalf("online=%v found=%v", r.Online, r.Found)
	}
	if r.UID != "12 34 56 78 9A BC DE" || r.ATQA != "0C 00" || r.HR != "11 48" {
		t.Errorf("unexpected %+v", r)
	}
	if r.Report != raw {
		t.Error("report not preserved verbatim")
	}
}

func TestParseTopaz_NoTag(t *testing.T) {
	r := ParseTopaz("[!] no tag found\n")
	if r.Found || len(r.Notes) == 0 {
		t.Errorf("found=%v notes=%v", r.Found, r.Notes)
	}
}

func TestParseTopaz_EmptyAndGarbage(t *testing.T) {
	for _, in := range []string{"", "\x1b[0m", "banana", "UID 12"} {
		r := ParseTopaz(in)
		if r.Found || r.UID != "" {
			t.Errorf("%q: unexpected %+v", in, r)
		}
	}
}
