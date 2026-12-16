package pm3

import "testing"

func TestParseMFP_Found(t *testing.T) {
	raw := "[=] ---------- Tag Information ----------\n[+]   UID: 04 11 22 33 44 55 66\n[+] Type: MIFARE Plus EV1 2K\n[=] Security Level: 3\n"
	r := ParseMFP(raw)
	if !r.Online || !r.Found {
		t.Fatalf("online=%v found=%v", r.Online, r.Found)
	}
	if r.UID != "04 11 22 33 44 55 66" || r.Type != "MIFARE Plus EV1 2K" || r.SecurityLevel != "SL3" {
		t.Errorf("unexpected %+v", r)
	}
	if r.Report != raw {
		t.Error("report not preserved verbatim")
	}
}

func TestParseMFP_NoTag(t *testing.T) {
	r := ParseMFP("[!] no tag found\n")
	if r.Found || len(r.Notes) == 0 {
		t.Errorf("found=%v notes=%v", r.Found, r.Notes)
	}
}

func TestParseMFP_EmptyAndGarbage(t *testing.T) {
	for _, in := range []string{"", "\x1b[0m", "banana", "UID 04"} {
		r := ParseMFP(in)
		if r.Found || r.UID != "" {
			t.Errorf("%q: unexpected %+v", in, r)
		}
	}
}
