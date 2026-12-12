package pm3

import "testing"

func TestParseISO15693_Found(t *testing.T) {
	raw := "[+] UID.... E0 04 01 08 12 34 56 78\n" +
		"[+] TYPE... NXP (Philips); IC SL2 ICS20/ICS21(SLI)\n"
	r := ParseISO15693(raw)
	if !r.Online || !r.Found {
		t.Fatalf("online=%v found=%v", r.Online, r.Found)
	}
	if r.UID != "E0 04 01 08 12 34 56 78" || r.Type != "NXP (Philips); IC SL2 ICS20/ICS21(SLI)" {
		t.Errorf("uid=%q type=%q", r.UID, r.Type)
	}
	if r.Report != raw {
		t.Error("report not preserved verbatim")
	}
}

func TestParseISO15693_NoTag(t *testing.T) {
	r := ParseISO15693("[!] no tag found\n")
	if r.Found || len(r.Notes) == 0 {
		t.Errorf("found=%v notes=%v", r.Found, r.Notes)
	}
}

func TestParseISO15693_EmptyAndGarbage(t *testing.T) {
	for _, in := range []string{"", "\x1b[0m", "banana"} {
		r := ParseISO15693(in)
		if r.Found || r.UID != "" {
			t.Errorf("%q: unexpected %+v", in, r)
		}
	}
}
