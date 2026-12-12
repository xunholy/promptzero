package pm3

import "testing"

func TestParseISO14443B_Found(t *testing.T) {
	raw := "[+] UID    : 82 0D E1 74\n[+] ATQB   : 50 82 0D E1 74 20 38 86 00 00 00 00\n"
	r := ParseISO14443B(raw)
	if !r.Online || !r.Found {
		t.Fatalf("online=%v found=%v", r.Online, r.Found)
	}
	if r.UID != "82 0D E1 74" || r.ATQB != "50 82 0D E1 74 20 38 86 00 00 00 00" {
		t.Errorf("uid=%q atqb=%q", r.UID, r.ATQB)
	}
	if r.Report != raw {
		t.Error("report not preserved verbatim")
	}
}

func TestParseISO14443B_NoTag(t *testing.T) {
	r := ParseISO14443B("[!] no tag found\n")
	if r.Found || len(r.Notes) == 0 {
		t.Errorf("found=%v notes=%v", r.Found, r.Notes)
	}
}

func TestParseISO14443B_EmptyAndGarbage(t *testing.T) {
	for _, in := range []string{"", "\x1b[0m", "banana"} {
		r := ParseISO14443B(in)
		if r.Found || r.UID != "" {
			t.Errorf("%q: unexpected %+v", in, r)
		}
	}
}
