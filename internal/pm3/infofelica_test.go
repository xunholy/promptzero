package pm3

import "testing"

func TestParseFeliCa_Found(t *testing.T) {
	raw := "[+] IDm  01 2E 45 6A 0B 9C 33 D1\n[+] PMm  03 01 4B 02 4F 49 93 FF\n"
	r := ParseFeliCa(raw)
	if !r.Online || !r.Found {
		t.Fatalf("online=%v found=%v", r.Online, r.Found)
	}
	if r.IDm != "01 2E 45 6A 0B 9C 33 D1" || r.PMm != "03 01 4B 02 4F 49 93 FF" {
		t.Errorf("idm=%q pmm=%q", r.IDm, r.PMm)
	}
	if r.Report != raw {
		t.Error("report not preserved verbatim")
	}
}

func TestParseFeliCa_NoTag(t *testing.T) {
	r := ParseFeliCa("[!] no tag found\n")
	if r.Found || len(r.Notes) == 0 {
		t.Errorf("found=%v notes=%v", r.Found, r.Notes)
	}
}

func TestParseFeliCa_EmptyAndGarbage(t *testing.T) {
	for _, in := range []string{"", "\x1b[0m", "banana", "IDm 01 02"} {
		r := ParseFeliCa(in)
		if r.Found || r.IDm != "" {
			t.Errorf("%q: unexpected %+v", in, r)
		}
	}
}
