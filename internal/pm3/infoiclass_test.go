package pm3

import "testing"

func TestParseICLASS_Found(t *testing.T) {
	raw := "[+]    CSN: 00 0B 0F FF F7 FF 12 E0 (uid)\n[+] Config: 12 FF FF FF 7F 1F FF 3C (Card configuration)\n"
	r := ParseICLASS(raw)
	if !r.Online || !r.Found {
		t.Fatalf("online=%v found=%v", r.Online, r.Found)
	}
	if r.CSN != "00 0B 0F FF F7 FF 12 E0" || r.Config != "12 FF FF FF 7F 1F FF 3C" {
		t.Errorf("csn=%q config=%q", r.CSN, r.Config)
	}
	if r.Report != raw {
		t.Error("report not preserved verbatim")
	}
}

func TestParseICLASS_NoTag(t *testing.T) {
	r := ParseICLASS("[!] no tag found\n")
	if r.Found || len(r.Notes) == 0 {
		t.Errorf("found=%v notes=%v", r.Found, r.Notes)
	}
}

func TestParseICLASS_EmptyAndGarbage(t *testing.T) {
	for _, in := range []string{"", "\x1b[0m", "banana"} {
		r := ParseICLASS(in)
		if r.Found || r.CSN != "" {
			t.Errorf("%q: unexpected %+v", in, r)
		}
	}
}
