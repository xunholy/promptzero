package pm3

import "testing"

func TestParseISO14443A_Found(t *testing.T) {
	raw := "[+]  UID: 04 A1 B2 C3 D4 E5 80   ( ONUID, re-used )\n" +
		"[+] ATQA: 00 44\n[+]  SAK: 00 [2]\n[+] Possible types:\n" +
		"[+]    MIFARE Ultralight\n[+]    NTAG213\n" +
		"[+] Prng detection....... weak\n[+] Magic capabilities... Gen 1a\n"
	r := ParseISO14443A(raw)
	if !r.Online || !r.Found {
		t.Fatalf("online=%v found=%v", r.Online, r.Found)
	}
	if r.UID != "04 A1 B2 C3 D4 E5 80" || r.ATQA != "00 44" || r.SAK != "00" {
		t.Errorf("ids: %q %q %q", r.UID, r.ATQA, r.SAK)
	}
	if len(r.PossibleTypes) != 2 || r.PossibleTypes[0] != "MIFARE Ultralight" || r.PossibleTypes[1] != "NTAG213" {
		t.Errorf("types: %v", r.PossibleTypes)
	}
	if r.PRNG != "weak" || r.Magic != "Gen 1a" {
		t.Errorf("prng=%q magic=%q", r.PRNG, r.Magic)
	}
	if r.Report != raw {
		t.Error("report not preserved verbatim")
	}
}

func TestParseISO14443A_SelectFailed(t *testing.T) {
	r := ParseISO14443A("[+]  UID: 04 11 22 33\n[!] iso14443a card select failed\n")
	if r.Found {
		t.Error("Found must be false when select failed")
	}
	if len(r.Notes) == 0 {
		t.Error("want a note")
	}
}

func TestParseISO14443A_EmptyAndGarbage(t *testing.T) {
	for _, in := range []string{"", "\x1b[0m", "banana"} {
		r := ParseISO14443A(in)
		if r.Found || r.UID != "" {
			t.Errorf("%q: unexpected result %+v", in, r)
		}
	}
}
