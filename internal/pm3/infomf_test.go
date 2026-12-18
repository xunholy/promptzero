package pm3

import "testing"

func TestParseMF_Found(t *testing.T) {
	raw := "[=] --- Tag Information ---\n[+] UID: 01 02 03 04\n[+] ATQA: 00 04\n[+] SAK: 08 [2]\n[+] Prng detection: weak\n[+] Static nonce: yes\n[+] Magic capabilities... Gen 1a\n"
	r := ParseMF(raw)
	if !r.Online || !r.Found {
		t.Fatalf("online=%v found=%v", r.Online, r.Found)
	}
	if r.UID != "01 02 03 04" || r.ATQA != "00 04" || r.SAK != "08" || r.Prng != "weak" || !r.StaticNonce {
		t.Errorf("unexpected %+v", r)
	}
	if len(r.Magic) != 1 || r.Magic[0] != "Gen 1a" {
		t.Errorf("magic=%v", r.Magic)
	}
	if r.Report != raw {
		t.Error("report not preserved verbatim")
	}
}

func TestParseMF_NoTag(t *testing.T) {
	r := ParseMF("[!] no tag found\n")
	if r.Found || len(r.Notes) == 0 {
		t.Errorf("found=%v notes=%v", r.Found, r.Notes)
	}
}

func TestParseMF_EmptyAndGarbage(t *testing.T) {
	for _, in := range []string{"", "\x1b[0m", "banana", "UID 12"} {
		r := ParseMF(in)
		if r.Found || r.UID != "" {
			t.Errorf("%q: unexpected %+v", in, r)
		}
	}
}
