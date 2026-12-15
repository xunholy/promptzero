package pm3

import "testing"

func TestParseMFDes_Found(t *testing.T) {
	raw := "[=] ---------- Tag Information ----------\n[+]   UID: 04 11 22 33 44 55 66\n[=]   Vendor Id: NXP\n[=]   Storage size: 4096 bytes\n[+] Tech: MIFARE DESFire EV1\n"
	r := ParseMFDes(raw)
	if !r.Online || !r.Found {
		t.Fatalf("online=%v found=%v", r.Online, r.Found)
	}
	if r.UID != "04 11 22 33 44 55 66" || r.Vendor != "NXP" || r.Generation != "EV1" || r.StorageSize != "4096 bytes" {
		t.Errorf("unexpected %+v", r)
	}
	if r.Report != raw {
		t.Error("report not preserved verbatim")
	}
}

func TestParseMFDes_NoTag(t *testing.T) {
	r := ParseMFDes("[!] no tag found\n")
	if r.Found || len(r.Notes) == 0 {
		t.Errorf("found=%v notes=%v", r.Found, r.Notes)
	}
}

func TestParseMFDes_EmptyAndGarbage(t *testing.T) {
	for _, in := range []string{"", "\x1b[0m", "banana", "UID 04"} {
		r := ParseMFDes(in)
		if r.Found || r.UID != "" {
			t.Errorf("%q: unexpected %+v", in, r)
		}
	}
}
