package pm3

import "testing"

func TestParseMifareUltralight_Found(t *testing.T) {
	raw := "[=] --- Tag Information --------------------------\n" +
		"[=]       TYPE: NTAG 215 504bytes (NT2H1511G0DU)\n" +
		"[=]        UID: 04 11 22 33 44 55 66\n" +
		"[=]     UID[0]: 04, NXP Semiconductors Germany\n" +
		"[=]       Lock: 00 00 - 0000000000000000\n"
	r := ParseMifareUltralight(raw)
	if !r.Online || !r.Found {
		t.Fatalf("online=%v found=%v", r.Online, r.Found)
	}
	if r.Type != "NTAG 215 504bytes (NT2H1511G0DU)" || r.UID != "04 11 22 33 44 55 66" {
		t.Errorf("type=%q uid=%q", r.Type, r.UID)
	}
	if r.Manufacturer != "NXP Semiconductors Germany" || r.Lock != "00 00 - 0000000000000000" {
		t.Errorf("mfr=%q lock=%q", r.Manufacturer, r.Lock)
	}
	if r.Report != raw {
		t.Error("report not preserved verbatim")
	}
}

func TestParseMifareUltralight_SelectFailed(t *testing.T) {
	r := ParseMifareUltralight("[=] UID: 04 11 22 33\n[!] card select failed\n")
	if r.Found || len(r.Notes) == 0 {
		t.Errorf("found=%v notes=%v", r.Found, r.Notes)
	}
}

func TestParseMifareUltralight_EmptyAndGarbage(t *testing.T) {
	for _, in := range []string{"", "\x1b[0m", "banana"} {
		r := ParseMifareUltralight(in)
		if r.Found || r.UID != "" {
			t.Errorf("%q: unexpected %+v", in, r)
		}
	}
}
