package pm3

import "testing"

func TestParseT55xx_Found(t *testing.T) {
	raw := "[=] Chip type......... T55x7\n[=] Modulation........ ASK\n[=] Bit rate.......... 2 - RF/32\n[=] Block0............ 0x00148040\n[=] Password set...... No\n"
	r := ParseT55xx(raw)
	if !r.Online || !r.Found {
		t.Fatalf("online=%v found=%v", r.Online, r.Found)
	}
	if r.ChipType != "T55x7" || r.Modulation != "ASK" || r.BitRate != "2 - RF/32" || r.Block0 != "0x00148040" {
		t.Errorf("unexpected %+v", r)
	}
	if r.PasswordSet == nil || *r.PasswordSet {
		t.Errorf("password_set = %v, want false", r.PasswordSet)
	}
	if r.Report != raw {
		t.Error("report not preserved verbatim")
	}
}

func TestParseT55xx_PasswordSet(t *testing.T) {
	r := ParseT55xx("[=] Block0............ 0x000880E8\n[=] Password set...... Yes\n")
	if !r.Found || r.PasswordSet == nil || !*r.PasswordSet {
		t.Errorf("%+v", r)
	}
}

func TestParseT55xx_NotDetected(t *testing.T) {
	r := ParseT55xx("[!] Could not detect modulation automatically. Try setting it manually\n")
	if r.Found || len(r.Notes) == 0 {
		t.Errorf("found=%v notes=%v", r.Found, r.Notes)
	}
}

func TestParseT55xx_EmptyAndGarbage(t *testing.T) {
	for _, in := range []string{"", "\x1b[0m", "banana"} {
		r := ParseT55xx(in)
		if r.Found || r.Block0 != "" {
			t.Errorf("%q: unexpected %+v", in, r)
		}
	}
}
