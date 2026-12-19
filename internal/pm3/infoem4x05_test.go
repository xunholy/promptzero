package pm3

import "testing"

func TestParseEM4x05_Found(t *testing.T) {
	raw := "[=] ---- Chip Info ----\n[=]  Chip Type:   9 | EM4305\n[=]  Cap Type:    2 | 330pF\n[=]  Serial #: 1B2C3D4E\n"
	r := ParseEM4x05(raw)
	if !r.Online || !r.Found {
		t.Fatalf("online=%v found=%v", r.Online, r.Found)
	}
	if r.ChipType != "EM4305" || r.CapType != "330pF" || r.Serial != "1B2C3D4E" {
		t.Errorf("unexpected %+v", r)
	}
	if r.Report != raw {
		t.Error("report not preserved verbatim")
	}
}

func TestParseEM4x05_NoChip(t *testing.T) {
	r := ParseEM4x05("[!] No valid chip response (timeout)\n")
	if r.Found || len(r.Notes) == 0 {
		t.Errorf("found=%v notes=%v", r.Found, r.Notes)
	}
}

func TestParseEM4x05_EmptyAndGarbage(t *testing.T) {
	for _, in := range []string{"", "\x1b[0m", "banana", "Serial # 12"} {
		r := ParseEM4x05(in)
		if r.Found || r.Serial != "" {
			t.Errorf("%q: unexpected %+v", in, r)
		}
	}
}
