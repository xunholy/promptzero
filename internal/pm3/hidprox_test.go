package pm3

import "testing"

func TestParseHIDProx_Found(t *testing.T) {
	raw := "[+] [H10301  ] HID H10301 26-bit;  FC: 118  CN: 1603    parity: valid\n[+] HID Prox - 2006ec0c86 (1603) - len: 26 bit\n"
	r := ParseHIDProx(raw)
	if !r.Online || !r.Found {
		t.Fatalf("online=%v found=%v", r.Online, r.Found)
	}
	if r.Format != "H10301" || r.Raw != "2006EC0C86" || r.Bits != 26 || r.Parity != "valid" {
		t.Errorf("unexpected %+v", r)
	}
	if r.FacilityCode == nil || *r.FacilityCode != 118 || r.CardNumber == nil || *r.CardNumber != 1603 {
		t.Errorf("fc/cn wrong: %+v", r)
	}
	if r.Report != raw {
		t.Error("report not preserved verbatim")
	}
}

func TestParseHIDProx_HexFCZeroAndANSI(t *testing.T) {
	r := ParseHIDProx("\x1b[32m[+]\x1b[0m HID Prox - 2006EC0C86 (1603) - len: 26 FC: 0x00 Card: 1603\n")
	if !r.Found || r.FacilityCode == nil || *r.FacilityCode != 0 {
		t.Errorf("unexpected %+v", r)
	}
}

func TestParseHIDProx_NoTag(t *testing.T) {
	r := ParseHIDProx("[!] no tag found\n")
	if r.Found || len(r.Notes) == 0 {
		t.Errorf("found=%v notes=%v", r.Found, r.Notes)
	}
}

func TestParseHIDProx_EmptyAndGarbage(t *testing.T) {
	for _, in := range []string{"", "\x1b[0m", "banana", "FC: 12"} {
		r := ParseHIDProx(in)
		if r.Found || r.Raw != "" {
			t.Errorf("%q: unexpected %+v", in, r)
		}
	}
}
