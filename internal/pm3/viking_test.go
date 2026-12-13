package pm3

import "testing"

func TestParseViking_Found(t *testing.T) {
	raw := "[+] Viking - Card 1A337F6B, Raw: F2000000001A337F6B000000\n"
	r := ParseViking(raw)
	if !r.Online || !r.Found {
		t.Fatalf("unexpected %+v", r)
	}
	if r.CardID != "1A337F6B" {
		t.Errorf("card wrong: %q", r.CardID)
	}
	if r.Raw != "F2000000001A337F6B000000" {
		t.Errorf("raw wrong: %q", r.Raw)
	}
	if r.Report != raw {
		t.Error("report not preserved verbatim")
	}
}

func TestParseViking_ANSILowerHex(t *testing.T) {
	r := ParseViking("\x1b[32m[+]\x1b[0m Viking - Card 0000abcd\n")
	if !r.Found || r.CardID != "0000ABCD" || r.Raw != "" {
		t.Errorf("unexpected %+v", r)
	}
}

func TestParseViking_NoTag(t *testing.T) {
	r := ParseViking("[!] no tag found\n")
	if r.Found || len(r.Notes) == 0 {
		t.Errorf("found=%v notes=%v", r.Found, r.Notes)
	}
}

func TestParseViking_EmptyAndGarbage(t *testing.T) {
	for _, in := range []string{"", "\x1b[0m", "banana", "Card 1A337F6B"} {
		if r := ParseViking(in); r.Found {
			t.Errorf("%q: unexpected %+v", in, r)
		}
	}
}
