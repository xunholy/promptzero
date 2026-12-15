package pm3

import "testing"

func TestParseCotag_Found(t *testing.T) {
	raw := "[+] COTAG Tag Found: Card 1a2b3c4d, Raw: 4944544B1A2B3C4D\n"
	r := ParseCotag(raw)
	if !r.Online || !r.Found {
		t.Fatalf("unexpected %+v", r)
	}
	if r.Card != "1A2B3C4D" || r.Raw != "4944544B1A2B3C4D" {
		t.Errorf("fields wrong: %+v", r)
	}
	if r.Report != raw {
		t.Error("report not preserved verbatim")
	}
}

func TestParseCotag_ANSI(t *testing.T) {
	r := ParseCotag("\x1b[32m[+]\x1b[0m COTAG Tag Found: Card 0xABCD1234\n")
	if !r.Found || r.Card != "ABCD1234" || r.Raw != "" {
		t.Errorf("unexpected %+v", r)
	}
}

func TestParseCotag_NoTag(t *testing.T) {
	r := ParseCotag("[!] no tag found\n")
	if r.Found || len(r.Notes) == 0 {
		t.Errorf("found=%v notes=%v", r.Found, r.Notes)
	}
}

func TestParseCotag_EmptyAndGarbage(t *testing.T) {
	for _, in := range []string{"", "\x1b[0m", "banana", "Card 1A2B3C4D", "COTAG reader ready"} {
		if r := ParseCotag(in); r.Found {
			t.Errorf("%q: unexpected %+v", in, r)
		}
	}
}
