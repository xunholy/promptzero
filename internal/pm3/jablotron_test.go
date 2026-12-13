package pm3

import "testing"

func TestParseJablotron_Found(t *testing.T) {
	raw := "[+] Jablotron - Card: 1410063, Raw: FFFF0B2D6B96E1AB\n"
	r := ParseJablotron(raw)
	if !r.Online || !r.Found || r.CardNumber == nil {
		t.Fatalf("unexpected %+v", r)
	}
	if *r.CardNumber != 1410063 {
		t.Errorf("card wrong: %d", *r.CardNumber)
	}
	if r.Raw != "FFFF0B2D6B96E1AB" {
		t.Errorf("raw wrong: %q", r.Raw)
	}
	if r.Report != raw {
		t.Error("report not preserved verbatim")
	}
}

func TestParseJablotron_ANSILowerHex(t *testing.T) {
	r := ParseJablotron("\x1b[32m[+]\x1b[0m Jablotron - Card: 42, Raw: ffff0b2d6b96e1ab\n")
	if !r.Found || *r.CardNumber != 42 || r.Raw != "FFFF0B2D6B96E1AB" {
		t.Errorf("unexpected %+v", r)
	}
}

func TestParseJablotron_NoTag(t *testing.T) {
	r := ParseJablotron("[!] no tag found\n")
	if r.Found || len(r.Notes) == 0 {
		t.Errorf("found=%v notes=%v", r.Found, r.Notes)
	}
}

func TestParseJablotron_EmptyAndGarbage(t *testing.T) {
	for _, in := range []string{"", "\x1b[0m", "banana", "Card: 1410063"} {
		if r := ParseJablotron(in); r.Found {
			t.Errorf("%q: unexpected %+v", in, r)
		}
	}
}
