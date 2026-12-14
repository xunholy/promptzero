package pm3

import "testing"

func TestParseVisa2000_Found(t *testing.T) {
	raw := "[+] Visa2000 - Card 112233, Raw: 5649533230303000112233AB\n"
	r := ParseVisa2000(raw)
	if !r.Online || !r.Found {
		t.Fatalf("unexpected %+v", r)
	}
	if r.CardNumber == nil || *r.CardNumber != 112233 {
		t.Errorf("card wrong: %+v", r)
	}
	if r.Raw != "5649533230303000112233AB" {
		t.Errorf("raw wrong: %q", r.Raw)
	}
	if r.Report != raw {
		t.Error("report not preserved verbatim")
	}
}

func TestParseVisa2000_ANSIHex(t *testing.T) {
	r := ParseVisa2000("\x1b[32m[+]\x1b[0m Visa2000 - Card 0x10\n")
	if !r.Found || r.CardNumber == nil || *r.CardNumber != 16 || r.Raw != "" {
		t.Errorf("unexpected %+v", r)
	}
}

func TestParseVisa2000_NoTag(t *testing.T) {
	r := ParseVisa2000("[!] no tag found\n")
	if r.Found || len(r.Notes) == 0 {
		t.Errorf("found=%v notes=%v", r.Found, r.Notes)
	}
}

func TestParseVisa2000_EmptyAndGarbage(t *testing.T) {
	for _, in := range []string{"", "\x1b[0m", "banana", "Card 12"} {
		if r := ParseVisa2000(in); r.Found {
			t.Errorf("%q: unexpected %+v", in, r)
		}
	}
}
