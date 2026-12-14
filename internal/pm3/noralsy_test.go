package pm3

import "testing"

func TestParseNoralsy_Found(t *testing.T) {
	raw := "\x1b[32m[+]\x1b[0m Noralsy - Card: 123456, Year: 2005, Raw: bb0314ff2255a7ff\n"
	r := ParseNoralsy(raw)
	if !r.Online || !r.Found || r.CardNumber == nil || *r.CardNumber != 123456 ||
		r.Year == nil || *r.Year != 2005 || r.Raw != "BB0314FF2255A7FF" {
		t.Fatalf("unexpected %+v", r)
	}
	if r.Report != raw {
		t.Error("report not preserved verbatim")
	}
}

func TestParseNoralsy_NoTag(t *testing.T) {
	r := ParseNoralsy("[!] no tag found\n")
	if r.Found || len(r.Notes) == 0 {
		t.Errorf("found=%v notes=%v", r.Found, r.Notes)
	}
}

func TestParseNoralsy_EmptyAndGarbage(t *testing.T) {
	for _, in := range []string{"", "\x1b[0m", "banana", "Card: 12"} {
		if r := ParseNoralsy(in); r.Found {
			t.Errorf("%q: unexpected %+v", in, r)
		}
	}
}
