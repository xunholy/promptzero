package pm3

import "testing"

func TestParsePresco_Found(t *testing.T) {
	raw := "[+] Presco Site-Code: 12 User-Code: 3456 Full code: 0x00A1B2C3\n"
	r := ParsePresco(raw)
	if !r.Online || !r.Found {
		t.Fatalf("unexpected %+v", r)
	}
	if r.SiteCode != 12 || r.UserCode != 3456 || r.FullCode != "00A1B2C3" {
		t.Errorf("fields wrong: %+v", r)
	}
	if r.Report != raw {
		t.Error("report not preserved verbatim")
	}
}

func TestParsePresco_ANSIZeroSite(t *testing.T) {
	r := ParsePresco("\x1b[32m[+]\x1b[0m Presco Site-Code: 0 User-Code: 7\n")
	if !r.Found || !r.SiteCodeSet || r.SiteCode != 0 || r.UserCode != 7 || r.FullCode != "" {
		t.Errorf("unexpected %+v", r)
	}
}

func TestParsePresco_NoTag(t *testing.T) {
	r := ParsePresco("[!] no tag found\n")
	if r.Found || len(r.Notes) == 0 {
		t.Errorf("found=%v notes=%v", r.Found, r.Notes)
	}
}

func TestParsePresco_EmptyAndGarbage(t *testing.T) {
	for _, in := range []string{"", "\x1b[0m", "banana", "Site-Code: 5", "Presco reader ready"} {
		if r := ParsePresco(in); r.Found {
			t.Errorf("%q: unexpected %+v", in, r)
		}
	}
}
