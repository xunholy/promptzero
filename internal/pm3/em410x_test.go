package pm3

import "testing"

func TestParseEM410x_Found(t *testing.T) {
	raw := "[+] EM 410x ID 0F0368568B\n[+] EM410x ( RF/64 )\n"
	r := ParseEM410x(raw)
	if !r.Online || !r.Found || r.ID != "0F0368568B" || r.RF != 64 || r.XL {
		t.Errorf("unexpected %+v", r)
	}
	if r.Report != raw {
		t.Error("report not preserved verbatim")
	}
}

func TestParseEM410x_XLAndANSI(t *testing.T) {
	r := ParseEM410x("\x1b[32m[+]\x1b[0m EM 410x XL ID 0f0368568b1234\n")
	if r.ID != "" && !r.XL {
		t.Errorf("xl flag missing: %+v", r)
	}
	r = ParseEM410x("[+] EM 410x XL ID 0f0368568b123\n")
	if !r.Found || !r.XL || r.ID != "0F0368568B123" {
		t.Errorf("unexpected %+v", r)
	}
}

func TestParseEM410x_NoTag(t *testing.T) {
	r := ParseEM410x("[!] no tag found\n")
	if r.Found || len(r.Notes) == 0 {
		t.Errorf("found=%v notes=%v", r.Found, r.Notes)
	}
}

func TestParseEM410x_EmptyAndGarbage(t *testing.T) {
	for _, in := range []string{"", "\x1b[0m", "banana", "EM 410x ID"} {
		r := ParseEM410x(in)
		if r.Found || r.ID != "" {
			t.Errorf("%q: unexpected %+v", in, r)
		}
	}
}
