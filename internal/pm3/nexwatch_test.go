package pm3

import "testing"

func TestParseNexWatch_Found(t *testing.T) {
	raw := "[+] NexWatch - ID: 521512301 Raw: 5600000000213C9F8F150C\n"
	r := ParseNexWatch(raw)
	if !r.Online || !r.Found || r.ID == nil {
		t.Fatalf("unexpected %+v", r)
	}
	if *r.ID != 521512301 {
		t.Errorf("id wrong: %d", *r.ID)
	}
	if r.Raw != "5600000000213C9F8F150C" {
		t.Errorf("raw wrong: %q", r.Raw)
	}
	if r.Report != raw {
		t.Error("report not preserved verbatim")
	}
}

func TestParseNexWatch_ANSILowerHex(t *testing.T) {
	r := ParseNexWatch("\x1b[32m[+]\x1b[0m NexWatch - ID: 42 Raw: 5600000000213c9f\n")
	if !r.Found || *r.ID != 42 || r.Raw != "5600000000213C9F" {
		t.Errorf("unexpected %+v", r)
	}
}

func TestParseNexWatch_NoTag(t *testing.T) {
	r := ParseNexWatch("[!] no tag found\n")
	if r.Found || len(r.Notes) == 0 {
		t.Errorf("found=%v notes=%v", r.Found, r.Notes)
	}
}

func TestParseNexWatch_EmptyAndGarbage(t *testing.T) {
	for _, in := range []string{"", "\x1b[0m", "banana", "ID: 521512301"} {
		if r := ParseNexWatch(in); r.Found {
			t.Errorf("%q: unexpected %+v", in, r)
		}
	}
}
