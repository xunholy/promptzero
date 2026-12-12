package pm3

import "testing"

func TestParseSearch_HF14A(t *testing.T) {
	raw := "[=] Searching for ISO14443-A tag...\n" +
		"[+]  UID: 04 4E 1A 2B 3C 4D 80\n" +
		"[+] ATQA: 00 44\n" +
		"[+]  SAK: 00 [2]\n" +
		"[+] Valid ISO 14443-A tag found\n"
	r := ParseSearch(raw)
	if !r.Found || r.UID != "04 4E 1A 2B 3C 4D 80" || r.ATQA != "00 44" || r.SAK != "00" {
		t.Fatalf("unexpected: %+v", r)
	}
	if len(r.Technologies) != 1 || r.Technologies[0] != "ISO 14443-A" {
		t.Fatalf("techs: %v", r.Technologies)
	}
	if r.Report != raw || len(r.Notes) != 0 {
		t.Fatalf("report/notes: %+v", r)
	}
}

func TestParseSearch_LFEM410x_ANSI(t *testing.T) {
	raw := "\x1b[1;32m[+]\x1b[0m EM 410x ID 0f0368568b\n[+] Valid EM410x ID found!\n"
	r := ParseSearch(raw)
	if !r.Found || r.EM410xID != "0F0368568B" || len(r.Technologies) != 1 || r.Technologies[0] != "EM410x" {
		t.Fatalf("unexpected: %+v", r)
	}
}

func TestParseSearch_NoTag(t *testing.T) {
	r := ParseSearch("[-] No known 125/134 kHz tags found!\n")
	if r.Found || !r.Online || len(r.Notes) != 1 {
		t.Fatalf("unexpected: %+v", r)
	}
}

func TestParseSearch_OfflineAndEmpty(t *testing.T) {
	if r := ParseSearch("Proxmark3 not found"); r.Online || r.Found {
		t.Fatalf("offline: %+v", r)
	}
	if r := ParseSearch(""); r.Found || len(r.Notes) != 1 {
		t.Fatalf("empty: %+v", r)
	}
}

func TestParseSearch_ContradictoryNoneWins(t *testing.T) {
	r := ParseSearch("[+] Valid X found\n[-] No known tags found\n")
	if r.Found {
		t.Fatalf("must not claim found: %+v", r)
	}
}
