package pm3

import "testing"

func TestParseTune_Typical(t *testing.T) {
	raw := "[=] Measuring antenna characteristics, please wait...\n" +
		"[+] LF antenna: 38.12 V - 125.00 kHz\n" +
		"[+] LF antenna: 30.45 V - 134.83 kHz\n" +
		"[+] LF optimal: 38.12 V - 125.00 kHz\n" +
		"[+] LF antenna is OK\n" +
		"[+] HF antenna: 21.47 V - 13.56 MHz\n" +
		"[+] HF antenna is OK\n"
	r := ParseTune(raw)
	if !r.Online || len(r.LF) != 3 || len(r.HF) != 1 {
		t.Fatalf("online=%v lf=%d hf=%d", r.Online, len(r.LF), len(r.HF))
	}
	if !r.LF[2].Optimal || r.LF[0].Optimal {
		t.Errorf("optimal flags wrong: %+v", r.LF)
	}
	if r.HF[0].FreqKHz != 13560 || r.HF[0].Volts != 21.47 {
		t.Errorf("hf=%+v", r.HF[0])
	}
	if r.LFStatus != "ok" || r.HFStatus != "ok" {
		t.Errorf("status lf=%q hf=%q", r.LFStatus, r.HFStatus)
	}
	if r.Report != raw {
		t.Error("report not preserved verbatim")
	}
}

func TestParseTune_Unusable(t *testing.T) {
	r := ParseTune("[!] LF antenna is unusable\n[+] HF antenna: 0.50 V - 13.56 MHz\n")
	if r.LFStatus != "unusable" || len(r.HF) != 1 {
		t.Errorf("%+v", r)
	}
}

func TestParseTune_EmptyAndGarbage(t *testing.T) {
	for _, in := range []string{"", "\x1b[0m", "banana", "5 V - 3 kHz"} {
		r := ParseTune(in)
		if len(r.LF) != 0 || len(r.HF) != 0 || len(r.Notes) == 0 {
			t.Errorf("%q: unexpected %+v", in, r)
		}
	}
}
