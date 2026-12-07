package pm3

import (
	"strings"
	"testing"
)

// realPM3RDV4Version is a representative Iceman `hw version` banner for a
// Proxmark3 RDV4. The format (client:/os:/bootrom:/uC: lines, "LF image"/
// "HF image" FPGA lines) is stable across recent Iceman releases.
const realPM3RDV4Version = `
[ Proxmark3 RFID instrument ]

 [ CLIENT ]
  client: Iceman/master/v4.18341 compiled with GCC 12.2.0 OS:linux ARCH:x86_64

 [ ARM ]
  bootrom: Iceman/master/v4.18341
       os: Iceman/master/v4.18341

 [ FPGA ]
  LF image built for 2s30vq100 on 2022/01/17
  HF image built for 2s30vq100 on 2022/01/17

 [ Hardware ]
  --= uC: AT91SAM7S512 Rev B
  --= Embedded Processor: ARM7TDMI
`

// synthPM5Version is a PLAUSIBLE, SYNTHETIC Proxmark5 banner used only to
// exercise the parser's PM5/UHF branch. Its exact text is NOT verified
// against a live PM5 — the parser deliberately flags PM5 detection as
// provisional, and this fixture must be replaced/confirmed once a real
// device's `hw version` is captured.
const synthPM5Version = `
[ Proxmark5 RFID instrument ]

 [ CLIENT ]
  client: Iceman/master/v4.20000

 [ ARM ]
  bootrom: Iceman/master/v4.20000
       os: Iceman/master/v4.20000

 [ FPGA ]
  LF image built for gowin on 2026/09/01
  HF image built for gowin on 2026/09/01
  UHF image built for gowin on 2026/09/01

 [ Hardware ]
  --= uC: AT32F435ZMT7
`

func TestParseVersion_PM3RDV4(t *testing.T) {
	info := ParseVersion(realPM3RDV4Version)
	if info.Generation != GenPM3 {
		t.Errorf("Generation = %q, want %q", info.Generation, GenPM3)
	}
	if info.Chip != "AT91SAM7S512" {
		t.Errorf("Chip = %q", info.Chip)
	}
	if !strings.Contains(info.ClientVersion, "v4.18341") {
		t.Errorf("ClientVersion = %q", info.ClientVersion)
	}
	if strings.Contains(info.ClientVersion, "compiled") {
		t.Errorf("ClientVersion not trimmed of compiler noise: %q", info.ClientVersion)
	}
	if info.FirmwareVersion == "" || info.BootromVersion == "" {
		t.Errorf("firmware/bootrom not parsed: fw=%q boot=%q", info.FirmwareVersion, info.BootromVersion)
	}
	if !info.Bands.LF || !info.Bands.HF {
		t.Errorf("bands = %+v, want LF+HF", info.Bands)
	}
	if info.Bands.UHF {
		t.Errorf("UHF should be false for a PM3")
	}
	if info.Raw == "" {
		t.Error("Raw not preserved")
	}
}

func TestParseVersion_PM5Synthetic(t *testing.T) {
	info := ParseVersion(synthPM5Version)
	if info.Generation != GenPM5 {
		t.Errorf("Generation = %q, want %q", info.Generation, GenPM5)
	}
	if info.Chip != "AT32F435ZMT7" {
		t.Errorf("Chip = %q", info.Chip)
	}
	if !info.Bands.UHF {
		t.Errorf("UHF should be detected from the explicit image line")
	}
	// A PM5 detection must carry the provisional caveat.
	if !hasNoteContaining(info.Notes, "provisional") {
		t.Errorf("expected a provisional PM5 note, got %v", info.Notes)
	}
}

func TestParseVersion_UnknownChip(t *testing.T) {
	info := ParseVersion("--= uC: SOMEFUTURECHIP99\n")
	if info.Generation != GenUnknown {
		t.Errorf("Generation = %q, want unknown", info.Generation)
	}
	if !hasNoteContaining(info.Notes, "unrecognised chip") {
		t.Errorf("expected unrecognised-chip note, got %v", info.Notes)
	}
}

func TestParseVersion_Garbage(t *testing.T) {
	info := ParseVersion("not a banner at all")
	if info.Generation != GenUnknown {
		t.Errorf("Generation = %q, want unknown", info.Generation)
	}
	if info.Bands.LF || info.Bands.HF || info.Bands.UHF {
		t.Errorf("no bands should be detected: %+v", info.Bands)
	}
	if !hasNoteContaining(info.Notes, "no FPGA band images") {
		t.Errorf("expected no-bands note, got %v", info.Notes)
	}
}

func TestParseVersion_PM5NoUHFImage(t *testing.T) {
	// PM5 silicon but no UHF image line → UHF must stay false AND a note
	// must warn against assuming UHF.
	banner := "[ Proxmark5 ]\n LF image built\n HF image built\n --= uC: AT32F435\n"
	info := ParseVersion(banner)
	if info.Generation != GenPM5 {
		t.Fatalf("Generation = %q, want PM5", info.Generation)
	}
	if info.Bands.UHF {
		t.Error("UHF must not be inferred without an explicit image line")
	}
	if !hasNoteContaining(info.Notes, "UHF band not confirmed") {
		t.Errorf("expected UHF-not-confirmed note, got %v", info.Notes)
	}
}

func TestLooksOffline(t *testing.T) {
	for _, s := range []string{
		"Proxmark3 Not Found",
		"offline mode",
		"Unable to open port /dev/ttyACM0",
	} {
		if !LooksOffline(s) {
			t.Errorf("LooksOffline(%q) = false, want true", s)
		}
	}
	if LooksOffline("Proxmark3 RFID instrument\n hw status ok") {
		t.Error("LooksOffline false positive on healthy banner")
	}
}

func TestParseStatus(t *testing.T) {
	online := ParseStatus("Memory\n  flash... OK\n")
	if !online.Online {
		t.Error("expected online")
	}
	off := ParseStatus("Proxmark3 Not Found")
	if off.Online {
		t.Error("expected offline")
	}
	if !hasNoteContaining(off.Notes, "no reachable Proxmark") {
		t.Errorf("expected offline note, got %v", off.Notes)
	}
	empty := ParseStatus("   ")
	if empty.Online {
		t.Error("empty output must not be online")
	}
}

func hasNoteContaining(notes []string, sub string) bool {
	for _, n := range notes {
		if strings.Contains(n, sub) {
			return true
		}
	}
	return false
}
