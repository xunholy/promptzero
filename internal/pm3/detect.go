// detect.go — parse the Iceman client's `hw version` / `hw status` output
// into a structured device identity: generation (Proxmark3 vs Proxmark5),
// chip, client/firmware versions, and the RF bands the loaded FPGA images
// expose (LF / HF / UHF).
//
// # Honesty posture
//
// The `hw version` banner format is stable for the Proxmark3 RDV4/Easy on
// the Iceman firmware and is parsed robustly here. The Proxmark5 banner —
// new chip (AT32F435), a possible UHF FPGA image — is, as of this writing,
// shipping on BETA firmware whose exact banner text has NOT been verified
// against a live device in this codebase. So this parser never asserts a
// confidently-wrong identity: a field it cannot read is left zero and a
// [DeviceInfo.Note] is attached, and generation falls back to
// [GenUnknown] (with the raw hardware line preserved) rather than guessing.
// The PM5 heuristics below are marked provisional and MUST be validated
// against real `hw version` output the first time a Proxmark5 is on the bus.
package pm3

import (
	"regexp"
	"strings"
)

// Generation is the Proxmark hardware generation inferred from the client
// banner. GenUnknown is a first-class, honest outcome — never force a
// guess when the chip/hardware line is unrecognised.
type Generation string

const (
	GenUnknown Generation = "unknown"
	GenPM3     Generation = "proxmark3"
	GenPM5     Generation = "proxmark5"
)

// Bands records which RF bands the attached device's loaded FPGA images
// expose. LF (125/134 kHz) and HF (13.56 MHz) are the classic Proxmark
// bands; UHF (860–960 MHz) is new on the Proxmark5 and is only reported
// true when an explicit UHF signal is present in the banner — never
// inferred from generation alone.
type Bands struct {
	LF  bool `json:"lf"`
	HF  bool `json:"hf"`
	UHF bool `json:"uhf"`
}

// DeviceInfo is the structured identity parsed from `hw version`.
type DeviceInfo struct {
	Generation      Generation `json:"generation"`
	Chip            string     `json:"chip,omitempty"`
	ClientVersion   string     `json:"client_version,omitempty"`
	FirmwareVersion string     `json:"firmware_version,omitempty"`
	BootromVersion  string     `json:"bootrom_version,omitempty"`
	Bands           Bands      `json:"bands"`
	// Notes carries caveats for the operator/LLM: an unrecognised chip,
	// a provisional PM5 inference, a band that could not be confirmed.
	Notes []string `json:"notes,omitempty"`
	// Raw is the verbatim client output, always preserved so nothing the
	// parser could not structure is lost.
	Raw string `json:"raw"`
}

var (
	reClient  = regexp.MustCompile(`(?i)client:\s*(.+)`)
	reOS      = regexp.MustCompile(`(?i)\bos:\s*(.+)`)
	reBootrom = regexp.MustCompile(`(?i)bootrom:\s*(.+)`)
	// uC line, e.g.  "--= uC: AT91SAM7S512 Rev B" or "uC: AT32F435xx".
	reChip = regexp.MustCompile(`(?i)uC:\s*([A-Za-z0-9]+)`)
)

// ParseVersion structures `hw version` output. It is total — any input
// yields a DeviceInfo (with Raw set and Notes explaining gaps) and never
// panics or errors, so a malformed/beta banner degrades gracefully.
func ParseVersion(raw string) DeviceInfo {
	info := DeviceInfo{Generation: GenUnknown, Raw: raw}
	lower := strings.ToLower(raw)

	if m := reClient.FindStringSubmatch(raw); m != nil {
		info.ClientVersion = cleanVersion(m[1])
	}
	if m := reOS.FindStringSubmatch(raw); m != nil {
		info.FirmwareVersion = cleanVersion(m[1])
	}
	if m := reBootrom.FindStringSubmatch(raw); m != nil {
		info.BootromVersion = cleanVersion(m[1])
	}
	if m := reChip.FindStringSubmatch(raw); m != nil {
		info.Chip = m[1]
	}

	info.Generation = inferGeneration(lower, info.Chip)

	// Bands from loaded FPGA images. The Iceman banner prints one line
	// per image, e.g. "LF image built for 2s30vq100" / "HF image built…".
	info.Bands.LF = strings.Contains(lower, "lf image")
	info.Bands.HF = strings.Contains(lower, "hf image")
	// UHF is only ever asserted from an explicit token, never implied by
	// a PM5 generation guess.
	info.Bands.UHF = strings.Contains(lower, "uhf")

	info.Notes = versionNotes(info, lower)
	return info
}

// inferGeneration maps the chip/hardware strings to a generation. Known
// Proxmark3 silicon is the Atmel AT91SAM7S family; the Proxmark5 moved to
// the Artery AT32F435. Explicit "proxmark5"/"pm5"/"rdv4" tokens are also
// honoured. Anything unrecognised stays GenUnknown.
func inferGeneration(lower, chip string) Generation {
	chipLower := strings.ToLower(chip)

	switch {
	case strings.Contains(chipLower, "at32f4"): // PM5 silicon (provisional)
		return GenPM5
	case strings.Contains(chipLower, "sam7s"): // classic PM3 silicon
		return GenPM3
	}
	switch {
	case strings.Contains(lower, "proxmark5"), strings.Contains(lower, "proxmark 5"):
		return GenPM5
	case strings.Contains(lower, "rdv4"), strings.Contains(lower, "proxmark3"), strings.Contains(lower, "proxmark 3"):
		return GenPM3
	}
	return GenUnknown
}

// versionNotes attaches operator-facing caveats.
func versionNotes(info DeviceInfo, lower string) []string {
	var notes []string

	switch info.Generation {
	case GenUnknown:
		if info.Chip != "" {
			notes = append(notes, "unrecognised chip "+info.Chip+"; generation could not be confirmed from the banner")
		} else {
			notes = append(notes, "could not read a chip/hardware line; generation unknown — verify the client is talking to the device")
		}
	case GenPM5:
		notes = append(notes, "Proxmark5 detection is provisional — the PM5 ships on beta firmware and its banner format has not been validated against a live device here; confirm fields against the real `hw version`")
		if !info.Bands.UHF {
			notes = append(notes, "UHF band not confirmed from the banner; a PM5 may still lack a loaded UHF FPGA image — do not assume UHF is available")
		}
	}

	if !info.Bands.LF && !info.Bands.HF && !info.Bands.UHF {
		notes = append(notes, "no FPGA band images detected in the banner; the device may be offline or the output truncated")
	}
	if strings.Contains(lower, "offline") || LooksOffline(info.Raw) {
		notes = append(notes, "client reports the device offline — identity fields reflect the client only, not the hardware")
	}
	return notes
}

// versionNoise are the markers the Iceman banner appends after the
// version token on the same line (e.g. "… compiled with GCC …").
var versionNoise = []string{" compiled", " OS:", " ARCH:"}

// cleanVersion trims a version value and drops trailing compiler/metadata
// noise that the Iceman banner appends after the version token.
func cleanVersion(s string) string {
	s = strings.TrimSpace(s)
	for _, marker := range versionNoise {
		if i := strings.Index(s, marker); i > 0 {
			s = s[:i]
		}
	}
	// Also collapse anything after a double space (defensive for other
	// banner variants).
	if i := strings.Index(s, "  "); i > 0 {
		s = s[:i]
	}
	return strings.TrimSpace(s)
}

// offlineMarkers are substrings the Iceman client prints when no device
// is attached or the session is offline.
var offlineMarkers = []string{
	"proxmark3 not found",
	"no active device",
	"device offline",
	"offline mode",
	"failed to open",
	"unable to open port",
}

// LooksOffline reports whether client output indicates no reachable
// device. It is deliberately conservative — a false "online" is safer
// than a false "offline" because the real command's own output will
// still reveal a failure.
func LooksOffline(out string) bool {
	lower := strings.ToLower(out)
	for _, m := range offlineMarkers {
		if strings.Contains(lower, m) {
			return true
		}
	}
	return false
}

// StatusResult is the light structuring of `hw status` output. The status
// banner is a loose key/value dump that varies by firmware; rather than
// over-parse a beta format, this preserves the raw text and flags only the
// robustly-detectable "offline" condition.
type StatusResult struct {
	Online bool     `json:"online"`
	Notes  []string `json:"notes,omitempty"`
	Raw    string   `json:"raw"`
}

// ParseStatus structures `hw status` output.
func ParseStatus(raw string) StatusResult {
	res := StatusResult{Online: !LooksOffline(raw), Raw: raw}
	if !res.Online {
		res.Notes = append(res.Notes, "client reports no reachable Proxmark — check USB/usbipd binding and that the client version matches the device firmware")
	}
	if strings.TrimSpace(raw) == "" {
		res.Online = false
		res.Notes = append(res.Notes, "empty client output — the command produced nothing")
	}
	return res
}
