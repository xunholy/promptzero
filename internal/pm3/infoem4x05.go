// infoem4x05.go — parse the Iceman client's `lf em 4x05_info` report into
// a structured EM4x05/EM4x69 chip summary.
//
// # Honesty posture
//
// Only the well-known chip type, capacitor type and serial lines are
// extracted; anything else stays in the verbatim report. Found is true only
// when a chip type or serial was reported and the client did not say the
// chip failed to answer. The patterns come from the stable Proxmark3 Iceman
// output and have not been validated against a live Proxmark5. Read-only:
// no write, wipe, password attack or emulation.
package pm3

import (
	"regexp"
	"strings"
)

// EM4x05Info is the structured view of an `lf em 4x05_info` report.
type EM4x05Info struct {
	Online bool `json:"online"`
	// Found is true only when the chip answered with a type or serial.
	Found bool `json:"found"`
	// ChipType is the reported chip type (e.g. "EM4305"), if any.
	ChipType string `json:"chip_type,omitempty"`
	// CapType is the reported tuning capacitor (e.g. "330pF"), if any.
	CapType string `json:"cap_type,omitempty"`
	// Serial is the chip serial number as upper-case hex, if reported.
	Serial string `json:"serial,omitempty"`
	// Notes carries parser caveats.
	Notes []string `json:"notes,omitempty"`
	// Report is the verbatim client output.
	Report string `json:"report"`
}

var (
	reEM4ChipType = regexp.MustCompile(`(?im)chip\s*type\W+(?:\d+\s*\|\s*)?(EM\s?4[0-9A-Za-z]+)`)
	reEM4CapType  = regexp.MustCompile(`(?im)cap\s*type\W+(?:\d+\s*\|\s*)?(\d+\s?[pnu]?F)`)
	reEM4Serial   = regexp.MustCompile(`(?im)serial\s*(?:#|no\.?|number)?\W+([0-9A-Fa-f]{8})\b`)
	reEM4Fail     = regexp.MustCompile(`(?i)no (?:valid )?(?:tag|chip|response)|timeout|not found|failed`)
)

// ParseEM4x05 structures `lf em 4x05_info` output. It is total: any input
// yields a result with Report set.
func ParseEM4x05(raw string) EM4x05Info {
	clean := reANSI.ReplaceAllString(raw, "")
	res := EM4x05Info{Online: !LooksOffline(clean), Report: raw}

	if m := reEM4ChipType.FindStringSubmatch(clean); m != nil {
		res.ChipType = strings.ToUpper(strings.ReplaceAll(m[1], " ", ""))
	}
	if m := reEM4CapType.FindStringSubmatch(clean); m != nil {
		res.CapType = strings.ReplaceAll(m[1], " ", "")
	}
	if m := reEM4Serial.FindStringSubmatch(clean); m != nil {
		res.Serial = strings.ToUpper(m[1])
	}

	res.Found = (res.ChipType != "" || res.Serial != "") && !reEM4Fail.MatchString(clean)
	switch {
	case !res.Online:
		res.Found = false
		res.Notes = append(res.Notes, "client reports no reachable Proxmark — the report reflects the client only; check the USB/usbipd binding and that client and device firmware versions match")
	case strings.TrimSpace(clean) == "":
		res.Notes = append(res.Notes, "empty report — the command produced no output")
	case !res.Found:
		res.Notes = append(res.Notes, "no EM4x05/EM4x69 chip answered — nothing in range, or a different LF type; try pm3_lf_search")
	}
	return res
}
