// motorola.go — parse the Iceman client's `lf motorola reader` report into a
// structured Motorola credential summary.
//
// # Honesty posture
//
// Only well-known Iceman line shapes are extracted; anything else stays in
// the verbatim report. Found is true only when an Motorola line carrying a
// card or raw value was reported and the client did not say no tag was
// found. The patterns come from the stable Proxmark3 Iceman output and have
// not been validated against a live Proxmark5. Read-only: no clone, write,
// or emulate.
package pm3

import (
	"regexp"
	"strings"
)

// MotorolaInfo is the structured view of an `lf motorola reader` report.
type MotorolaInfo struct {
	Online bool `json:"online"`
	// Found is true only when an Motorola credential was reported and the tag was seen.
	Found bool `json:"found"`
	// Card is the card value as upper-case hex, when reported.
	Card string `json:"card,omitempty"`
	// Raw is the raw blob as upper-case hex, when reported.
	Raw string `json:"raw,omitempty"`
	// Notes carries parser caveats.
	Notes []string `json:"notes,omitempty"`
	// Report is the verbatim client output.
	Report string `json:"report"`
}

var (
	reMotorolaLine = regexp.MustCompile(`(?i)\bMOTOROLA\b[^\n]*`)
	reMotorolaCard = regexp.MustCompile(`(?i)\bCard[:\s]\s*(?:0x)?([0-9A-F]{4,})`)
	reMotorolaRaw  = regexp.MustCompile(`(?i)\bRaw[:\s]\s*(?:0x)?([0-9A-F]{8,})`)
	reMotorolaFail = regexp.MustCompile(`(?i)no tag found|timeout|no data|not found`)
)

// ParseMotorola structures `lf motorola reader` output. It is total: any input
// yields a result with Report set.
func ParseMotorola(raw string) MotorolaInfo {
	clean := reANSI.ReplaceAllString(raw, "")
	res := MotorolaInfo{Online: !LooksOffline(clean), Report: raw}

	if line := reMotorolaLine.FindString(clean); line != "" {
		if m := reMotorolaCard.FindStringSubmatch(line); m != nil {
			res.Card = strings.ToUpper(m[1])
		}
		if m := reMotorolaRaw.FindStringSubmatch(line); m != nil {
			res.Raw = strings.ToUpper(m[1])
		}
	}

	res.Found = (res.Card != "" || res.Raw != "") && !reMotorolaFail.MatchString(clean)
	switch {
	case !res.Online:
		res.Found = false
		res.Notes = append(res.Notes, "client reports no reachable Proxmark — the report reflects the client only; check the USB/usbipd binding and that client and device firmware versions match")
	case strings.TrimSpace(clean) == "":
		res.Notes = append(res.Notes, "empty report — the command produced no output")
	case !res.Found:
		res.Notes = append(res.Notes, "no Motorola credential read — nothing in range, or a non-Motorola LF type; try pm3_lf_search")
	}
	return res
}
