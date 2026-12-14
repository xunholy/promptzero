// pac.go — parse the Iceman client's `lf pac reader` report into a
// structured PAC credential summary.
//
// # Honesty posture
//
// Only well-known Iceman line shapes are extracted; anything else stays in
// the verbatim report. Found is true only when a PAC/Stanley credential line
// carrying a card ID was reported and the client did not say no tag was
// found. The patterns come from the stable Proxmark3 Iceman output and have
// not been validated against a live Proxmark5. Read-only: no clone, write,
// or emulate.
package pm3

import (
	"regexp"
	"strings"
)

// PACInfo is the structured view of an `lf pac reader` report.
type PACInfo struct {
	Online bool `json:"online"`
	// Found is true only when a PAC credential was reported and the tag was seen.
	Found bool `json:"found"`
	// CardID is the card ID string (PAC/Stanley IDs are ASCII), set only when the client printed it.
	CardID string `json:"card_id,omitempty"`
	// Raw is the raw PAC blob as upper-case hex, when reported.
	Raw string `json:"raw,omitempty"`
	// Notes carries parser caveats.
	Notes []string `json:"notes,omitempty"`
	// Report is the verbatim client output.
	Report string `json:"report"`
}

var (
	rePACLine = regexp.MustCompile(`(?i)\bPAC(?:/Stanley)?\b[^\n]*`)
	rePACCN   = regexp.MustCompile(`(?i)\bCard(?:\s*(?:ID|number|no\.?))?[:\s]\s*([0-9A-Z]+)`)
	rePACRaw  = regexp.MustCompile(`(?i)\bRaw:\s*([0-9A-F]{8,})`)
	rePACFail = regexp.MustCompile(`(?i)no tag found|timeout|no data|not found`)
)

// ParsePAC structures `lf pac reader` output. It is total: any input
// yields a result with Report set.
func ParsePAC(raw string) PACInfo {
	clean := reANSI.ReplaceAllString(raw, "")
	res := PACInfo{Online: !LooksOffline(clean), Report: raw}

	if line := rePACLine.FindString(clean); line != "" {
		if m := rePACCN.FindStringSubmatch(line); m != nil {
			res.CardID = strings.ToUpper(m[1])
		}
		if m := rePACRaw.FindStringSubmatch(clean); m != nil {
			res.Raw = strings.ToUpper(m[1])
		}
	}

	res.Found = res.CardID != "" && !rePACFail.MatchString(clean)
	switch {
	case !res.Online:
		res.Found = false
		res.Notes = append(res.Notes, "client reports no reachable Proxmark — the report reflects the client only; check the USB/usbipd binding and that client and device firmware versions match")
	case strings.TrimSpace(clean) == "":
		res.Notes = append(res.Notes, "empty report — the command produced no output")
	case !res.Found:
		res.Notes = append(res.Notes, "no PAC/Stanley credential read — nothing in range, or a non-PAC LF type; try pm3_lf_search")
	}
	return res
}
