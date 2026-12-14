// securakey.go — parse the Iceman client's `lf securakey reader` report into a
// structured Securakey credential summary.
//
// # Honesty posture
//
// Only well-known Iceman line shapes are extracted; anything else stays in
// the verbatim report. Found is true only when a Securakey credential line
// (facility code and card number) was reported and the client did not say no
// tag was found. The patterns come from the stable Proxmark3 Iceman output
// and have not been validated against a live Proxmark5. Read-only: no clone,
// write, or emulate.
package pm3

import (
	"regexp"
	"strings"
)

// SecurakeyInfo is the structured view of an `lf securakey reader` report.
type SecurakeyInfo struct {
	Online bool `json:"online"`
	// Found is true only when a Securakey credential was reported and the tag was seen.
	Found bool `json:"found"`
	// FacilityCode / CardNumber are set only when the client printed them.
	FacilityCode *int `json:"facility_code,omitempty"`
	CardNumber   *int `json:"card_number,omitempty"`
	// Raw is the raw Securakey blob as upper-case hex, when reported.
	Raw string `json:"raw,omitempty"`
	// Notes carries parser caveats.
	Notes []string `json:"notes,omitempty"`
	// Report is the verbatim client output.
	Report string `json:"report"`
}

var (
	reSecurakeyLine = regexp.MustCompile(`(?i)\bSecura-?Key\b[^\n]*`)
	reSecurakeyFC   = regexp.MustCompile(`(?i)\bFC:\s*(0x[0-9A-F]+|\d+)`)
	reSecurakeyCN   = regexp.MustCompile(`(?i)\b(?:CN|Card):\s*(0x[0-9A-F]+|\d+)`)
	reSecurakeyRaw  = regexp.MustCompile(`(?i)\bRaw:\s*([0-9A-F]{8,})`)
	reSecurakeyFail = regexp.MustCompile(`(?i)no tag found|timeout|no data|not found`)
)

// ParseSecurakey structures `lf securakey reader` output. It is total: any input
// yields a result with Report set.
func ParseSecurakey(raw string) SecurakeyInfo {
	clean := reANSI.ReplaceAllString(raw, "")
	res := SecurakeyInfo{Online: !LooksOffline(clean), Report: raw}

	if line := reSecurakeyLine.FindString(clean); line != "" {
		if m := reSecurakeyFC.FindStringSubmatch(line); m != nil {
			if n, ok := hidNum(m[1]); ok {
				res.FacilityCode = &n
			}
		}
		if m := reSecurakeyCN.FindStringSubmatch(line); m != nil {
			if n, ok := hidNum(m[1]); ok {
				res.CardNumber = &n
			}
		}
		if m := reSecurakeyRaw.FindStringSubmatch(clean); m != nil {
			res.Raw = strings.ToUpper(m[1])
		}
	}

	res.Found = res.FacilityCode != nil && res.CardNumber != nil && !reSecurakeyFail.MatchString(clean)
	switch {
	case !res.Online:
		res.Found = false
		res.Notes = append(res.Notes, "client reports no reachable Proxmark — the report reflects the client only; check the USB/usbipd binding and that client and device firmware versions match")
	case strings.TrimSpace(clean) == "":
		res.Notes = append(res.Notes, "empty report — the command produced no output")
	case !res.Found:
		res.Notes = append(res.Notes, "no Securakey credential read — nothing in range, or a non-Securakey LF type; try pm3_lf_search")
	}
	return res
}
