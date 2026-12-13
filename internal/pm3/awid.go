// awid.go — parse the Iceman client's `lf awid reader` report into a
// structured AWID credential summary.
//
// # Honesty posture
//
// Only well-known Iceman line shapes are extracted; anything else stays in
// the verbatim report. Found is true only when an AWID credential line
// (format length plus facility code and card number) was reported and the
// client did not say no tag was found. The patterns come from the stable
// Proxmark3 Iceman output and have not been validated against a live
// Proxmark5. Read-only: no clone, write, or emulate.
package pm3

import (
	"regexp"
	"strconv"
	"strings"
)

// AWIDInfo is the structured view of an `lf awid reader` report.
type AWIDInfo struct {
	Online bool `json:"online"`
	// Found is true only when an AWID credential was reported and the tag was seen.
	Found bool `json:"found"`
	// Format is the AWID format length in bits (e.g. 26, 34, 50), when reported.
	Format int `json:"format,omitempty"`
	// FacilityCode / CardNumber are set only when the client printed them.
	FacilityCode *int `json:"facility_code,omitempty"`
	CardNumber   *int `json:"card_number,omitempty"`
	// Raw is the raw AWID blob as upper-case hex, when reported.
	Raw string `json:"raw,omitempty"`
	// Notes carries parser caveats.
	Notes []string `json:"notes,omitempty"`
	// Report is the verbatim client output.
	Report string `json:"report"`
}

var (
	reAWIDLine = regexp.MustCompile(`(?i)\bAWID\b[^\n]*?\blen\s*[: ]\s*(\d+)`)
	reAWIDFC   = regexp.MustCompile(`(?i)\bFC:\s*(0x[0-9A-F]+|\d+)`)
	reAWIDCN   = regexp.MustCompile(`(?i)\b(?:CN|Card):\s*(0x[0-9A-F]+|\d+)`)
	reAWIDRaw  = regexp.MustCompile(`(?i)\bRaw:\s*([0-9A-F]{8,})`)
	reAWIDFail = regexp.MustCompile(`(?i)no tag found|timeout|no data|not found`)
)

// ParseAWID structures `lf awid reader` output. It is total: any input
// yields a result with Report set.
func ParseAWID(raw string) AWIDInfo {
	clean := reANSI.ReplaceAllString(raw, "")
	res := AWIDInfo{Online: !LooksOffline(clean), Report: raw}

	if m := reAWIDLine.FindStringSubmatch(clean); m != nil {
		if n, err := strconv.Atoi(m[1]); err == nil {
			res.Format = n
		}
		if m := reAWIDFC.FindStringSubmatch(clean); m != nil {
			if n, ok := hidNum(m[1]); ok {
				res.FacilityCode = &n
			}
		}
		if m := reAWIDCN.FindStringSubmatch(clean); m != nil {
			if n, ok := hidNum(m[1]); ok {
				res.CardNumber = &n
			}
		}
		if m := reAWIDRaw.FindStringSubmatch(clean); m != nil {
			res.Raw = strings.ToUpper(m[1])
		}
	}

	res.Found = res.Format > 0 && !reAWIDFail.MatchString(clean)
	switch {
	case !res.Online:
		res.Found = false
		res.Notes = append(res.Notes, "client reports no reachable Proxmark — the report reflects the client only; check the USB/usbipd binding and that client and device firmware versions match")
	case strings.TrimSpace(clean) == "":
		res.Notes = append(res.Notes, "empty report — the command produced no output")
	case !res.Found:
		res.Notes = append(res.Notes, "no AWID credential read — nothing in range, or a non-AWID LF type; try pm3_lf_search")
	}
	return res
}
