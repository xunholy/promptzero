// infolegic.go — parse the Iceman client's `hf legic info` report into a
// structured LEGIC Prime summary.
//
// # Honesty posture
//
// Only well-known Iceman line shapes (MCD / MSN / MCC) are extracted;
// anything else stays in the verbatim report. Found is true only when a
// MSN was reported and the client did not say no tag was found. The
// patterns come from the stable Proxmark3 Iceman output and have not been
// validated against a live Proxmark5. Read-only: no dump, write or
// emulation.
package pm3

import (
	"regexp"
	"strings"
)

// LegicInfo is the structured view of an `hf legic info` report.
type LegicInfo struct {
	Online bool `json:"online"`
	// Found is true only when an MSN was reported and the card was seen.
	Found bool `json:"found"`
	// MCD is the manufacturer code byte as upper-case hex, if reported.
	MCD string `json:"mcd,omitempty"`
	// MSN is the manufacturer serial number as space-separated upper-case hex.
	MSN string `json:"msn,omitempty"`
	// MCC is the manufacturer CRC byte as upper-case hex, if reported.
	MCC string `json:"mcc,omitempty"`
	// Notes carries parser caveats.
	Notes []string `json:"notes,omitempty"`
	// Report is the verbatim client output.
	Report string `json:"report"`
}

var (
	reLegicMCD  = regexp.MustCompile(`(?im)\bMCD\W+([0-9A-Fa-f]{2})\b`)
	reLegicMSN  = regexp.MustCompile(`(?im)\bMSN\W+((?:[0-9A-Fa-f]{2}\s){2}[0-9A-Fa-f]{2})\b`)
	reLegicMCC  = regexp.MustCompile(`(?im)\bMCC\W+([0-9A-Fa-f]{2})\b`)
	reLegicFail = regexp.MustCompile(`(?i)no tag found|timeout|card select failed|not found|can'?t select|read failed`)
)

// ParseLegic structures `hf legic info` output. It is total: any input
// yields a result with Report set.
func ParseLegic(raw string) LegicInfo {
	clean := reANSI.ReplaceAllString(raw, "")
	res := LegicInfo{Online: !LooksOffline(clean), Report: raw}

	if m := reLegicMCD.FindStringSubmatch(clean); m != nil {
		res.MCD = strings.ToUpper(m[1])
	}
	if m := reLegicMSN.FindStringSubmatch(clean); m != nil {
		res.MSN = strings.ToUpper(normHex(m[1]))
	}
	if m := reLegicMCC.FindStringSubmatch(clean); m != nil {
		res.MCC = strings.ToUpper(m[1])
	}

	res.Found = res.MSN != "" && !reLegicFail.MatchString(clean)
	switch {
	case !res.Online:
		res.Found = false
		res.Notes = append(res.Notes, "client reports no reachable Proxmark — the report reflects the client only; check the USB/usbipd binding and that client and device firmware versions match")
	case strings.TrimSpace(clean) == "":
		res.Notes = append(res.Notes, "empty report — the command produced no output")
	case !res.Found:
		res.Notes = append(res.Notes, "no LEGIC card read — nothing in range, or a non-LEGIC type; try pm3_hf_search")
	}
	return res
}
