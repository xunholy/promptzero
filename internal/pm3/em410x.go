// em410x.go — parse the Iceman client's `lf em 410x reader` report into a
// structured EM410x credential summary.
//
// # Honesty posture
//
// Only well-known Iceman line shapes are extracted; anything else stays in
// the verbatim report. Found is true only when an ID was reported and the
// client did not say no tag was found. The patterns come from the stable
// Proxmark3 Iceman output and have not been validated against a live
// Proxmark5. Read-only: no clone, write, or emulate.
package pm3

import (
	"regexp"
	"strconv"
	"strings"
)

// EM410xInfo is the structured view of an `lf em 410x reader` report.
type EM410xInfo struct {
	Online bool `json:"online"`
	// Found is true only when an ID was reported and the tag was seen.
	Found bool `json:"found"`
	// ID is the EM410x ID as upper-case hex (5 bytes, or 13 for XL).
	ID string `json:"id,omitempty"`
	// XL is true when the client labelled the tag EM 410x XL.
	XL bool `json:"xl,omitempty"`
	// RF is the RF clock divisor (e.g. 64 for RF/64), when reported.
	RF int `json:"rf,omitempty"`
	// Notes carries parser caveats.
	Notes []string `json:"notes,omitempty"`
	// Report is the verbatim client output.
	Report string `json:"report"`
}

var (
	reEMID   = regexp.MustCompile(`(?i)EM\s*410x(\s+XL)?\s+ID\s+([0-9A-F]{10,13})\b`)
	reEMRF   = regexp.MustCompile(`(?i)\(\s*RF/(\d+)\s*\)`)
	reEMFail = regexp.MustCompile(`(?i)no tag found|timeout|no data|not found`)
)

// ParseEM410x structures `lf em 410x reader` output. It is total: any input
// yields a result with Report set.
func ParseEM410x(raw string) EM410xInfo {
	clean := reANSI.ReplaceAllString(raw, "")
	res := EM410xInfo{Online: !LooksOffline(clean), Report: raw}

	if m := reEMID.FindStringSubmatch(clean); m != nil {
		res.ID = strings.ToUpper(m[2])
		res.XL = strings.TrimSpace(m[1]) != ""
	}
	if m := reEMRF.FindStringSubmatch(clean); m != nil {
		if n, err := strconv.Atoi(m[1]); err == nil {
			res.RF = n
		}
	}

	res.Found = res.ID != "" && !reEMFail.MatchString(clean)
	switch {
	case !res.Online:
		res.Found = false
		res.Notes = append(res.Notes, "client reports no reachable Proxmark — the report reflects the client only; check the USB/usbipd binding and that client and device firmware versions match")
	case strings.TrimSpace(clean) == "":
		res.Notes = append(res.Notes, "empty report — the command produced no output")
	case !res.Found:
		res.Notes = append(res.Notes, "no EM410x ID read — nothing in range, or a non-EM LF type; try pm3_lf_search")
	}
	return res
}
