// infofelica.go — parse the Iceman client's `hf felica info` report into a
// structured FeliCa card summary.
//
// # Honesty posture
//
// Only well-known Iceman line shapes are extracted; anything else stays in
// the verbatim report. Found is true only when an 8-byte IDm was reported
// and the client did not say no tag was found. The patterns come from the
// stable Proxmark3 Iceman output and have not been validated against a live
// Proxmark5. Read-only: no dump, write, or emulate.
package pm3

import (
	"regexp"
	"strings"
)

// FeliCaInfo is the structured view of an `hf felica info` report.
type FeliCaInfo struct {
	Online bool `json:"online"`
	// Found is true only when an IDm was reported and the card was seen.
	Found bool `json:"found"`
	// IDm is the 8-byte manufacture ID as space-separated hex.
	IDm string `json:"idm,omitempty"`
	// PMm is the 8-byte manufacture parameter, if reported.
	PMm string `json:"pmm,omitempty"`
	// Notes carries parser caveats.
	Notes []string `json:"notes,omitempty"`
	// Report is the verbatim client output.
	Report string `json:"report"`
}

var (
	reFeliCaIDm  = regexp.MustCompile(`(?im)^\W*IDm\W*((?:[0-9A-Fa-f]{2}\s?){8})`)
	reFeliCaPMm  = regexp.MustCompile(`(?im)^\W*PMm\W*((?:[0-9A-Fa-f]{2}\s?){8})`)
	reFeliCaFail = regexp.MustCompile(`(?i)no tag found|timeout|card select failed|not found`)
)

// ParseFeliCa structures `hf felica info` output. It is total: any input
// yields a result with Report set.
func ParseFeliCa(raw string) FeliCaInfo {
	clean := reANSI.ReplaceAllString(raw, "")
	res := FeliCaInfo{Online: !LooksOffline(clean), Report: raw}

	if m := reFeliCaIDm.FindStringSubmatch(clean); m != nil {
		res.IDm = normHex(m[1])
	}
	if m := reFeliCaPMm.FindStringSubmatch(clean); m != nil {
		res.PMm = normHex(m[1])
	}

	res.Found = res.IDm != "" && !reFeliCaFail.MatchString(clean)
	switch {
	case !res.Online:
		res.Found = false
		res.Notes = append(res.Notes, "client reports no reachable Proxmark — the report reflects the client only; check the USB/usbipd binding and that client and device firmware versions match")
	case strings.TrimSpace(clean) == "":
		res.Notes = append(res.Notes, "empty report — the command produced no output")
	case !res.Found:
		res.Notes = append(res.Notes, "no FeliCa card read — nothing in range, or a non-FeliCa type; try pm3_hf_search")
	}
	return res
}
