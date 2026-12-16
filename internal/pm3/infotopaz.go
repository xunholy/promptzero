// infotopaz.go — parse the Iceman client's `hf topaz reader` report into a
// structured Topaz (NFC Forum Type 1) summary.
//
// # Honesty posture
//
// Only well-known Iceman line shapes (UID / ATQA / HR0-HR1) are extracted;
// anything else stays in the verbatim report. Found is true only when a UID
// was reported and the client did not say no tag was found. The patterns
// come from the stable Proxmark3 Iceman output and have not been validated
// against a live Proxmark5. Read-only: no dump, write or emulation.
package pm3

import (
	"regexp"
	"strings"
)

// TopazInfo is the structured view of an `hf topaz reader` report.
type TopazInfo struct {
	Online bool `json:"online"`
	// Found is true only when a UID was reported and the card was seen.
	Found bool `json:"found"`
	// UID is the tag UID as space-separated upper-case hex.
	UID string `json:"uid,omitempty"`
	// ATQA is the answer-to-request bytes as upper-case hex, if reported.
	ATQA string `json:"atqa,omitempty"`
	// HR is the header ROM bytes (HR0 HR1) as upper-case hex, if reported.
	HR string `json:"hr,omitempty"`
	// Notes carries parser caveats.
	Notes []string `json:"notes,omitempty"`
	// Report is the verbatim client output.
	Report string `json:"report"`
}

var (
	reTopazUID  = regexp.MustCompile(`(?im)^\W*UID\W+((?:[0-9A-Fa-f]{2}\s?){4,7})`)
	reTopazATQA = regexp.MustCompile(`(?im)\bATQA\W+((?:[0-9A-Fa-f]{2}\s?){2})`)
	reTopazHR   = regexp.MustCompile(`(?im)\bHR0?1?\W+((?:[0-9A-Fa-f]{2}\s?){2})`)
	reTopazFail = regexp.MustCompile(`(?i)no tag found|timeout|card select failed|not found|can'?t select|read failed`)
)

// ParseTopaz structures `hf topaz reader` output. It is total: any input
// yields a result with Report set.
func ParseTopaz(raw string) TopazInfo {
	clean := reANSI.ReplaceAllString(raw, "")
	res := TopazInfo{Online: !LooksOffline(clean), Report: raw}

	if m := reTopazUID.FindStringSubmatch(clean); m != nil {
		res.UID = normHex(m[1])
	}
	if m := reTopazATQA.FindStringSubmatch(clean); m != nil {
		res.ATQA = normHex(m[1])
	}
	if m := reTopazHR.FindStringSubmatch(clean); m != nil {
		res.HR = normHex(m[1])
	}

	res.Found = res.UID != "" && !reTopazFail.MatchString(clean)
	switch {
	case !res.Online:
		res.Found = false
		res.Notes = append(res.Notes, "client reports no reachable Proxmark — the report reflects the client only; check the USB/usbipd binding and that client and device firmware versions match")
	case strings.TrimSpace(clean) == "":
		res.Notes = append(res.Notes, "empty report — the command produced no output")
	case !res.Found:
		res.Notes = append(res.Notes, "no Topaz tag read — nothing in range, or a non-Topaz type; try pm3_hf_search")
	}
	return res
}
