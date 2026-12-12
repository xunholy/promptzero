// info14b.go — parse the Iceman client's `hf 14b info` report into a
// structured ISO14443-B card summary.
//
// # Honesty posture
//
// Only well-known Iceman line shapes are extracted; anything else stays in
// the verbatim report. Found is true only when a UID line was reported and
// the client did not say no tag was found. The patterns come from the
// stable Proxmark3 Iceman output and have not been validated against a live
// Proxmark5.
package pm3

import (
	"regexp"
	"strings"
)

// ISO14443BInfo is the structured view of an `hf 14b info` report.
type ISO14443BInfo struct {
	Online bool `json:"online"`
	// Found is true only when a UID was reported and the card was seen.
	Found bool   `json:"found"`
	UID   string `json:"uid,omitempty"`
	// ATQB is the answer-to-request-B hex line, if reported.
	ATQB string `json:"atqb,omitempty"`
	// Notes carries parser caveats.
	Notes []string `json:"notes,omitempty"`
	// Report is the verbatim client output.
	Report string `json:"report"`
}

var (
	re14bUID  = regexp.MustCompile(`(?im)^\W*UID\W*[:.]+\s*((?:[0-9A-Fa-f]{2}\s?){4,})`)
	re14bATQB = regexp.MustCompile(`(?im)^\W*ATQB\W*[:.]+\s*((?:[0-9A-Fa-f]{2}\s?){4,})`)
	re14bFail = regexp.MustCompile(`(?i)no tag found|timeout|card select failed|not found`)
)

// ParseISO14443B structures `hf 14b info` output. It is total: any input
// yields a result with Report set.
func ParseISO14443B(raw string) ISO14443BInfo {
	clean := reANSI.ReplaceAllString(raw, "")
	res := ISO14443BInfo{Online: !LooksOffline(clean), Report: raw}

	if m := re14bUID.FindStringSubmatch(clean); m != nil {
		res.UID = normHex(m[1])
	}
	if m := re14bATQB.FindStringSubmatch(clean); m != nil {
		res.ATQB = normHex(m[1])
	}

	res.Found = res.UID != "" && !re14bFail.MatchString(clean)
	switch {
	case !res.Online:
		res.Found = false
		res.Notes = append(res.Notes, "client reports no reachable Proxmark — the report reflects the client only; check the USB/usbipd binding and that client and device firmware versions match")
	case strings.TrimSpace(clean) == "":
		res.Notes = append(res.Notes, "empty report — the command produced no output")
	case !res.Found:
		res.Notes = append(res.Notes, "no ISO14443-B card read — nothing in range, or a non-14B type; try pm3_hf_search")
	}
	return res
}
