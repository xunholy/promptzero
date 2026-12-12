// info15.go — parse the Iceman client's `hf 15 info` report into a
// structured ISO15693 (vicinity card) summary.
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

// ISO15693Info is the structured view of an `hf 15 info` report.
type ISO15693Info struct {
	Online bool `json:"online"`
	// Found is true only when a UID was reported and the tag was seen.
	Found bool   `json:"found"`
	UID   string `json:"uid,omitempty"`
	// Type is the client's TYPE line (chip family guess).
	Type string `json:"type,omitempty"`
	// Manufacturer is the client's manufacturer/IC-mfg line, if given.
	Manufacturer string   `json:"manufacturer,omitempty"`
	Notes        []string `json:"notes,omitempty"`
	// Report is the verbatim client output.
	Report string `json:"report"`
}

var (
	re15UID  = regexp.MustCompile(`(?im)^\W*UID\W*\.*\s*((?:[0-9A-Fa-f]{2}\s?){8})`)
	re15Type = regexp.MustCompile(`(?im)^\W*TYPE\W*\.*\s*(.+?)\s*$`)
	re15Mfr  = regexp.MustCompile(`(?im)^\W*(?:MFG|Manufacturer)\W*\.*\s*(.+?)\s*$`)
	re15Fail = regexp.MustCompile(`(?i)no tag found|timeout|iso15693 card select failed|card select failed`)
)

// ParseISO15693 structures `hf 15 info` output. It is total: any input
// yields a result with Report set.
func ParseISO15693(raw string) ISO15693Info {
	clean := reANSI.ReplaceAllString(raw, "")
	res := ISO15693Info{Online: !LooksOffline(clean), Report: raw}

	if m := re15UID.FindStringSubmatch(clean); m != nil {
		res.UID = normHex(m[1])
	}
	if m := re15Type.FindStringSubmatch(clean); m != nil {
		res.Type = strings.TrimSpace(m[1])
	}
	if m := re15Mfr.FindStringSubmatch(clean); m != nil {
		res.Manufacturer = strings.TrimSpace(m[1])
	}

	res.Found = res.UID != "" && !re15Fail.MatchString(clean)
	switch {
	case !res.Online:
		res.Found = false
		res.Notes = append(res.Notes, "client reports no reachable Proxmark — the report reflects the client only; check the USB/usbipd binding and that client and device firmware versions match")
	case strings.TrimSpace(clean) == "":
		res.Notes = append(res.Notes, "empty report — the command produced no output")
	case !res.Found:
		res.Notes = append(res.Notes, "no ISO15693 tag read — nothing in range, or a non-15693 type; try pm3_hf_search")
	}
	return res
}
