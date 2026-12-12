// infomfu.go — parse the Iceman client's `hf mfu info` report into a
// structured MIFARE Ultralight / NTAG summary.
//
// # Honesty posture
//
// Only well-known Iceman line shapes are extracted; anything else stays in
// the verbatim report. Found is true only when a UID line was reported and
// the client did not say the tag select failed. The patterns come from the
// stable Proxmark3 Iceman output and have not been validated against a live
// Proxmark5.
package pm3

import (
	"regexp"
	"strings"
)

// MifareUltralightInfo is the structured view of an `hf mfu info` report.
type MifareUltralightInfo struct {
	Online bool `json:"online"`
	// Found is true only when a UID was reported and the select succeeded.
	Found bool `json:"found"`
	// Type is the client's tag-type line (e.g. "NTAG 215 504bytes").
	Type string `json:"type,omitempty"`
	UID  string `json:"uid,omitempty"`
	// Manufacturer is the text after "UID[0]: xx," (e.g. "NXP Semiconductors Germany").
	Manufacturer string `json:"manufacturer,omitempty"`
	// Lock is the lock-bytes line value, if given.
	Lock  string   `json:"lock,omitempty"`
	Notes []string `json:"notes,omitempty"`
	// Report is the verbatim client output.
	Report string `json:"report"`
}

var (
	reMFUType = regexp.MustCompile(`(?im)^\W*TYPE\s*:\s*(.+?)\s*$`)
	reMFUUID  = regexp.MustCompile(`(?im)^\W*UID\s*:\s*((?:[0-9A-Fa-f]{2}\s?)+)`)
	reMFUMfr  = regexp.MustCompile(`(?im)^\W*UID\[0\]\s*:\s*[0-9A-Fa-f]{2}\s*,\s*(.+?)\s*$`)
	reMFULock = regexp.MustCompile(`(?im)^\W*Lock\s*:\s*(.+?)\s*$`)
	reMFUFail = regexp.MustCompile(`(?i)card select failed|no tag found|tag select failed`)
)

// ParseMifareUltralight structures `hf mfu info` output. It is total: any
// input yields a result with Report set.
func ParseMifareUltralight(raw string) MifareUltralightInfo {
	clean := reANSI.ReplaceAllString(raw, "")
	res := MifareUltralightInfo{Online: !LooksOffline(clean), Report: raw}

	if m := reMFUType.FindStringSubmatch(clean); m != nil {
		res.Type = strings.TrimSpace(m[1])
	}
	if m := reMFUUID.FindStringSubmatch(clean); m != nil {
		res.UID = normHex(m[1])
	}
	if m := reMFUMfr.FindStringSubmatch(clean); m != nil {
		res.Manufacturer = m[1]
	}
	if m := reMFULock.FindStringSubmatch(clean); m != nil {
		res.Lock = m[1]
	}

	res.Found = res.UID != "" && !reMFUFail.MatchString(clean)
	switch {
	case !res.Online:
		res.Found = false
		res.Notes = append(res.Notes, "client reports no reachable Proxmark — the report reflects the client only; check the USB/usbipd binding and that client and device firmware versions match")
	case strings.TrimSpace(clean) == "":
		res.Notes = append(res.Notes, "empty report — the command produced no output")
	case !res.Found:
		res.Notes = append(res.Notes, "no Ultralight/NTAG tag selected — nothing in range or a different card family; try pm3_hf_search")
	}
	return res
}
