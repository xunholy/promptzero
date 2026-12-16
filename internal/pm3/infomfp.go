// infomfp.go — parse the Iceman client's `hf mfp info` report into a
// structured MIFARE Plus card summary.
//
// # Honesty posture
//
// Only well-known Iceman line shapes are extracted; anything else stays in
// the verbatim report. Found is true only when a UID was reported and the
// client did not say no tag was found. The patterns come from the stable
// Proxmark3 Iceman output and have not been validated against a live
// Proxmark5. Read-only: no authentication, key recovery, dump, or write.
package pm3

import (
	"regexp"
	"strings"
)

// MFPInfo is the structured view of an `hf mfp info` report.
type MFPInfo struct {
	Online bool `json:"online"`
	// Found is true only when a UID was reported and the card was seen.
	Found bool `json:"found"`
	// UID is the card UID as space-separated upper-case hex.
	UID string `json:"uid,omitempty"`
	// Type is the reported MIFARE Plus variant line (e.g. "MIFARE Plus EV1 2K"), if present.
	Type string `json:"type,omitempty"`
	// SecurityLevel is the reported security level (e.g. "SL1", "SL3"), if named.
	SecurityLevel string `json:"security_level,omitempty"`
	// Notes carries parser caveats.
	Notes []string `json:"notes,omitempty"`
	// Report is the verbatim client output.
	Report string `json:"report"`
}

var (
	reMFPUID   = regexp.MustCompile(`(?im)^\W*UID\W+((?:[0-9A-Fa-f]{2}\s?){4,10})`)
	reMFPType  = regexp.MustCompile(`(?im)(MIFARE\s*Plus[^\n]*)$`)
	reMFPLevel = regexp.MustCompile(`(?i)\b(?:security\s*level|SL)\W{0,3}([0-3])\b`)
	reMFPFail  = regexp.MustCompile(`(?i)no tag found|timeout|card select failed|not found|can'?t select`)
)

// ParseMFP structures `hf mfp info` output. It is total: any input
// yields a result with Report set.
func ParseMFP(raw string) MFPInfo {
	clean := reANSI.ReplaceAllString(raw, "")
	res := MFPInfo{Online: !LooksOffline(clean), Report: raw}

	if m := reMFPUID.FindStringSubmatch(clean); m != nil {
		res.UID = strings.ToUpper(normHex(m[1]))
	}
	if m := reMFPType.FindStringSubmatch(clean); m != nil {
		res.Type = strings.TrimSpace(m[1])
	}
	if m := reMFPLevel.FindStringSubmatch(clean); m != nil {
		res.SecurityLevel = "SL" + m[1]
	}

	res.Found = res.UID != "" && !reMFPFail.MatchString(clean)
	switch {
	case !res.Online:
		res.Found = false
		res.Notes = append(res.Notes, "client reports no reachable Proxmark — the report reflects the client only; check the USB/usbipd binding and that client and device firmware versions match")
	case strings.TrimSpace(clean) == "":
		res.Notes = append(res.Notes, "empty report — the command produced no output")
	case !res.Found:
		res.Notes = append(res.Notes, "no MIFARE Plus card read — nothing in range, or a non-Plus type; try pm3_hf_search")
	}
	return res
}
