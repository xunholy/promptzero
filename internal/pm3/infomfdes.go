// infomfdes.go — parse the Iceman client's `hf mfdes info` report into a
// structured DESFire card summary.
//
// # Honesty posture
//
// Only well-known Iceman line shapes are extracted; anything else stays in
// the verbatim report. Found is true only when a UID was reported and the
// client did not say no tag was found. The patterns come from the stable
// Proxmark3 Iceman output and have not been validated against a live
// Proxmark5. Read-only: no auth, key recovery, dump, write, or format.
package pm3

import (
	"regexp"
	"strings"
)

// MFDesInfo is the structured view of an `hf mfdes info` report.
type MFDesInfo struct {
	Online bool `json:"online"`
	// Found is true only when a UID was reported and the card was seen.
	Found bool `json:"found"`
	// UID is the card UID as space-separated upper-case hex.
	UID string `json:"uid,omitempty"`
	// Vendor is the reported hardware vendor (e.g. NXP), if present.
	Vendor string `json:"vendor,omitempty"`
	// Generation is the DESFire generation tag (e.g. "EV1", "EV2", "EV3", "Light"), if named.
	Generation string `json:"generation,omitempty"`
	// StorageSize is the reported storage size line value (e.g. "4096 bytes"), if present.
	StorageSize string `json:"storage_size,omitempty"`
	// Notes carries parser caveats.
	Notes []string `json:"notes,omitempty"`
	// Report is the verbatim client output.
	Report string `json:"report"`
}

var (
	reMFDesUID     = regexp.MustCompile(`(?im)^\W*UID\W+((?:[0-9A-Fa-f]{2}\s?){4,10})`)
	reMFDesVendor  = regexp.MustCompile(`(?im)^\W*Vendor(?:\s*Id)?\W+([A-Za-z][^\n]*)$`)
	reMFDesGen     = regexp.MustCompile(`(?i)DESFire\s*(EV\s?[0-9]|Light)`)
	reMFDesStorage = regexp.MustCompile(`(?im)^\W*Storage\s*size\W+([^\n]+)$`)
	reMFDesFail    = regexp.MustCompile(`(?i)no tag found|timeout|card select failed|not found|can'?t select`)
)

// ParseMFDes structures `hf mfdes info` output. It is total: any input
// yields a result with Report set.
func ParseMFDes(raw string) MFDesInfo {
	clean := reANSI.ReplaceAllString(raw, "")
	res := MFDesInfo{Online: !LooksOffline(clean), Report: raw}

	if m := reMFDesUID.FindStringSubmatch(clean); m != nil {
		res.UID = strings.ToUpper(normHex(m[1]))
	}
	if m := reMFDesVendor.FindStringSubmatch(clean); m != nil {
		res.Vendor = strings.TrimSpace(m[1])
	}
	if m := reMFDesGen.FindStringSubmatch(clean); m != nil {
		res.Generation = strings.ToUpper(strings.ReplaceAll(m[1], " ", ""))
		if res.Generation == "LIGHT" {
			res.Generation = "Light"
		}
	}
	if m := reMFDesStorage.FindStringSubmatch(clean); m != nil {
		res.StorageSize = strings.TrimSpace(m[1])
	}

	res.Found = res.UID != "" && !reMFDesFail.MatchString(clean)
	switch {
	case !res.Online:
		res.Found = false
		res.Notes = append(res.Notes, "client reports no reachable Proxmark — the report reflects the client only; check the USB/usbipd binding and that client and device firmware versions match")
	case strings.TrimSpace(clean) == "":
		res.Notes = append(res.Notes, "empty report — the command produced no output")
	case !res.Found:
		res.Notes = append(res.Notes, "no DESFire card read — nothing in range, or a non-DESFire type; try pm3_hf_search")
	}
	return res
}
