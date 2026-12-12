// infoiclass.go — parse the Iceman client's `hf iclass info` report into a
// structured HID iCLASS card summary.
//
// # Honesty posture
//
// Only well-known Iceman line shapes are extracted; anything else stays in
// the verbatim report. Found is true only when a CSN line was reported and
// the client did not say no tag was found. The patterns come from the
// stable Proxmark3 Iceman output and have not been validated against a live
// Proxmark5. This is a read of the public CSN/config blocks only — no key
// recovery, dump, or write.
package pm3

import (
	"regexp"
	"strings"
)

// ICLASSInfo is the structured view of an `hf iclass info` report.
type ICLASSInfo struct {
	Online bool `json:"online"`
	// Found is true only when a CSN was reported and the card was seen.
	Found bool `json:"found"`
	// CSN is the card serial number as spaced upper-case hex.
	CSN string `json:"csn,omitempty"`
	// Config is the configuration block hex, if reported.
	Config string `json:"config,omitempty"`
	// Notes carries parser caveats.
	Notes []string `json:"notes,omitempty"`
	// Report is the verbatim client output.
	Report string `json:"report"`
}

var (
	reICLASSCSN    = regexp.MustCompile(`(?im)^\W*CSN\W*[:.]+\s*((?:[0-9A-Fa-f]{2}\s){7}[0-9A-Fa-f]{2})`)
	reICLASSConfig = regexp.MustCompile(`(?im)^\W*Config(?:uration)?\W*[:.]+\s*((?:[0-9A-Fa-f]{2}\s?){8})`)
	reICLASSFail   = regexp.MustCompile(`(?i)no tag found|timeout|card select failed|not found|can't select`)
)

// ParseICLASS structures `hf iclass info` output. It is total: any input
// yields a result with Report set.
func ParseICLASS(raw string) ICLASSInfo {
	clean := reANSI.ReplaceAllString(raw, "")
	res := ICLASSInfo{Online: !LooksOffline(clean), Report: raw}

	if m := reICLASSCSN.FindStringSubmatch(clean); m != nil {
		res.CSN = normHex(m[1])
	}
	if m := reICLASSConfig.FindStringSubmatch(clean); m != nil {
		res.Config = normHex(m[1])
	}

	res.Found = res.CSN != "" && !reICLASSFail.MatchString(clean)
	switch {
	case !res.Online:
		res.Found = false
		res.Notes = append(res.Notes, "client reports no reachable Proxmark — the report reflects the client only; check the USB/usbipd binding and that client and device firmware versions match")
	case strings.TrimSpace(clean) == "":
		res.Notes = append(res.Notes, "empty report — the command produced no output")
	case !res.Found:
		res.Notes = append(res.Notes, "no iCLASS card read — nothing in range, or a non-iCLASS type; try pm3_hf_search")
	}
	return res
}
