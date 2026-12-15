// presco.go — parse the Iceman client's `lf presco reader` report into a
// structured Presco credential summary.
//
// # Honesty posture
//
// Only well-known Iceman line shapes are extracted; anything else stays in
// the verbatim report. Found is true only when a Presco credential line
// carrying a site or user code was reported and the client did not say no tag
// was found. The patterns come from the stable Proxmark3 Iceman output and
// have not been validated against a live Proxmark5. Read-only: no clone,
// write, or emulate.
package pm3

import (
	"regexp"
	"strconv"
	"strings"
)

// PrescoInfo is the structured view of an `lf presco reader` report.
type PrescoInfo struct {
	Online bool `json:"online"`
	// Found is true only when a Presco credential was reported and the tag was seen.
	Found bool `json:"found"`
	// SiteCode is the site code, set only when SiteCodeSet is true.
	SiteCode    int  `json:"site_code,omitempty"`
	SiteCodeSet bool `json:"site_code_set"`
	// UserCode is the user code, set only when UserCodeSet is true.
	UserCode    int  `json:"user_code,omitempty"`
	UserCodeSet bool `json:"user_code_set"`
	// FullCode is the 32-bit full code as upper-case hex, when reported.
	FullCode string `json:"full_code,omitempty"`
	// Notes carries parser caveats.
	Notes []string `json:"notes,omitempty"`
	// Report is the verbatim client output.
	Report string `json:"report"`
}

var (
	rePrescoLine = regexp.MustCompile(`(?i)\bPresco\b[^\n]*`)
	rePrescoSite = regexp.MustCompile(`(?i)\bSite[\s-]*Code[:\s]\s*(\d+)`)
	rePrescoUser = regexp.MustCompile(`(?i)\bUser[\s-]*Code[:\s]\s*(\d+)`)
	rePrescoFull = regexp.MustCompile(`(?i)\bFull[\s-]*Code[:\s]\s*(?:0x)?([0-9A-F]{4,})`)
	rePrescoFail = regexp.MustCompile(`(?i)no tag found|timeout|no data|not found`)
)

// ParsePresco structures `lf presco reader` output. It is total: any input
// yields a result with Report set.
func ParsePresco(raw string) PrescoInfo {
	clean := reANSI.ReplaceAllString(raw, "")
	res := PrescoInfo{Online: !LooksOffline(clean), Report: raw}

	if line := rePrescoLine.FindString(clean); line != "" {
		if m := rePrescoSite.FindStringSubmatch(line); m != nil {
			if v, err := strconv.Atoi(m[1]); err == nil {
				res.SiteCode, res.SiteCodeSet = v, true
			}
		}
		if m := rePrescoUser.FindStringSubmatch(line); m != nil {
			if v, err := strconv.Atoi(m[1]); err == nil {
				res.UserCode, res.UserCodeSet = v, true
			}
		}
		if m := rePrescoFull.FindStringSubmatch(line); m != nil {
			res.FullCode = strings.ToUpper(m[1])
		}
	}

	res.Found = (res.SiteCodeSet || res.UserCodeSet) && !rePrescoFail.MatchString(clean)
	switch {
	case !res.Online:
		res.Found = false
		res.Notes = append(res.Notes, "client reports no reachable Proxmark — the report reflects the client only; check the USB/usbipd binding and that client and device firmware versions match")
	case strings.TrimSpace(clean) == "":
		res.Notes = append(res.Notes, "empty report — the command produced no output")
	case !res.Found:
		res.Notes = append(res.Notes, "no Presco credential read — nothing in range, or a non-Presco LF type; try pm3_lf_search")
	}
	return res
}
