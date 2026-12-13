// gallagher.go — parse the Iceman client's `lf gallagher reader` report into a
// structured Gallagher credential summary.
//
// # Honesty posture
//
// Only well-known Iceman line shapes are extracted; anything else stays in
// the verbatim report. Found is true only when a Gallagher credential line
// with region, facility code and card number was reported and the client did
// not say no tag was found. The patterns come from the stable Proxmark3
// Iceman output and have not been validated against a live Proxmark5.
// Read-only: no clone, write, or emulate.
package pm3

import (
	"regexp"
	"strings"
)

// GallagherInfo is the structured view of an `lf gallagher reader` report.
type GallagherInfo struct {
	Online bool `json:"online"`
	// Found is true only when a Gallagher credential was reported and the tag was seen.
	Found bool `json:"found"`
	// Region / FacilityCode / CardNumber / IssueLevel are set only when the client printed them.
	Region       *int `json:"region,omitempty"`
	FacilityCode *int `json:"facility_code,omitempty"`
	CardNumber   *int `json:"card_number,omitempty"`
	IssueLevel   *int `json:"issue_level,omitempty"`
	// Raw is the raw Gallagher blob as upper-case hex, when reported.
	Raw string `json:"raw,omitempty"`
	// Notes carries parser caveats.
	Notes []string `json:"notes,omitempty"`
	// Report is the verbatim client output.
	Report string `json:"report"`
}

var (
	reGallagherLine   = regexp.MustCompile(`(?i)\bGALLAGHER\b[^\n]*`)
	reGallagherRegion = regexp.MustCompile(`(?i)\bRegion:\s*(0x[0-9A-F]+|\d+)`)
	reGallagherFC     = regexp.MustCompile(`(?i)\b(?:Facility|FC):\s*(0x[0-9A-F]+|\d+)`)
	reGallagherCN     = regexp.MustCompile(`(?i)\b(?:Card\s*No\.?|CN|Card):\s*(0x[0-9A-F]+|\d+)`)
	reGallagherIssue  = regexp.MustCompile(`(?i)\bIssue(?:\s*Level)?:\s*(0x[0-9A-F]+|\d+)`)
	reGallagherRaw    = regexp.MustCompile(`(?i)\bRaw:\s*([0-9A-F]{8,})`)
	reGallagherFail   = regexp.MustCompile(`(?i)no tag found|timeout|no data|not found`)
)

// ParseGallagher structures `lf gallagher reader` output. It is total: any
// input yields a result with Report set.
func ParseGallagher(raw string) GallagherInfo {
	clean := reANSI.ReplaceAllString(raw, "")
	res := GallagherInfo{Online: !LooksOffline(clean), Report: raw}

	if line := reGallagherLine.FindString(clean); line != "" {
		set := func(re *regexp.Regexp, dst **int) {
			if m := re.FindStringSubmatch(line); m != nil {
				if n, ok := hidNum(m[1]); ok {
					*dst = &n
				}
			}
		}
		set(reGallagherRegion, &res.Region)
		set(reGallagherFC, &res.FacilityCode)
		set(reGallagherCN, &res.CardNumber)
		set(reGallagherIssue, &res.IssueLevel)
		if m := reGallagherRaw.FindStringSubmatch(clean); m != nil {
			res.Raw = strings.ToUpper(m[1])
		}
	}

	res.Found = res.Region != nil && res.FacilityCode != nil && res.CardNumber != nil && !reGallagherFail.MatchString(clean)
	switch {
	case !res.Online:
		res.Found = false
		res.Notes = append(res.Notes, "client reports no reachable Proxmark — the report reflects the client only; check the USB/usbipd binding and that client and device firmware versions match")
	case strings.TrimSpace(clean) == "":
		res.Notes = append(res.Notes, "empty report — the command produced no output")
	case !res.Found:
		res.Notes = append(res.Notes, "no Gallagher credential read — nothing in range, or a non-Gallagher LF type; try pm3_lf_search")
	}
	return res
}
