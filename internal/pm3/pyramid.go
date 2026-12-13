// pyramid.go — parse the Iceman client's `lf pyramid reader` report into a
// structured Pyramid credential summary.
//
// # Honesty posture
//
// Only well-known Iceman line shapes are extracted; anything else stays in
// the verbatim report. Found is true only when a Pyramid credential line
// (facility code and card number) was reported and the client did not say no
// tag was found. The patterns come from the stable Proxmark3 Iceman output
// and have not been validated against a live Proxmark5. Read-only: no clone,
// write, or emulate.
package pm3

import (
	"regexp"
	"strings"
)

// PyramidInfo is the structured view of an `lf pyramid reader` report.
type PyramidInfo struct {
	Online bool `json:"online"`
	// Found is true only when a Pyramid credential was reported and the tag was seen.
	Found bool `json:"found"`
	// FacilityCode / CardNumber are set only when the client printed them.
	FacilityCode *int `json:"facility_code,omitempty"`
	CardNumber   *int `json:"card_number,omitempty"`
	// Raw is the raw Pyramid blob as upper-case hex, when reported.
	Raw string `json:"raw,omitempty"`
	// Notes carries parser caveats.
	Notes []string `json:"notes,omitempty"`
	// Report is the verbatim client output.
	Report string `json:"report"`
}

var (
	rePyramidLine = regexp.MustCompile(`(?i)\bPyramid\b[^\n]*`)
	rePyramidFC   = regexp.MustCompile(`(?i)\bFC:\s*(0x[0-9A-F]+|\d+)`)
	rePyramidCN   = regexp.MustCompile(`(?i)\b(?:CN|Card):\s*(0x[0-9A-F]+|\d+)`)
	rePyramidRaw  = regexp.MustCompile(`(?i)\bRaw:\s*([0-9A-F]{8,})`)
	rePyramidFail = regexp.MustCompile(`(?i)no tag found|timeout|no data|not found`)
)

// ParsePyramid structures `lf pyramid reader` output. It is total: any input
// yields a result with Report set.
func ParsePyramid(raw string) PyramidInfo {
	clean := reANSI.ReplaceAllString(raw, "")
	res := PyramidInfo{Online: !LooksOffline(clean), Report: raw}

	if line := rePyramidLine.FindString(clean); line != "" {
		if m := rePyramidFC.FindStringSubmatch(line); m != nil {
			if n, ok := hidNum(m[1]); ok {
				res.FacilityCode = &n
			}
		}
		if m := rePyramidCN.FindStringSubmatch(line); m != nil {
			if n, ok := hidNum(m[1]); ok {
				res.CardNumber = &n
			}
		}
		if m := rePyramidRaw.FindStringSubmatch(clean); m != nil {
			res.Raw = strings.ToUpper(m[1])
		}
	}

	res.Found = res.FacilityCode != nil && res.CardNumber != nil && !rePyramidFail.MatchString(clean)
	switch {
	case !res.Online:
		res.Found = false
		res.Notes = append(res.Notes, "client reports no reachable Proxmark — the report reflects the client only; check the USB/usbipd binding and that client and device firmware versions match")
	case strings.TrimSpace(clean) == "":
		res.Notes = append(res.Notes, "empty report — the command produced no output")
	case !res.Found:
		res.Notes = append(res.Notes, "no Pyramid credential read — nothing in range, or a non-Pyramid LF type; try pm3_lf_search")
	}
	return res
}
