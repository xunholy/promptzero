// gproxii.go — parse the Iceman client's `lf gproxii reader` report into a
// structured G-Prox II credential summary.
//
// # Honesty posture
//
// Only well-known Iceman line shapes are extracted; anything else stays in
// the verbatim report. Found is true only when a G-Prox II credential line
// (facility code and card number) was reported and the client did not say no
// tag was found. The patterns come from the stable Proxmark3 Iceman output
// and have not been validated against a live Proxmark5. Read-only: no clone,
// write, or emulate.
package pm3

import (
	"regexp"
	"strings"
)

// GProxIIInfo is the structured view of an `lf gproxii reader` report.
type GProxIIInfo struct {
	Online bool `json:"online"`
	// Found is true only when a G-Prox II credential was reported and the tag was seen.
	Found bool `json:"found"`
	// FacilityCode / CardNumber are set only when the client printed them.
	FacilityCode *int `json:"facility_code,omitempty"`
	CardNumber   *int `json:"card_number,omitempty"`
	// Raw is the raw G-Prox II blob as upper-case hex, when reported.
	Raw string `json:"raw,omitempty"`
	// Notes carries parser caveats.
	Notes []string `json:"notes,omitempty"`
	// Report is the verbatim client output.
	Report string `json:"report"`
}

var (
	reGProxIILine = regexp.MustCompile(`(?i)\bG-?Prox-?II\b[^\n]*`)
	reGProxIIFC   = regexp.MustCompile(`(?i)\bFC:\s*(0x[0-9A-F]+|\d+)`)
	reGProxIICN   = regexp.MustCompile(`(?i)\b(?:CN|Card):\s*(0x[0-9A-F]+|\d+)`)
	reGProxIIRaw  = regexp.MustCompile(`(?i)\bRaw:\s*([0-9A-F]{8,})`)
	reGProxIIFail = regexp.MustCompile(`(?i)no tag found|timeout|no data|not found`)
)

// ParseGProxII structures `lf gproxii reader` output. It is total: any input
// yields a result with Report set.
func ParseGProxII(raw string) GProxIIInfo {
	clean := reANSI.ReplaceAllString(raw, "")
	res := GProxIIInfo{Online: !LooksOffline(clean), Report: raw}

	if line := reGProxIILine.FindString(clean); line != "" {
		if m := reGProxIIFC.FindStringSubmatch(line); m != nil {
			if n, ok := hidNum(m[1]); ok {
				res.FacilityCode = &n
			}
		}
		if m := reGProxIICN.FindStringSubmatch(line); m != nil {
			if n, ok := hidNum(m[1]); ok {
				res.CardNumber = &n
			}
		}
		if m := reGProxIIRaw.FindStringSubmatch(clean); m != nil {
			res.Raw = strings.ToUpper(m[1])
		}
	}

	res.Found = res.FacilityCode != nil && res.CardNumber != nil && !reGProxIIFail.MatchString(clean)
	switch {
	case !res.Online:
		res.Found = false
		res.Notes = append(res.Notes, "client reports no reachable Proxmark — the report reflects the client only; check the USB/usbipd binding and that client and device firmware versions match")
	case strings.TrimSpace(clean) == "":
		res.Notes = append(res.Notes, "empty report — the command produced no output")
	case !res.Found:
		res.Notes = append(res.Notes, "no G-Prox II credential read — nothing in range, or a non-G-Prox-II LF type; try pm3_lf_search")
	}
	return res
}
