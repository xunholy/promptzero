// ioprox.go — parse the Iceman client's `lf io reader` report into a
// structured Kantech ioProx credential summary.
//
// # Honesty posture
//
// Only well-known Iceman line shapes are extracted; anything else stays in
// the verbatim report. Found is true only when an IO Prox line carrying a
// card number or raw blob was reported and the client did not say no tag was
// found. The patterns come from the stable Proxmark3 Iceman output
// (`IO Prox - XSF(01)3B:12345, Raw: ...`) and have not been validated
// against a live Proxmark5. Read-only: no clone, write, or emulate.
package pm3

import (
	"regexp"
	"strconv"
	"strings"
)

// IOProxInfo is the structured view of an `lf io reader` report.
type IOProxInfo struct {
	Online bool `json:"online"`
	// Found is true only when an ioProx credential was reported and the tag was seen.
	Found bool `json:"found"`
	// Version is the XSF version byte (decimal), when reported.
	Version *int `json:"version,omitempty"`
	// FacilityCode is the facility code (the client prints it in hex), as decimal.
	FacilityCode *int `json:"facility_code,omitempty"`
	// CardNumber is the card number (decimal), when reported.
	CardNumber *int `json:"card_number,omitempty"`
	// Raw is the raw credential as upper-case hex, when reported.
	Raw string `json:"raw,omitempty"`
	// Notes carries parser caveats.
	Notes []string `json:"notes,omitempty"`
	// Report is the verbatim client output.
	Report string `json:"report"`
}

var (
	reIOProxLine = regexp.MustCompile(`(?i)\bIO\s*Prox\b[^\n]*`)
	reIOProxXSF  = regexp.MustCompile(`(?i)XSF\(\s*(\d+)\s*\)\s*([0-9A-F]{1,2})\s*:\s*(\d+)`)
	reIOProxRaw  = regexp.MustCompile(`(?i)\bRaw:?\s*(?:0x)?([0-9A-F]{8,})`)
	reIOProxFail = regexp.MustCompile(`(?i)no tag found|timeout|no data|not found`)
)

// ParseIOProx structures `lf io reader` output. It is total: any input
// yields a result with Report set.
func ParseIOProx(raw string) IOProxInfo {
	clean := reANSI.ReplaceAllString(raw, "")
	res := IOProxInfo{Online: !LooksOffline(clean), Report: raw}

	if line := reIOProxLine.FindString(clean); line != "" {
		if m := reIOProxXSF.FindStringSubmatch(line); m != nil {
			v, _ := strconv.Atoi(m[1])
			fc, _ := strconv.ParseInt(m[2], 16, 32)
			cn, _ := strconv.Atoi(m[3])
			f := int(fc)
			res.Version, res.FacilityCode, res.CardNumber = &v, &f, &cn
		}
		if m := reIOProxRaw.FindStringSubmatch(line); m != nil {
			res.Raw = strings.ToUpper(m[1])
		}
	}

	res.Found = (res.CardNumber != nil || res.Raw != "") && !reIOProxFail.MatchString(clean)
	switch {
	case !res.Online:
		res.Found = false
		res.Notes = append(res.Notes, "client reports no reachable Proxmark — the report reflects the client only; check the USB/usbipd binding and that client and device firmware versions match")
	case strings.TrimSpace(clean) == "":
		res.Notes = append(res.Notes, "empty report — the command produced no output")
	case !res.Found:
		res.Notes = append(res.Notes, "no ioProx credential read — nothing in range, or a non-ioProx LF type; try pm3_lf_search")
	}
	return res
}
