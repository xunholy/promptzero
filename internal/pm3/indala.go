// indala.go — parse the Iceman client's `lf indala reader` report into a
// structured Indala credential summary.
//
// # Honesty posture
//
// Only well-known Iceman line shapes are extracted; anything else stays in
// the verbatim report. Found is true only when a raw credential hex value was
// reported and the client did not say no tag was found. The patterns come
// from the stable Proxmark3 Iceman output and have not been validated against
// a live Proxmark5. Read-only: no clone, write, or emulate.
package pm3

import (
	"regexp"
	"strconv"
	"strings"
)

// IndalaInfo is the structured view of an `lf indala reader` report.
type IndalaInfo struct {
	Online bool `json:"online"`
	// Found is true only when a raw credential was reported and the tag was seen.
	Found bool `json:"found"`
	// Raw is the raw Indala credential as upper-case hex.
	Raw string `json:"raw,omitempty"`
	// Bits is the credential length in bits (64 or 224), when reported.
	Bits int `json:"bits,omitempty"`
	// FacilityCode / CardNumber are set only when the client printed them.
	FacilityCode *int `json:"facility_code,omitempty"`
	CardNumber   *int `json:"card_number,omitempty"`
	// Notes carries parser caveats.
	Notes []string `json:"notes,omitempty"`
	// Report is the verbatim client output.
	Report string `json:"report"`
}

var (
	reIndalaRaw  = regexp.MustCompile(`(?i)\braw:\s*([0-9A-F]{8,})`)
	reIndalaLen  = regexp.MustCompile(`(?i)indala[^\n]*?\blen\s*[: ]\s*(\d+)`)
	reIndalaFC   = regexp.MustCompile(`(?i)\bFC:\s*(0x[0-9A-F]+|\d+)`)
	reIndalaCN   = regexp.MustCompile(`(?i)\b(?:CN|Card):\s*(0x[0-9A-F]+|\d+)`)
	reIndalaFail = regexp.MustCompile(`(?i)no tag found|timeout|no data|not found`)
)

// ParseIndala structures `lf indala reader` output. It is total: any input
// yields a result with Report set.
func ParseIndala(raw string) IndalaInfo {
	clean := reANSI.ReplaceAllString(raw, "")
	res := IndalaInfo{Online: !LooksOffline(clean), Report: raw}

	if m := reIndalaRaw.FindStringSubmatch(clean); m != nil {
		res.Raw = strings.ToUpper(m[1])
	}
	if m := reIndalaLen.FindStringSubmatch(clean); m != nil {
		if n, err := strconv.Atoi(m[1]); err == nil {
			res.Bits = n
		}
	}
	if m := reIndalaFC.FindStringSubmatch(clean); m != nil {
		if n, ok := hidNum(m[1]); ok {
			res.FacilityCode = &n
		}
	}
	if m := reIndalaCN.FindStringSubmatch(clean); m != nil {
		if n, ok := hidNum(m[1]); ok {
			res.CardNumber = &n
		}
	}

	res.Found = res.Raw != "" && !reIndalaFail.MatchString(clean)
	switch {
	case !res.Online:
		res.Found = false
		res.Notes = append(res.Notes, "client reports no reachable Proxmark — the report reflects the client only; check the USB/usbipd binding and that client and device firmware versions match")
	case strings.TrimSpace(clean) == "":
		res.Notes = append(res.Notes, "empty report — the command produced no output")
	case !res.Found:
		res.Notes = append(res.Notes, "no Indala credential read — nothing in range, or a non-Indala LF type; try pm3_lf_search")
	}
	return res
}
