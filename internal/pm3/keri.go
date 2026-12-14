// keri.go — parse the Iceman client's `lf keri reader` report into a
// structured Keri credential summary.
//
// # Honesty posture
//
// Only well-known Iceman line shapes are extracted; anything else stays in
// the verbatim report. Found is true only when a Keri line carrying an
// internal ID was reported and the client did not say no tag was found. The
// patterns come from the stable Proxmark3 Iceman output
// (`KERI - Internal ID: 1234567, Raw: ...`) and have not been validated
// against a live Proxmark5. Read-only: no clone, write, or emulate.
package pm3

import (
	"regexp"
	"strconv"
	"strings"
)

// KeriInfo is the structured view of an `lf keri reader` report.
type KeriInfo struct {
	Online bool `json:"online"`
	// Found is true only when a Keri internal ID was reported and the tag was seen.
	Found bool `json:"found"`
	// InternalID is the Keri internal ID (decimal), when reported.
	InternalID *int64 `json:"internal_id,omitempty"`
	// FacilityCode / CardNumber are set only for the MS format, when printed.
	FacilityCode *int `json:"facility_code,omitempty"`
	CardNumber   *int `json:"card_number,omitempty"`
	// Raw is the raw credential as upper-case hex, when reported.
	Raw string `json:"raw,omitempty"`
	// Notes carries parser caveats.
	Notes []string `json:"notes,omitempty"`
	// Report is the verbatim client output.
	Report string `json:"report"`
}

var (
	reKeriLine = regexp.MustCompile(`(?i)\bKERI\b[^\n]*`)
	reKeriID   = regexp.MustCompile(`(?i)\bInternal\s*ID:?\s*(\d{1,19})\b`)
	reKeriFC   = regexp.MustCompile(`(?i)\b(?:FC|Facility):?\s*(0x[0-9A-F]+|\d+)`)
	reKeriCN   = regexp.MustCompile(`(?i)\b(?:Card\s*#|CN|Card):?\s*(0x[0-9A-F]+|\d+)`)
	reKeriRaw  = regexp.MustCompile(`(?i)\bRaw:?\s*(?:0x)?([0-9A-F]{8,})`)
	reKeriFail = regexp.MustCompile(`(?i)no tag found|timeout|no data|not found`)
)

// ParseKeri structures `lf keri reader` output. It is total: any input
// yields a result with Report set.
func ParseKeri(raw string) KeriInfo {
	clean := reANSI.ReplaceAllString(raw, "")
	res := KeriInfo{Online: !LooksOffline(clean), Report: raw}

	if line := reKeriLine.FindString(clean); line != "" {
		if m := reKeriID.FindStringSubmatch(line); m != nil {
			if n, err := strconv.ParseInt(m[1], 10, 64); err == nil {
				res.InternalID = &n
			}
		}
		if m := reKeriFC.FindStringSubmatch(line); m != nil {
			if n, ok := hidNum(m[1]); ok {
				res.FacilityCode = &n
			}
		}
		if m := reKeriCN.FindStringSubmatch(line); m != nil {
			if n, ok := hidNum(m[1]); ok {
				res.CardNumber = &n
			}
		}
		if m := reKeriRaw.FindStringSubmatch(line); m != nil {
			res.Raw = strings.ToUpper(m[1])
		}
	}

	res.Found = res.InternalID != nil && !reKeriFail.MatchString(clean)
	switch {
	case !res.Online:
		res.Found = false
		res.Notes = append(res.Notes, "client reports no reachable Proxmark — the report reflects the client only; check the USB/usbipd binding and that client and device firmware versions match")
	case strings.TrimSpace(clean) == "":
		res.Notes = append(res.Notes, "empty report — the command produced no output")
	case !res.Found:
		res.Notes = append(res.Notes, "no Keri credential read — nothing in range, or a non-Keri LF type; try pm3_lf_search")
	}
	return res
}
