// visa2000.go — parse the Iceman client's `lf visa2000 reader` report into a
// structured Visa2000 credential summary.
//
// # Honesty posture
//
// Only well-known Iceman line shapes are extracted; anything else stays in
// the verbatim report. Found is true only when a Visa2000 credential line
// carrying a card number was reported and the client did not say no tag was
// found. The patterns come from the stable Proxmark3 Iceman output and have
// not been validated against a live Proxmark5. Read-only: no clone, write,
// or emulate.
package pm3

import (
	"regexp"
	"strings"
)

// Visa2000Info is the structured view of an `lf visa2000 reader` report.
type Visa2000Info struct {
	Online bool `json:"online"`
	// Found is true only when a Visa2000 credential was reported and the tag was seen.
	Found bool `json:"found"`
	// CardNumber is set only when the client printed it.
	CardNumber *int `json:"card_number,omitempty"`
	// Raw is the raw Visa2000 blob as upper-case hex, when reported.
	Raw string `json:"raw,omitempty"`
	// Notes carries parser caveats.
	Notes []string `json:"notes,omitempty"`
	// Report is the verbatim client output.
	Report string `json:"report"`
}

var (
	reVisa2000Line = regexp.MustCompile(`(?i)\bVisa\s*2000\b[^\n]*`)
	reVisa2000CN   = regexp.MustCompile(`(?i)\bCard(?:\s*(?:number|no\.?))?[:\s]\s*(0x[0-9A-F]+|\d+)`)
	reVisa2000Raw  = regexp.MustCompile(`(?i)\bRaw:\s*([0-9A-F]{8,})`)
	reVisa2000Fail = regexp.MustCompile(`(?i)no tag found|timeout|no data|not found`)
)

// ParseVisa2000 structures `lf visa2000 reader` output. It is total: any input
// yields a result with Report set.
func ParseVisa2000(raw string) Visa2000Info {
	clean := reANSI.ReplaceAllString(raw, "")
	res := Visa2000Info{Online: !LooksOffline(clean), Report: raw}

	if line := reVisa2000Line.FindString(clean); line != "" {
		if m := reVisa2000CN.FindStringSubmatch(line); m != nil {
			if n, ok := hidNum(m[1]); ok {
				res.CardNumber = &n
			}
		}
		if m := reVisa2000Raw.FindStringSubmatch(clean); m != nil {
			res.Raw = strings.ToUpper(m[1])
		}
	}

	res.Found = res.CardNumber != nil && !reVisa2000Fail.MatchString(clean)
	switch {
	case !res.Online:
		res.Found = false
		res.Notes = append(res.Notes, "client reports no reachable Proxmark — the report reflects the client only; check the USB/usbipd binding and that client and device firmware versions match")
	case strings.TrimSpace(clean) == "":
		res.Notes = append(res.Notes, "empty report — the command produced no output")
	case !res.Found:
		res.Notes = append(res.Notes, "no Visa2000 credential read — nothing in range, or a non-Visa2000 LF type; try pm3_lf_search")
	}
	return res
}
