// cotag.go — parse the Iceman client's `lf cotag reader` report into a
// structured Cotag credential summary.
//
// # Honesty posture
//
// Only well-known Iceman line shapes are extracted; anything else stays in
// the verbatim report. Found is true only when a Cotag line carrying a
// card or raw value was reported and the client did not say no tag was
// found. The patterns come from the stable Proxmark3 Iceman output and have
// not been validated against a live Proxmark5. Read-only: no clone, write,
// or emulate.
package pm3

import (
	"regexp"
	"strings"
)

// CotagInfo is the structured view of an `lf cotag reader` report.
type CotagInfo struct {
	Online bool `json:"online"`
	// Found is true only when a Cotag credential was reported and the tag was seen.
	Found bool `json:"found"`
	// Card is the card value as upper-case hex, when reported.
	Card string `json:"card,omitempty"`
	// Raw is the raw blob as upper-case hex, when reported.
	Raw string `json:"raw,omitempty"`
	// Notes carries parser caveats.
	Notes []string `json:"notes,omitempty"`
	// Report is the verbatim client output.
	Report string `json:"report"`
}

var (
	reCotagLine = regexp.MustCompile(`(?i)\bCOTAG\b[^\n]*`)
	reCotagCard = regexp.MustCompile(`(?i)\bCard[:\s]\s*(?:0x)?([0-9A-F]{4,})`)
	reCotagRaw  = regexp.MustCompile(`(?i)\bRaw[:\s]\s*(?:0x)?([0-9A-F]{8,})`)
	reCotagFail = regexp.MustCompile(`(?i)no tag found|timeout|no data|not found`)
)

// ParseCotag structures `lf cotag reader` output. It is total: any input
// yields a result with Report set.
func ParseCotag(raw string) CotagInfo {
	clean := reANSI.ReplaceAllString(raw, "")
	res := CotagInfo{Online: !LooksOffline(clean), Report: raw}

	if line := reCotagLine.FindString(clean); line != "" {
		if m := reCotagCard.FindStringSubmatch(line); m != nil {
			res.Card = strings.ToUpper(m[1])
		}
		if m := reCotagRaw.FindStringSubmatch(line); m != nil {
			res.Raw = strings.ToUpper(m[1])
		}
	}

	res.Found = (res.Card != "" || res.Raw != "") && !reCotagFail.MatchString(clean)
	switch {
	case !res.Online:
		res.Found = false
		res.Notes = append(res.Notes, "client reports no reachable Proxmark — the report reflects the client only; check the USB/usbipd binding and that client and device firmware versions match")
	case strings.TrimSpace(clean) == "":
		res.Notes = append(res.Notes, "empty report — the command produced no output")
	case !res.Found:
		res.Notes = append(res.Notes, "no Cotag credential read — nothing in range, or a non-Cotag LF type; try pm3_lf_search")
	}
	return res
}
