// viking.go — parse the Iceman client's `lf viking reader` report into a
// structured Viking credential summary.
//
// # Honesty posture
//
// Only well-known Iceman line shapes are extracted; anything else stays in
// the verbatim report. Found is true only when a Viking line carrying a card
// ID was reported and the client did not say no tag was found. The patterns
// come from the stable Proxmark3 Iceman output and have not been validated
// against a live Proxmark5. Read-only: no clone, write, or emulate.
package pm3

import (
	"regexp"
	"strings"
)

// VikingInfo is the structured view of an `lf viking reader` report.
type VikingInfo struct {
	Online bool `json:"online"`
	// Found is true only when a Viking card ID was reported and the tag was seen.
	Found bool `json:"found"`
	// CardID is the Viking card ID as upper-case hex, when the client printed it.
	CardID string `json:"card_id,omitempty"`
	// Raw is the raw Viking blob as upper-case hex, when reported.
	Raw string `json:"raw,omitempty"`
	// Notes carries parser caveats.
	Notes []string `json:"notes,omitempty"`
	// Report is the verbatim client output.
	Report string `json:"report"`
}

var (
	reVikingLine = regexp.MustCompile(`(?i)\bViking\b[^\n]*`)
	reVikingCard = regexp.MustCompile(`(?i)\bCard\s*(?:ID)?:?\s*(?:0x)?([0-9A-F]{4,16})\b`)
	reVikingRaw  = regexp.MustCompile(`(?i)\bRaw:\s*([0-9A-F]{8,})`)
	reVikingFail = regexp.MustCompile(`(?i)no tag found|timeout|no data|not found`)
)

// ParseViking structures `lf viking reader` output. It is total: any input
// yields a result with Report set.
func ParseViking(raw string) VikingInfo {
	clean := reANSI.ReplaceAllString(raw, "")
	res := VikingInfo{Online: !LooksOffline(clean), Report: raw}

	if line := reVikingLine.FindString(clean); line != "" {
		if m := reVikingCard.FindStringSubmatch(line); m != nil {
			res.CardID = strings.ToUpper(m[1])
		}
		if m := reVikingRaw.FindStringSubmatch(line); m != nil {
			res.Raw = strings.ToUpper(m[1])
		}
	}

	res.Found = res.CardID != "" && !reVikingFail.MatchString(clean)
	switch {
	case !res.Online:
		res.Found = false
		res.Notes = append(res.Notes, "client reports no reachable Proxmark — the report reflects the client only; check the USB/usbipd binding and that client and device firmware versions match")
	case strings.TrimSpace(clean) == "":
		res.Notes = append(res.Notes, "empty report — the command produced no output")
	case !res.Found:
		res.Notes = append(res.Notes, "no Viking credential read — nothing in range, or a non-Viking LF type; try pm3_lf_search")
	}
	return res
}
