// idteck.go — parse the Iceman client's `lf idteck reader` report into a
// structured Idteck credential summary.
//
// # Honesty posture
//
// Only well-known Iceman line shapes are extracted; anything else stays in
// the verbatim report. Found is true only when an Idteck line carrying a
// card or raw value was reported and the client did not say no tag was
// found. The patterns come from the stable Proxmark3 Iceman output and have
// not been validated against a live Proxmark5. Read-only: no clone, write,
// or emulate.
package pm3

import (
	"regexp"
	"strings"
)

// IdteckInfo is the structured view of an `lf idteck reader` report.
type IdteckInfo struct {
	Online bool `json:"online"`
	// Found is true only when an Idteck credential was reported and the tag was seen.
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
	reIdteckLine = regexp.MustCompile(`(?i)\bIDTECK\b[^\n]*`)
	reIdteckCard = regexp.MustCompile(`(?i)\bCard[:\s]\s*(?:0x)?([0-9A-F]{4,})`)
	reIdteckRaw  = regexp.MustCompile(`(?i)\bRaw[:\s]\s*(?:0x)?([0-9A-F]{8,})`)
	reIdteckFail = regexp.MustCompile(`(?i)no tag found|timeout|no data|not found`)
)

// ParseIdteck structures `lf idteck reader` output. It is total: any input
// yields a result with Report set.
func ParseIdteck(raw string) IdteckInfo {
	clean := reANSI.ReplaceAllString(raw, "")
	res := IdteckInfo{Online: !LooksOffline(clean), Report: raw}

	if line := reIdteckLine.FindString(clean); line != "" {
		if m := reIdteckCard.FindStringSubmatch(line); m != nil {
			res.Card = strings.ToUpper(m[1])
		}
		if m := reIdteckRaw.FindStringSubmatch(line); m != nil {
			res.Raw = strings.ToUpper(m[1])
		}
	}

	res.Found = (res.Card != "" || res.Raw != "") && !reIdteckFail.MatchString(clean)
	switch {
	case !res.Online:
		res.Found = false
		res.Notes = append(res.Notes, "client reports no reachable Proxmark — the report reflects the client only; check the USB/usbipd binding and that client and device firmware versions match")
	case strings.TrimSpace(clean) == "":
		res.Notes = append(res.Notes, "empty report — the command produced no output")
	case !res.Found:
		res.Notes = append(res.Notes, "no Idteck credential read — nothing in range, or a non-Idteck LF type; try pm3_lf_search")
	}
	return res
}
