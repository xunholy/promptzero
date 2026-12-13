// jablotron.go — parse the Iceman client's `lf jablotron reader` report into
// a structured Jablotron credential summary.
//
// # Honesty posture
//
// Only well-known Iceman line shapes are extracted; anything else stays in
// the verbatim report. Found is true only when a Jablotron line carrying a
// card number was reported and the client did not say no tag was found. The
// patterns come from the stable Proxmark3 Iceman output
// (`Jablotron - Card: 1234567890, Raw: ...`) and have not been validated
// against a live Proxmark5. Read-only: no clone, write, or emulate.
package pm3

import (
	"regexp"
	"strconv"
	"strings"
)

// JablotronInfo is the structured view of an `lf jablotron reader` report.
type JablotronInfo struct {
	Online bool `json:"online"`
	// Found is true only when a Jablotron card number was reported and the tag was seen.
	Found bool `json:"found"`
	// CardNumber is the printed card number (decimal), when reported.
	CardNumber *int64 `json:"card_number,omitempty"`
	// Raw is the raw credential as upper-case hex, when reported.
	Raw string `json:"raw,omitempty"`
	// Notes carries parser caveats.
	Notes []string `json:"notes,omitempty"`
	// Report is the verbatim client output.
	Report string `json:"report"`
}

var (
	reJablotronLine = regexp.MustCompile(`(?i)\bJablotron\b[^\n]*`)
	reJablotronCard = regexp.MustCompile(`(?i)\bCard(?:\s*ID)?:?\s*(\d{1,19})\b`)
	reJablotronRaw  = regexp.MustCompile(`(?i)\bRaw:?\s*(?:0x)?([0-9A-F]{8,})`)
	reJablotronFail = regexp.MustCompile(`(?i)no tag found|timeout|no data|not found`)
)

// ParseJablotron structures `lf jablotron reader` output. It is total: any
// input yields a result with Report set.
func ParseJablotron(raw string) JablotronInfo {
	clean := reANSI.ReplaceAllString(raw, "")
	res := JablotronInfo{Online: !LooksOffline(clean), Report: raw}

	if line := reJablotronLine.FindString(clean); line != "" {
		if m := reJablotronCard.FindStringSubmatch(line); m != nil {
			if n, err := strconv.ParseInt(m[1], 10, 64); err == nil {
				res.CardNumber = &n
			}
		}
		if m := reJablotronRaw.FindStringSubmatch(line); m != nil {
			res.Raw = strings.ToUpper(m[1])
		}
	}

	res.Found = res.CardNumber != nil && !reJablotronFail.MatchString(clean)
	switch {
	case !res.Online:
		res.Found = false
		res.Notes = append(res.Notes, "client reports no reachable Proxmark — the report reflects the client only; check the USB/usbipd binding and that client and device firmware versions match")
	case strings.TrimSpace(clean) == "":
		res.Notes = append(res.Notes, "empty report — the command produced no output")
	case !res.Found:
		res.Notes = append(res.Notes, "no Jablotron credential read — nothing in range, or a non-Jablotron LF type; try pm3_lf_search")
	}
	return res
}
