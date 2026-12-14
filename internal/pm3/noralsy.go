// noralsy.go — parse the Iceman client's `lf noralsy reader` report into a
// structured Noralsy credential summary.
//
// # Honesty posture
//
// Only well-known Iceman line shapes are extracted; anything else stays in
// the verbatim report. Found is true only when a Noralsy line carrying a
// card number was reported and the client did not say no tag was found. The
// patterns come from the stable Proxmark3 Iceman output
// (`Noralsy - Card: 123456, Year: 2005, Raw: ...`) and have not been validated
// against a live Proxmark5. Read-only: no clone, write, or emulate.
package pm3

import (
	"regexp"
	"strconv"
	"strings"
)

// NoralsyInfo is the structured view of an `lf noralsy reader` report.
type NoralsyInfo struct {
	Online bool `json:"online"`
	// Found is true only when a Noralsy card number was reported and the tag was seen.
	Found bool `json:"found"`
	// CardNumber is the Noralsy card number, when reported.
	CardNumber *int64 `json:"card_number,omitempty"`
	// Year is the manufacture year printed by the client, when reported.
	Year *int `json:"year,omitempty"`
	// Raw is the raw credential as upper-case hex, when reported.
	Raw string `json:"raw,omitempty"`
	// Notes carries parser caveats.
	Notes []string `json:"notes,omitempty"`
	// Report is the verbatim client output.
	Report string `json:"report"`
}

var (
	reNoralsyLine = regexp.MustCompile(`(?i)\bNORALSY\b[^\n]*`)
	reNoralsyCN   = regexp.MustCompile(`(?i)\bCard(?:\s*#)?:?\s*(\d{1,19})\b`)
	reNoralsyYear = regexp.MustCompile(`(?i)\bYear:?\s*(\d{4})\b`)
	reNoralsyRaw  = regexp.MustCompile(`(?i)\bRaw:?\s*(?:0x)?([0-9A-F]{8,})`)
	reNoralsyFail = regexp.MustCompile(`(?i)no tag found|timeout|no data|not found`)
)

// ParseNoralsy structures `lf noralsy reader` output. It is total: any input
// yields a result with Report set.
func ParseNoralsy(raw string) NoralsyInfo {
	clean := reANSI.ReplaceAllString(raw, "")
	res := NoralsyInfo{Online: !LooksOffline(clean), Report: raw}

	if line := reNoralsyLine.FindString(clean); line != "" {
		if m := reNoralsyCN.FindStringSubmatch(line); m != nil {
			if n, err := strconv.ParseInt(m[1], 10, 64); err == nil {
				res.CardNumber = &n
			}
		}
		if m := reNoralsyYear.FindStringSubmatch(line); m != nil {
			if n, err := strconv.Atoi(m[1]); err == nil {
				res.Year = &n
			}
		}
		if m := reNoralsyRaw.FindStringSubmatch(line); m != nil {
			res.Raw = strings.ToUpper(m[1])
		}
	}

	res.Found = res.CardNumber != nil && !reNoralsyFail.MatchString(clean)
	switch {
	case !res.Online:
		res.Found = false
		res.Notes = append(res.Notes, "client reports no reachable Proxmark — the report reflects the client only; check the USB/usbipd binding and that client and device firmware versions match")
	case strings.TrimSpace(clean) == "":
		res.Notes = append(res.Notes, "empty report — the command produced no output")
	case !res.Found:
		res.Notes = append(res.Notes, "no Noralsy credential read — nothing in range, or a non-Noralsy LF type; try pm3_lf_search")
	}
	return res
}
