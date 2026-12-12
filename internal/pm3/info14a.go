// info14a.go — parse the Iceman client's `hf 14a info` report into a
// structured ISO14443-A card summary.
//
// # Honesty posture
//
// Only well-known Iceman line shapes are extracted; anything else stays in
// the verbatim report. Found is true only when a UID line was reported and
// the client did not say the card select failed. The patterns come from the
// stable Proxmark3 Iceman output and have not been validated against a live
// Proxmark5.
package pm3

import (
	"regexp"
	"strings"
)

// ISO14443AInfo is the structured view of an `hf 14a info` report.
type ISO14443AInfo struct {
	Online bool `json:"online"`
	// Found is true only when a UID was reported and the select succeeded.
	Found         bool     `json:"found"`
	UID           string   `json:"uid,omitempty"`
	ATQA          string   `json:"atqa,omitempty"`
	SAK           string   `json:"sak,omitempty"`
	PossibleTypes []string `json:"possible_types,omitempty"`
	// PRNG is the client's PRNG assessment ("weak", "hard", "fail"), if given.
	PRNG string `json:"prng,omitempty"`
	// Magic is the "Magic capabilities" value (e.g. "Gen 1a"), if given.
	Magic string   `json:"magic,omitempty"`
	Notes []string `json:"notes,omitempty"`
	// Report is the verbatim client output.
	Report string `json:"report"`
}

var (
	reSelectFail = regexp.MustCompile(`(?i)card select failed|no tag found|iso14443-?a? ?card select failed`)
	rePRNG       = regexp.MustCompile(`(?im)prng detection\W*\.*\s*([A-Za-z]+)`)
	reMagic      = regexp.MustCompile(`(?im)magic capabilities\W*\.*\s*(.+?)\s*$`)
	reTypesHdr   = regexp.MustCompile(`(?im)^\W*possible types\s*:?\s*$`)
	reLogPrefix  = regexp.MustCompile(`^\s*\[[^\]]*\]\s*`)
)

// ParseISO14443A structures `hf 14a info` output. It is total: any input
// yields a result with Report set.
func ParseISO14443A(raw string) ISO14443AInfo {
	clean := reANSI.ReplaceAllString(raw, "")
	res := ISO14443AInfo{Online: !LooksOffline(clean), Report: raw}

	if m := reUID.FindStringSubmatch(clean); m != nil {
		res.UID = normHex(m[1])
	}
	if m := reATQA.FindStringSubmatch(clean); m != nil {
		res.ATQA = normHex(m[1])
	}
	if m := reSAK.FindStringSubmatch(clean); m != nil {
		res.SAK = strings.ToUpper(m[1])
	}
	if m := rePRNG.FindStringSubmatch(clean); m != nil {
		res.PRNG = strings.ToLower(m[1])
	}
	if m := reMagic.FindStringSubmatch(clean); m != nil {
		res.Magic = strings.TrimSpace(m[1])
	}

	lines := strings.Split(clean, "\n")
	for i, ln := range lines {
		if !reTypesHdr.MatchString(ln) {
			continue
		}
		for _, next := range lines[i+1:] {
			t := strings.TrimSpace(reLogPrefix.ReplaceAllString(next, ""))
			// The type list is the indented run directly after the header;
			// a blank line or a "key: value"/"key...... value" line ends it.
			if t == "" || strings.Contains(t, ":") || strings.Contains(t, "...") {
				break
			}
			res.PossibleTypes = append(res.PossibleTypes, t)
		}
		break
	}

	res.Found = res.UID != "" && !reSelectFail.MatchString(clean)
	switch {
	case !res.Online:
		res.Found = false
		res.Notes = append(res.Notes, "client reports no reachable Proxmark — the report reflects the client only; check the USB/usbipd binding and that client and device firmware versions match")
	case strings.TrimSpace(clean) == "":
		res.Notes = append(res.Notes, "empty report — the command produced no output")
	case !res.Found:
		res.Notes = append(res.Notes, "no ISO14443-A card selected — nothing in range, or an unsupported/non-14443-A type; try pm3_hf_search")
	}
	return res
}
