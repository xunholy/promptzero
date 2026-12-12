// search.go — parse the Iceman client's `lf search` / `hf search` reports
// into a small structured result: whether a tag was identified, which
// technologies the client named, and the handful of identifiers whose
// line formats are stable (UID, ATQA, SAK, EM410x ID).
//
// # Honesty posture
//
// Only lines matching well-known Iceman patterns are extracted; anything
// else stays in the verbatim report. Absent fields are left empty rather
// than guessed, and Found is true only when the client itself says a tag
// was identified. These patterns come from the stable Proxmark3 Iceman
// output and have not been validated against a live Proxmark5.
package pm3

import (
	"regexp"
	"strings"
)

// SearchResult is the structured view of an `lf search` / `hf search`
// report.
type SearchResult struct {
	Online bool `json:"online"`
	// Found is true only when the client reported a valid tag.
	Found bool `json:"found"`
	// Technologies lists the names from "Valid <name> found" lines.
	Technologies []string `json:"technologies,omitempty"`
	UID          string   `json:"uid,omitempty"`
	ATQA         string   `json:"atqa,omitempty"`
	SAK          string   `json:"sak,omitempty"`
	EM410xID     string   `json:"em410x_id,omitempty"`
	Notes        []string `json:"notes,omitempty"`
	Report       string   `json:"report"`
}

var (
	reANSI  = regexp.MustCompile(`\x1b\[[0-9;]*[A-Za-z]`)
	reValid = regexp.MustCompile(`(?i)valid\s+(.+?)\s+(?:id\s+|tag\s+|chip\s+|card\s+)?found`)
	reUID   = regexp.MustCompile(`(?im)^\W*UID\s*:\s*((?:[0-9A-Fa-f]{2}\s?)+)`)
	reATQA  = regexp.MustCompile(`(?im)^\W*ATQA\s*:\s*((?:[0-9A-Fa-f]{2}\s?)+)`)
	reSAK   = regexp.MustCompile(`(?im)^\W*SAK\s*:\s*([0-9A-Fa-f]{2})\b`)
	reEM    = regexp.MustCompile(`(?i)EM\s*410x\s+ID\s+([0-9A-Fa-f]{10})\b`)
	reNone  = regexp.MustCompile(`(?i)no known[^\n]*tags? found`)
)

// ParseSearch structures `lf search` / `hf search` output. It is total:
// any input yields a result with Report set.
func ParseSearch(raw string) SearchResult {
	clean := reANSI.ReplaceAllString(raw, "")
	res := SearchResult{Online: !LooksOffline(clean), Report: raw}

	seen := map[string]bool{}
	for _, m := range reValid.FindAllStringSubmatch(clean, -1) {
		name := strings.TrimSpace(m[1])
		if name != "" && !seen[strings.ToLower(name)] {
			seen[strings.ToLower(name)] = true
			res.Technologies = append(res.Technologies, name)
		}
	}
	if m := reUID.FindStringSubmatch(clean); m != nil {
		res.UID = normHex(m[1])
	}
	if m := reATQA.FindStringSubmatch(clean); m != nil {
		res.ATQA = normHex(m[1])
	}
	if m := reSAK.FindStringSubmatch(clean); m != nil {
		res.SAK = strings.ToUpper(m[1])
	}
	if m := reEM.FindStringSubmatch(clean); m != nil {
		res.EM410xID = strings.ToUpper(m[1])
	}

	res.Found = len(res.Technologies) > 0 && !reNone.MatchString(clean)
	switch {
	case !res.Online:
		res.Found = false
		res.Notes = append(res.Notes, "client reports no reachable Proxmark — the report reflects the client only; check the USB/usbipd binding and that client and device firmware versions match")
	case strings.TrimSpace(clean) == "":
		res.Notes = append(res.Notes, "empty report — the search produced no output")
	case !res.Found:
		res.Notes = append(res.Notes, "no tag identified — the client found nothing in range (or an unsupported type); see the verbatim report")
	}
	return res
}

// normHex upper-cases a space-separated hex run and collapses whitespace.
func normHex(s string) string {
	return strings.ToUpper(strings.Join(strings.Fields(s), " "))
}
