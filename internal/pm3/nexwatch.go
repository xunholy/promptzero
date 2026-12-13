// nexwatch.go — parse the Iceman client's `lf nexwatch reader` report into
// a structured NexWatch credential summary.
//
// # Honesty posture
//
// Only well-known Iceman line shapes are extracted; anything else stays in
// the verbatim report. Found is true only when a NexWatch line carrying an
// ID was reported and the client did not say no tag was found. The patterns
// come from the stable Proxmark3 Iceman output
// (`NexWatch - ID: 521512301 ... Raw: ...`) and have not been validated
// against a live Proxmark5. Read-only: no clone, write, or emulate.
package pm3

import (
	"regexp"
	"strconv"
	"strings"
)

// NexWatchInfo is the structured view of an `lf nexwatch reader` report.
type NexWatchInfo struct {
	Online bool `json:"online"`
	// Found is true only when a NexWatch ID was reported and the tag was seen.
	Found bool `json:"found"`
	// ID is the printed credential ID (decimal), when reported.
	ID *int64 `json:"id,omitempty"`
	// Raw is the raw credential as upper-case hex, when reported.
	Raw string `json:"raw,omitempty"`
	// Notes carries parser caveats.
	Notes []string `json:"notes,omitempty"`
	// Report is the verbatim client output.
	Report string `json:"report"`
}

var (
	reNexWatchLine = regexp.MustCompile(`(?i)\bNexWatch\b[^\n]*`)
	reNexWatchID   = regexp.MustCompile(`(?i)\bID:?\s*(\d{1,19})\b`)
	reNexWatchRaw  = regexp.MustCompile(`(?i)\bRaw:?\s*(?:0x)?([0-9A-F]{8,})`)
	reNexWatchFail = regexp.MustCompile(`(?i)no tag found|timeout|no data|not found`)
)

// ParseNexWatch structures `lf nexwatch reader` output. It is total: any
// input yields a result with Report set.
func ParseNexWatch(raw string) NexWatchInfo {
	clean := reANSI.ReplaceAllString(raw, "")
	res := NexWatchInfo{Online: !LooksOffline(clean), Report: raw}

	if line := reNexWatchLine.FindString(clean); line != "" {
		if m := reNexWatchID.FindStringSubmatch(line); m != nil {
			if n, err := strconv.ParseInt(m[1], 10, 64); err == nil {
				res.ID = &n
			}
		}
		if m := reNexWatchRaw.FindStringSubmatch(line); m != nil {
			res.Raw = strings.ToUpper(m[1])
		}
	}

	res.Found = res.ID != nil && !reNexWatchFail.MatchString(clean)
	switch {
	case !res.Online:
		res.Found = false
		res.Notes = append(res.Notes, "client reports no reachable Proxmark — the report reflects the client only; check the USB/usbipd binding and that client and device firmware versions match")
	case strings.TrimSpace(clean) == "":
		res.Notes = append(res.Notes, "empty report — the command produced no output")
	case !res.Found:
		res.Notes = append(res.Notes, "no NexWatch credential read — nothing in range, or a non-NexWatch LF type; try pm3_lf_search")
	}
	return res
}
