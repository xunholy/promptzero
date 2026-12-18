// infomf.go — parse the Iceman client's `hf mf info` report into a
// structured MIFARE Classic summary.
//
// # Honesty posture
//
// Only well-known Iceman line shapes (UID / ATQA / SAK / PRNG / static
// nonce / magic-card capability) are extracted; anything else stays in the
// verbatim report. Found is true only when a UID was reported and the
// client did not say no tag was found. The patterns come from the stable
// Proxmark3 Iceman output and have not been validated against a live
// Proxmark5. Read-only: no key recovery, dump, write or emulation. The
// client's magic-card detection only probes; it never writes.
package pm3

import (
	"regexp"
	"strings"
)

// MFInfo is the structured view of an `hf mf info` report.
type MFInfo struct {
	Online bool `json:"online"`
	// Found is true only when a UID was reported and the card was seen.
	Found bool `json:"found"`
	// UID is the card UID as space-separated upper-case hex.
	UID string `json:"uid,omitempty"`
	// ATQA is the answer-to-request bytes as upper-case hex, if reported.
	ATQA string `json:"atqa,omitempty"`
	// SAK is the select-acknowledge byte as upper-case hex, if reported.
	SAK string `json:"sak,omitempty"`
	// Prng is the reported PRNG weakness ("weak", "hard", "static"), lower-case, if named.
	Prng string `json:"prng,omitempty"`
	// StaticNonce is true when the client reported a static nonce.
	StaticNonce bool `json:"static_nonce,omitempty"`
	// Magic lists reported magic-card capability lines (e.g. "Gen 1a"), if any.
	Magic []string `json:"magic,omitempty"`
	// Notes carries parser caveats.
	Notes []string `json:"notes,omitempty"`
	// Report is the verbatim client output.
	Report string `json:"report"`
}

var (
	reMFUID    = regexp.MustCompile(`(?im)^\W*UID\W+((?:[0-9A-Fa-f]{2}\s?){4,10})`)
	reMFATQA   = regexp.MustCompile(`(?im)\bATQA\W+((?:[0-9A-Fa-f]{2}\s?){2})`)
	reMFSAK    = regexp.MustCompile(`(?im)\bSAK\W+([0-9A-Fa-f]{2})\b`)
	reMFPrng   = regexp.MustCompile(`(?i)prng[^\n:]*:?\W*(weak|hard|static)`)
	reMFStatic = regexp.MustCompile(`(?i)static\s*nonce\W+yes`)
	reMFMagic  = regexp.MustCompile(`(?im)magic\s*capabilities\W+([^\n]+)$`)
	reMFFail   = regexp.MustCompile(`(?i)no tag found|timeout|card select failed|not found|can'?t select`)
)

// ParseMF structures `hf mf info` output. It is total: any input yields a
// result with Report set.
func ParseMF(raw string) MFInfo {
	clean := reANSI.ReplaceAllString(raw, "")
	res := MFInfo{Online: !LooksOffline(clean), Report: raw}

	if m := reMFUID.FindStringSubmatch(clean); m != nil {
		res.UID = normHex(m[1])
	}
	if m := reMFATQA.FindStringSubmatch(clean); m != nil {
		res.ATQA = normHex(m[1])
	}
	if m := reMFSAK.FindStringSubmatch(clean); m != nil {
		res.SAK = strings.ToUpper(m[1])
	}
	if m := reMFPrng.FindStringSubmatch(clean); m != nil {
		res.Prng = strings.ToLower(m[1])
	}
	res.StaticNonce = reMFStatic.MatchString(clean)
	for _, m := range reMFMagic.FindAllStringSubmatch(clean, -1) {
		if v := strings.TrimSpace(m[1]); v != "" {
			res.Magic = append(res.Magic, v)
		}
	}

	res.Found = res.UID != "" && !reMFFail.MatchString(clean)
	switch {
	case !res.Online:
		res.Found = false
		res.Notes = append(res.Notes, "client reports no reachable Proxmark — the report reflects the client only; check the USB/usbipd binding and that client and device firmware versions match")
	case strings.TrimSpace(clean) == "":
		res.Notes = append(res.Notes, "empty report — the command produced no output")
	case !res.Found:
		res.Notes = append(res.Notes, "no MIFARE Classic card read — nothing in range, or a non-Classic type; try pm3_hf_search")
	}
	return res
}
