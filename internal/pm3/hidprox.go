// hidprox.go — parse the Iceman client's `lf hid reader` report into a
// structured HID Prox credential summary.
//
// # Honesty posture
//
// Only well-known Iceman line shapes are extracted; anything else stays in
// the verbatim report. Found is true only when a raw credential hex value or
// a facility/card pair was reported and the client did not say no tag was
// found. The patterns come from the stable Proxmark3 Iceman output and have
// not been validated against a live Proxmark5. Read-only: no clone, write, or
// emulate.
package pm3

import (
	"regexp"
	"strconv"
	"strings"
)

// HIDProxInfo is the structured view of an `lf hid reader` report.
type HIDProxInfo struct {
	Online bool `json:"online"`
	// Found is true only when a credential was reported and the card was seen.
	Found bool `json:"found"`
	// Format is the wiegand format label the client printed (e.g. H10301).
	Format string `json:"format,omitempty"`
	// Raw is the raw credential as upper-case hex.
	Raw string `json:"raw,omitempty"`
	// Bits is the wiegand length in bits, when reported.
	Bits int `json:"bits,omitempty"`
	// FacilityCode / CardNumber are set only when the client printed them.
	FacilityCode *int `json:"facility_code,omitempty"`
	CardNumber   *int `json:"card_number,omitempty"`
	// Parity is "valid" or "invalid" only when the client said so.
	Parity string `json:"parity,omitempty"`
	// Notes carries parser caveats.
	Notes []string `json:"notes,omitempty"`
	// Report is the verbatim client output.
	Report string `json:"report"`
}

var (
	reHIDRaw    = regexp.MustCompile(`(?i)(?:HID Prox\s*-\s*|\braw:\s*)([0-9A-F]{6,})`)
	reHIDFormat = regexp.MustCompile(`\[\s*(H\d+[A-Za-z0-9]*)\s*\]`)
	reHIDLen    = regexp.MustCompile(`(?i)\blen:\s*(\d+)`)
	reHIDFC     = regexp.MustCompile(`(?i)\bFC:\s*(0x[0-9A-F]+|\d+)`)
	reHIDCN     = regexp.MustCompile(`(?i)\b(?:CN|Card):\s*(0x[0-9A-F]+|\d+)`)
	reHIDParity = regexp.MustCompile(`(?i)parity:\s*(valid|invalid)`)
	reHIDFail   = regexp.MustCompile(`(?i)no tag found|timeout|no data|not found`)
)

// hidNum parses a decimal or 0x-prefixed integer.
func hidNum(s string) (int, bool) {
	n, err := strconv.ParseInt(s, 0, 32)
	if err != nil || n < 0 {
		return 0, false
	}
	return int(n), true
}

// ParseHIDProx structures `lf hid reader` output. It is total: any input
// yields a result with Report set.
func ParseHIDProx(raw string) HIDProxInfo {
	clean := reANSI.ReplaceAllString(raw, "")
	res := HIDProxInfo{Online: !LooksOffline(clean), Report: raw}

	if m := reHIDRaw.FindStringSubmatch(clean); m != nil {
		res.Raw = strings.ToUpper(m[1])
	}
	if m := reHIDFormat.FindStringSubmatch(clean); m != nil {
		res.Format = strings.ToUpper(m[1])
	}
	if m := reHIDLen.FindStringSubmatch(clean); m != nil {
		if n, ok := hidNum(m[1]); ok {
			res.Bits = n
		}
	}
	if m := reHIDFC.FindStringSubmatch(clean); m != nil {
		if n, ok := hidNum(m[1]); ok {
			res.FacilityCode = &n
		}
	}
	if m := reHIDCN.FindStringSubmatch(clean); m != nil {
		if n, ok := hidNum(m[1]); ok {
			res.CardNumber = &n
		}
	}
	if m := reHIDParity.FindStringSubmatch(clean); m != nil {
		res.Parity = strings.ToLower(m[1])
	}

	res.Found = (res.Raw != "" || (res.FacilityCode != nil && res.CardNumber != nil)) && !reHIDFail.MatchString(clean)
	switch {
	case !res.Online:
		res.Found = false
		res.Notes = append(res.Notes, "client reports no reachable Proxmark — the report reflects the client only; check the USB/usbipd binding and that client and device firmware versions match")
	case strings.TrimSpace(clean) == "":
		res.Notes = append(res.Notes, "empty report — the command produced no output")
	case !res.Found:
		res.Notes = append(res.Notes, "no HID Prox credential read — nothing in range, or a non-HID LF type; try pm3_lf_search")
	}
	return res
}
