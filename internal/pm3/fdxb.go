// fdxb.go — parse the Iceman client's `lf fdxb reader` report into a
// structured FDX-B (ISO 11784/5 animal tag) summary.
//
// # Honesty posture
//
// Only well-known Iceman line shapes are extracted; anything else stays in
// the verbatim report. Found is true only when an Animal ID (or national code
// plus country code) was reported and the client did not say no tag was
// found. The patterns come from the stable Proxmark3 Iceman output and have
// not been validated against a live Proxmark5. Read-only: no clone, write, or
// emulate.
package pm3

import (
	"regexp"
	"strings"
)

// FDXBInfo is the structured view of an `lf fdxb reader` report.
type FDXBInfo struct {
	Online bool `json:"online"`
	// Found is true only when an FDX-B identity was reported and the tag was seen.
	Found bool `json:"found"`
	// AnimalID is the combined country-national identifier, when printed.
	AnimalID string `json:"animal_id,omitempty"`
	// CountryCode is the ISO 3166 / manufacturer country code, when printed.
	CountryCode string `json:"country_code,omitempty"`
	// NationalCode is the national identification number, when printed.
	NationalCode string `json:"national_code,omitempty"`
	// Notes carries parser caveats.
	Notes []string `json:"notes,omitempty"`
	// Report is the verbatim client output.
	Report string `json:"report"`
}

var (
	reFDXBAnimal  = regexp.MustCompile(`(?i)\bAnimal\s*ID\b[:\s]+([0-9]{1,4}-[0-9]{4,14})`)
	reFDXBCountry = regexp.MustCompile(`(?i)\bCountry\s*Code\b[:\s]+([0-9]{1,4})\b`)
	reFDXBNation  = regexp.MustCompile(`(?i)\bNational\s*Code\b[:\s]+([0-9]{4,14})\b`)
	reFDXBFail    = regexp.MustCompile(`(?i)no tag found|timeout|no data|not found`)
)

// ParseFDXB structures `lf fdxb reader` output. It is total: any input
// yields a result with Report set.
func ParseFDXB(raw string) FDXBInfo {
	clean := reANSI.ReplaceAllString(raw, "")
	res := FDXBInfo{Online: !LooksOffline(clean), Report: raw}

	if m := reFDXBAnimal.FindStringSubmatch(clean); m != nil {
		res.AnimalID = m[1]
	}
	if m := reFDXBCountry.FindStringSubmatch(clean); m != nil {
		res.CountryCode = m[1]
	}
	if m := reFDXBNation.FindStringSubmatch(clean); m != nil {
		res.NationalCode = strings.TrimSpace(m[1])
	}
	if res.AnimalID == "" && res.CountryCode != "" && res.NationalCode != "" {
		res.AnimalID = res.CountryCode + "-" + res.NationalCode
	}

	res.Found = res.AnimalID != "" && !reFDXBFail.MatchString(clean)
	switch {
	case !res.Online:
		res.Found = false
		res.Notes = append(res.Notes, "client reports no reachable Proxmark — the report reflects the client only; check the USB/usbipd binding and that client and device firmware versions match")
	case strings.TrimSpace(clean) == "":
		res.Notes = append(res.Notes, "empty report — the command produced no output")
	case !res.Found:
		res.Notes = append(res.Notes, "no FDX-B credential read — nothing in range, or a non-FDX-B LF type; try pm3_lf_search")
	}
	return res
}
