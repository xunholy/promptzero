// t55xx.go — parse the Iceman client's `lf t55xx detect` report into a
// structured T55xx configuration summary.
//
// # Honesty posture
//
// Only well-known Iceman line shapes are extracted; anything else stays in
// the verbatim report. Found is true only when a Block0 or chip-type line
// was reported and the client did not say detection failed. The patterns
// come from the stable Proxmark3 Iceman output and have not been validated
// against a live Proxmark5. This is a read of the configuration block only —
// no password attack, dump, wipe, or write.
package pm3

import (
	"regexp"
	"strings"
)

// T55xxInfo is the structured view of an `lf t55xx detect` report.
type T55xxInfo struct {
	Online bool `json:"online"`
	// Found is true only when a T55xx configuration was reported.
	Found bool `json:"found"`
	// ChipType is the reported chip family (e.g. "T55x7").
	ChipType string `json:"chip_type,omitempty"`
	// Modulation is the reported modulation (e.g. "ASK", "FSK1").
	Modulation string `json:"modulation,omitempty"`
	// BitRate is the reported bit-rate line (e.g. "2 - RF/32").
	BitRate string `json:"bit_rate,omitempty"`
	// Block0 is the configuration block as reported (e.g. "0x00148040").
	Block0 string `json:"block0,omitempty"`
	// PasswordSet is non-nil when the report states whether a password is set.
	PasswordSet *bool `json:"password_set,omitempty"`
	// Notes carries parser caveats.
	Notes []string `json:"notes,omitempty"`
	// Report is the verbatim client output.
	Report string `json:"report"`
}

var (
	reT55Chip = regexp.MustCompile(`(?im)^\W*Chip\s*type\W*[:.]+\s*(\S.*?)\s*$`)
	reT55Mod  = regexp.MustCompile(`(?im)^\W*Modulation\W*[:.]+\s*(\S.*?)\s*$`)
	reT55Rate = regexp.MustCompile(`(?im)^\W*Bit\s*rate\W*[:.]+\s*(\S.*?)\s*$`)
	reT55Blk0 = regexp.MustCompile(`(?im)^\W*Block0\W*[:.]+\s*(0x[0-9A-Fa-f]{8})`)
	reT55Pass = regexp.MustCompile(`(?im)^\W*Password\s*set\W*[:.]+\s*(Yes|No)\b`)
	reT55Fail = regexp.MustCompile(`(?i)could not detect|failed to detect|no tag found|timeout|can't select`)
)

// ParseT55xx structures `lf t55xx detect` output. It is total: any input
// yields a result with Report set.
func ParseT55xx(raw string) T55xxInfo {
	clean := reANSI.ReplaceAllString(raw, "")
	res := T55xxInfo{Online: !LooksOffline(clean), Report: raw}

	if m := reT55Chip.FindStringSubmatch(clean); m != nil {
		res.ChipType = m[1]
	}
	if m := reT55Mod.FindStringSubmatch(clean); m != nil {
		res.Modulation = m[1]
	}
	if m := reT55Rate.FindStringSubmatch(clean); m != nil {
		res.BitRate = m[1]
	}
	if m := reT55Blk0.FindStringSubmatch(clean); m != nil {
		res.Block0 = "0x" + strings.ToUpper(m[1][2:])
	}
	if m := reT55Pass.FindStringSubmatch(clean); m != nil {
		v := strings.EqualFold(m[1], "yes")
		res.PasswordSet = &v
	}

	res.Found = (res.Block0 != "" || res.ChipType != "") && !reT55Fail.MatchString(clean)
	switch {
	case !res.Online:
		res.Found = false
		res.Notes = append(res.Notes, "client reports no reachable Proxmark — the report reflects the client only; check the USB/usbipd binding and that client and device firmware versions match")
	case strings.TrimSpace(clean) == "":
		res.Notes = append(res.Notes, "empty report — the command produced no output")
	case !res.Found:
		res.Notes = append(res.Notes, "no T55xx tag detected — nothing in range, a password-protected tag, or a non-T55xx type; try pm3_lf_search")
	}
	return res
}
