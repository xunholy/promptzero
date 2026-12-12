// tune.go — parse the Iceman client's `hw tune` antenna report into a
// structured LF/HF antenna health summary.
//
// # Honesty posture
//
// Only lines pairing a voltage with a frequency under an LF or HF label are
// extracted; anything else stays in the verbatim report. Status flags are set
// only when the client printed an explicit verdict. The patterns come from the
// stable Proxmark3 Iceman output and have not been validated against a live
// Proxmark5. Read-only: no tag is addressed and nothing is written.
package pm3

import (
	"regexp"
	"strconv"
	"strings"
)

// AntennaReading is one voltage/frequency measurement from `hw tune`.
type AntennaReading struct {
	Volts float64 `json:"volts"`
	// FreqKHz is the measurement frequency normalised to kHz.
	FreqKHz float64 `json:"freq_khz"`
	// Optimal marks the reading the client labelled as optimal.
	Optimal bool `json:"optimal,omitempty"`
}

// TuneInfo is the structured view of an `hw tune` report.
type TuneInfo struct {
	Online bool `json:"online"`
	// LF holds the low-frequency antenna readings, in report order.
	LF []AntennaReading `json:"lf,omitempty"`
	// HF holds the high-frequency antenna readings, in report order.
	HF []AntennaReading `json:"hf,omitempty"`
	// LFStatus / HFStatus are "ok" or "unusable" only when the client said so.
	LFStatus string `json:"lf_status,omitempty"`
	HFStatus string `json:"hf_status,omitempty"`
	// Notes carries parser caveats.
	Notes []string `json:"notes,omitempty"`
	// Report is the verbatim client output.
	Report string `json:"report"`
}

var reTuneReading = regexp.MustCompile(`(?i)(\d+(?:\.\d+)?)\s*V\s*-\s*(\d+(?:\.\d+)?)\s*(kHz|MHz)`)

// ParseTune structures `hw tune` output. It is total: any input yields a
// result with Report set.
func ParseTune(raw string) TuneInfo {
	clean := reANSI.ReplaceAllString(raw, "")
	res := TuneInfo{Online: !LooksOffline(clean), Report: raw}

	for _, line := range strings.Split(clean, "\n") {
		low := strings.ToLower(line)
		isLF := strings.Contains(low, "lf")
		isHF := strings.Contains(low, "hf")
		if isLF == isHF {
			continue
		}
		if m := reTuneReading.FindStringSubmatch(line); m != nil {
			v, err1 := strconv.ParseFloat(m[1], 64)
			f, err2 := strconv.ParseFloat(m[2], 64)
			if err1 != nil || err2 != nil {
				continue
			}
			if strings.EqualFold(m[3], "MHz") {
				f *= 1000
			}
			r := AntennaReading{Volts: v, FreqKHz: f, Optimal: strings.Contains(low, "optimal")}
			if isLF {
				res.LF = append(res.LF, r)
			} else {
				res.HF = append(res.HF, r)
			}
			continue
		}
		status := ""
		switch {
		case strings.Contains(low, "unusable"):
			status = "unusable"
		case strings.Contains(low, "antenna is ok"):
			status = "ok"
		}
		if status != "" {
			if isLF {
				res.LFStatus = status
			} else {
				res.HFStatus = status
			}
		}
	}

	switch {
	case !res.Online:
		res.Notes = append(res.Notes, "client reports no reachable Proxmark — the report reflects the client only; check the USB/usbipd binding and that client and device firmware versions match")
	case strings.TrimSpace(clean) == "":
		res.Notes = append(res.Notes, "empty report — the command produced no output")
	case len(res.LF) == 0 && len(res.HF) == 0:
		res.Notes = append(res.Notes, "no antenna readings parsed — see the verbatim report")
	}
	return res
}
