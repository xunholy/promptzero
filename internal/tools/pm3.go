// pm3.go — native Proxmark (PM3 RDV4/Easy + PM5) integration Specs,
// milestone 1: device identity + read-only recon. Each Spec shells out to
// the operator-installed Iceman `pm3` client via internal/pm3 and surfaces
// the parsed result.
//
// Wrap-vs-native: native — PromptZero owns the invocation, parsing, risk
// gating and audit; the `pm3` client is the maintained firmware contract
// we drive, not a third-party MCP we federate. This is the architecture
// chosen for "all Proxmark features in our own model" (see the pm3_*
// roadmap in docs/catalog/gap-analysis.md).
//
// Risk tiers follow the house convention (see internal/risk):
//   - pm3_hw_status / pm3_hw_version — Low: device queries, no tag field
//     is energised (analogous to gpio_read / device info).
//   - pm3_lf_search / pm3_hf_search / pm3_hf_14a_info /
//     pm3_hf_mfu_info / pm3_hf_15_info / pm3_hf_14b_info / pm3_hf_iclass_info / pm3_lf_t55xx_detect / pm3_hf_felica_info / pm3_hw_tune / pm3_lf_hid_read / pm3_lf_em410x_read / pm3_lf_indala_read / pm3_lf_awid_read / pm3_lf_paradox_read / pm3_lf_pyramid_read / pm3_lf_viking_read / pm3_lf_fdxb_read / pm3_lf_ioprox_read / pm3_lf_jablotron_read / pm3_lf_nexwatch_read / pm3_lf_gproxii_read / pm3_lf_gallagher_read / pm3_lf_keri_read / pm3_lf_noralsy_read / pm3_lf_securakey_read / pm3_lf_visa2000_read / pm3_lf_pac_read / pm3_lf_presco_read / pm3_lf_idteck_read / pm3_lf_motorola_read / pm3_lf_nedap_read / pm3_lf_cotag_read / pm3_hf_mfdes_info / pm3_hf_mfp_info / pm3_hf_legic_info / pm3_hf_topaz_read / pm3_hf_mf_info / pm3_lf_em4x05_info — Medium: energise the LF/HF antenna
//     field to interrogate an unknown credential (exactly the tier of the
//     Flipper rfid_read / nfc_detect reads). No clone, no write, no attack.
//
// Binary/port resolution: PROMPTZERO_PM3_BIN (default "pm3" on PATH) and
// PROMPTZERO_PM3_PORT (default empty → client auto-detect), with an
// optional per-call "port" override.
package tools

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/xunholy/promptzero/internal/pm3"
	"github.com/xunholy/promptzero/internal/risk"
)

func init() { //nolint:gochecknoinits
	Register(pm3HWStatusSpec)
	Register(pm3HWVersionSpec)
	Register(pm3LFSearchSpec)
	Register(pm3HFSearchSpec)
	Register(pm3HF14AInfoSpec)
	Register(pm3HFMFUInfoSpec)
	Register(pm3HF15InfoSpec)
	Register(pm3HF14BInfoSpec)
	Register(pm3HFICLASSInfoSpec)
	Register(pm3LFT55xxDetectSpec)
	Register(pm3HFFeliCaInfoSpec)
	Register(pm3HWTuneSpec)
	Register(pm3LFHIDReadSpec)
	Register(pm3LFEM410xReadSpec)
	Register(pm3LFIndalaReadSpec)
	Register(pm3LFAWIDReadSpec)
	Register(pm3LFParadoxReadSpec)
	Register(pm3LFPyramidReadSpec)
	Register(pm3LFVikingReadSpec)
	Register(pm3LFFDXBReadSpec)
	Register(pm3LFIOProxReadSpec)
	Register(pm3LFJablotronReadSpec)
	Register(pm3LFNexWatchReadSpec)
	Register(pm3LFGProxIIReadSpec)
	Register(pm3LFGallagherReadSpec)
	Register(pm3LFKeriReadSpec)
	Register(pm3LFNoralsyReadSpec)
	Register(pm3LFSecurakeyReadSpec)
	Register(pm3LFVisa2000ReadSpec)
	Register(pm3LFPACReadSpec)
	Register(pm3LFPrescoReadSpec)
	Register(pm3LFIdteckReadSpec)
	Register(pm3LFMotorolaReadSpec)
	Register(pm3LFNedapReadSpec)
	Register(pm3LFCotagReadSpec)
	Register(pm3HFMFDesInfoSpec)
	Register(pm3HFMFPInfoSpec)
	Register(pm3HFLegicInfoSpec)
	Register(pm3HFTopazReadSpec)
	Register(pm3HFMFInfoSpec)
	Register(pm3LFEM4x05InfoSpec)
}

// pm3PortSchema is the shared optional per-call port override.
const pm3PortSchema = `{
	"type":"object",
	"properties":{
		"port":{"type":"string","description":"Local serial device of the Proxmark (e.g. /dev/ttyACM0, /dev/serial/by-id/..., COM5). Optional — overrides PROMPTZERO_PM3_PORT; empty lets the Iceman client auto-detect the attached device. Serial devices only: network/Bluetooth transports (tcp:/udp:/bt:) are rejected."}
	}
}`

// pm3ClientFromArgs builds a client from env defaults plus an optional
// per-call port override.
func pm3ClientFromArgs(p map[string]any) *pm3.Client {
	c := pm3.NewClient()
	if port := strings.TrimSpace(str(p, "port")); port != "" {
		c.Port = port
	}
	return c
}

// pm3NotInstalledMsg is returned when the client binary is absent, so the
// operator fixes the host toolchain rather than suspecting the device.
const pm3NotInstalledMsg = "pm3 client not found — install the Iceman Proxmark client " +
	"(https://github.com/RfidResearchGroup/proxmark3) and ensure `pm3` is on PATH, " +
	"or set PROMPTZERO_PM3_BIN to its absolute path"

// pm3Exec runs one command, mapping the not-installed case to a friendly
// message and otherwise returning (output, nil) — in-band command errors
// stay in the output for the caller's parser (the pm3 client reports many
// failures while exiting zero).
func pm3Exec(ctx context.Context, c *pm3.Client, tool, command string) (string, error) {
	out, err := c.Exec(ctx, command)
	if err != nil {
		if errors.Is(err, pm3.ErrClientNotFound) {
			return "", fmt.Errorf("%s: %s", tool, pm3NotInstalledMsg)
		}
		// A non-zero exit still carries useful output; surface both.
		if out != "" {
			return out, fmt.Errorf("%s: %w", tool, err)
		}
		return "", fmt.Errorf("%s: %w", tool, err)
	}
	return out, nil
}

// --- pm3_hw_version ----------------------------------------------------

var pm3HWVersionSpec = Spec{
	Name: "pm3_hw_version",
	Description: "Identify an attached **Proxmark** (via the Iceman `pm3` client's `hw version`) — generation " +
		"(**Proxmark3** RDV4/Easy vs **Proxmark5**), chip, client/firmware/bootrom versions, and the RF bands the " +
		"loaded FPGA images expose (**LF** 125/134 kHz, **HF** 13.56 MHz, **UHF** 860–960 MHz — UHF is new on the " +
		"PM5). This is the first call to make against a freshly-connected device: it establishes what the hardware " +
		"can do before any band-specific command is attempted.\n\n" +
		"No confidently-wrong output: generation is inferred from the chip/hardware line (AT91SAM7S → PM3, " +
		"AT32F435 → PM5) and falls back to `unknown` with the raw banner preserved when unrecognised; UHF is " +
		"reported **only** when an explicit UHF image line is present, never assumed from a PM5 guess. PM5 " +
		"detection is flagged **provisional** in the output notes because the PM5 ships on beta firmware whose " +
		"banner has not been validated against a live device here. Read-only device query — no tag field is " +
		"energised, so it is Low risk. Requires the Iceman `pm3` client on the host (PROMPTZERO_PM3_BIN / " +
		"PROMPTZERO_PM3_PORT, optional per-call `port`).\n\n" +
		"Source: native Proxmark integration milestone 1 (docs/catalog/gap-analysis.md pm3_* family).",
	Schema:    json.RawMessage(pm3PortSchema),
	Required:  nil,
	Risk:      risk.Low,
	Group:     GroupHostTools,
	AgentOnly: false,
	Handler:   pm3HWVersionHandler,
}

func pm3HWVersionHandler(ctx context.Context, _ *Deps, p map[string]any) (string, error) {
	c := pm3ClientFromArgs(p)
	out, err := pm3Exec(ctx, c, "pm3_hw_version", "hw version")
	if err != nil && out == "" {
		return "", err
	}
	info := pm3.ParseVersion(out)
	body, _ := json.MarshalIndent(info, "", "  ")
	return string(body), nil
}

// --- pm3_hw_status -----------------------------------------------------

var pm3HWStatusSpec = Spec{
	Name: "pm3_hw_status",
	Description: "Report the runtime status of an attached **Proxmark** (via the Iceman `pm3` client's `hw " +
		"status`) — the client's self-check dump (flash, SIM module, FPGA, LF/HF field, button, etc.) plus a " +
		"derived `online` flag. Use it to confirm the client is actually talking to the device (vs an offline " +
		"client session) before running recon.\n\n" +
		"The `hw status` banner is a loose, firmware-dependent key/value dump; rather than over-parse a format " +
		"that shifts across (especially beta PM5) firmware, this preserves the raw text and asserts only the " +
		"robustly-detectable `online` condition — a client that cannot reach the device is reported offline with " +
		"a note, never as healthy. Read-only device query, no tag field energised — Low risk. Requires the " +
		"Iceman `pm3` client on the host.\n\n" +
		"Source: native Proxmark integration milestone 1 (docs/catalog/gap-analysis.md pm3_* family).",
	Schema:    json.RawMessage(pm3PortSchema),
	Required:  nil,
	Risk:      risk.Low,
	Group:     GroupHostTools,
	AgentOnly: false,
	Handler:   pm3HWStatusHandler,
}

func pm3HWStatusHandler(ctx context.Context, _ *Deps, p map[string]any) (string, error) {
	c := pm3ClientFromArgs(p)
	out, err := pm3Exec(ctx, c, "pm3_hw_status", "hw status")
	if err != nil && out == "" {
		return "", err
	}
	res := pm3.ParseStatus(out)
	body, _ := json.MarshalIndent(res, "", "  ")
	return string(body), nil
}

// --- pm3_lf_search -----------------------------------------------------

var pm3LFSearchSpec = Spec{
	Name: "pm3_lf_search",
	Description: "Search for a **low-frequency (125/134 kHz) RFID tag** on an attached Proxmark (the Iceman " +
		"client's `lf search`) and return the raw demodulation/identification report. Energises the LF antenna " +
		"field and tries every LF demodulator the firmware knows (EM4100, HID Prox, Indala, AWID, ioProx, FDX-B, " +
		"T55xx config, …) to identify an unknown credential — the Proxmark counterpart to the Flipper `rfid_read` " +
		"recon read.\n\n" +
		"This **energises the RF field** to interrogate whatever tag is in range, so it is **Medium** risk (same " +
		"tier as the Flipper LF/NFC reads): it reads only — it does **not** clone, write a blank, or transmit an " +
		"attack. Output is a structured envelope (online/found, technologies, EM410x ID) plus the client's verbatim report; PromptZero does not re-interpret the demod result further " +
		"(the project's offline decoders — em4100_decode, rfid_pacs_decode, ioprox_decode, t5577_config_decode, " +
		"… — can structure the recovered block). Requires the Iceman `pm3` client on the host.\n\n" +
		"Source: native Proxmark integration milestone 1 (docs/catalog/gap-analysis.md pm3_* family).",
	Schema:    json.RawMessage(pm3PortSchema),
	Required:  nil,
	Risk:      risk.Medium,
	Group:     GroupHostTools,
	AgentOnly: false,
	Handler:   pm3LFSearchHandler,
}

func pm3LFSearchHandler(ctx context.Context, _ *Deps, p map[string]any) (string, error) {
	return pm3SearchHandler(ctx, p, "pm3_lf_search", "lf search")
}

// --- pm3_hf_search -----------------------------------------------------

var pm3HFSearchSpec = Spec{
	Name: "pm3_hf_search",
	Description: "Search for a **high-frequency (13.56 MHz) contactless tag** on an attached Proxmark (the Iceman " +
		"client's `hf search`) and return the raw identification report. Energises the HF field and probes the " +
		"ISO14443-A/B, ISO15693, iCLASS/Picopass, FeliCa and Topaz families to identify an unknown card — the " +
		"Proxmark counterpart to the Flipper `nfc_detect` recon read.\n\n" +
		"This **energises the RF field** to interrogate whatever card is in range, so it is **Medium** risk (same " +
		"tier as the Flipper NFC reads): it reads only — it does **not** clone, write, emulate, or run a key-" +
		"recovery attack. Output is a structured envelope (online/found, technologies, UID/ATQA/SAK) plus the client's verbatim report; the project's offline decoders " +
		"(nfc_iso14443a_identify, nfc_felica_decode, iclass_*, mifare_classic_parse, …) can structure what it " +
		"recovers. Requires the Iceman `pm3` client on the host.\n\n" +
		"Source: native Proxmark integration milestone 1 (docs/catalog/gap-analysis.md pm3_* family).",
	Schema:    json.RawMessage(pm3PortSchema),
	Required:  nil,
	Risk:      risk.Medium,
	Group:     GroupHostTools,
	AgentOnly: false,
	Handler:   pm3HFSearchHandler,
}

func pm3HFSearchHandler(ctx context.Context, _ *Deps, p map[string]any) (string, error) {
	return pm3SearchHandler(ctx, p, "pm3_hf_search", "hf search")
}

// pm3SearchHandler is the shared body for the lf/hf search recon tools. It
// returns the structured pm3.SearchResult: online/found flags (so the agent
// can tell "no tag" from "no device"), any identifiers the parser could
// confirm, and the verbatim client report.
func pm3SearchHandler(ctx context.Context, p map[string]any, tool, command string) (string, error) {
	c := pm3ClientFromArgs(p)
	out, err := pm3Exec(ctx, c, tool, command)
	if err != nil && out == "" {
		return "", err
	}
	body, _ := json.MarshalIndent(pm3.ParseSearch(out), "", "  ")
	return string(body), nil
}

// --- pm3_hf_14a_info ---------------------------------------------------

var pm3HF14AInfoSpec = Spec{
	Name: "pm3_hf_14a_info",
	Description: "Read the **ISO14443-A card details** of a tag on an attached Proxmark (the Iceman client's `hf 14a " +
		"info`) — UID, ATQA, SAK, the client's \"possible types\" guess, its PRNG assessment (weak/hard — a weak PRNG " +
		"is relevant to MIFARE Classic key recovery) and any detected magic-card (Gen1a/Gen2/…) capability. Use it " +
		"after `pm3_hf_search` has shown an ISO14443-A card, or directly when the card family is already known.\n\n" +
		"This **energises the HF field** and selects the card, so it is **Medium** risk (same tier as `pm3_hf_search` " +
		"and the Flipper `nfc_detect`): it reads only — no clone, write, emulate, or key-recovery attack. Output is a " +
		"structured envelope (online/found, UID/ATQA/SAK, possible types, prng, magic) plus the verbatim report; " +
		"`found` is true only when a UID was reported and the select did not fail. Parser patterns follow stable " +
		"Iceman output and are not validated against a live Proxmark5. Pair with `nfc_iso14443a_identify` to decode " +
		"ATQA/SAK offline. Requires the Iceman `pm3` client on the host.\n\n" +
		"Source: native Proxmark integration (docs/catalog/gap-analysis.md pm3_* family).",
	Schema:    json.RawMessage(pm3PortSchema),
	Required:  nil,
	Risk:      risk.Medium,
	Group:     GroupHostTools,
	AgentOnly: false,
	Handler:   pm3HF14AInfoHandler,
}

func pm3HF14AInfoHandler(ctx context.Context, _ *Deps, p map[string]any) (string, error) {
	c := pm3ClientFromArgs(p)
	out, err := pm3Exec(ctx, c, "pm3_hf_14a_info", "hf 14a info")
	if err != nil && out == "" {
		return "", err
	}
	body, _ := json.MarshalIndent(pm3.ParseISO14443A(out), "", "  ")
	return string(body), nil
}

// --- pm3_hf_mfu_info ---------------------------------------------------

var pm3HFMFUInfoSpec = Spec{
	Name: "pm3_hf_mfu_info",
	Description: "Read the **MIFARE Ultralight / NTAG tag details** of a tag on an attached Proxmark (the Iceman " +
		"client's `hf mfu info`) — tag type (e.g. NTAG 215), UID, manufacturer and lock bytes. Use it after " +
		"`pm3_hf_14a_info` or `pm3_hf_search` shows an Ultralight/NTAG-class card (SAK 00).\n\n" +
		"This **energises the HF field** and selects the tag, so it is **Medium** risk (same tier as " +
		"`pm3_hf_14a_info`): it reads only — no dump, write, emulate, password attack, or clone. Output is a " +
		"structured envelope (online/found, type, UID, manufacturer, lock) plus the verbatim report; `found` is " +
		"true only when a UID was reported and the select did not fail. Parser patterns follow stable Iceman " +
		"output and are not validated against a live Proxmark5. Requires the Iceman `pm3` client on the host.\n\n" +
		"Source: native Proxmark integration (docs/catalog/gap-analysis.md pm3_* family).",
	Schema:    json.RawMessage(pm3PortSchema),
	Required:  nil,
	Risk:      risk.Medium,
	Group:     GroupHostTools,
	AgentOnly: false,
	Handler:   pm3HFMFUInfoHandler,
}

func pm3HFMFUInfoHandler(ctx context.Context, _ *Deps, p map[string]any) (string, error) {
	c := pm3ClientFromArgs(p)
	out, err := pm3Exec(ctx, c, "pm3_hf_mfu_info", "hf mfu info")
	if err != nil && out == "" {
		return "", err
	}
	body, _ := json.MarshalIndent(pm3.ParseMifareUltralight(out), "", "  ")
	return string(body), nil
}

// --- pm3_hf_15_info ----------------------------------------------------

var pm3HF15InfoSpec = Spec{
	Name: "pm3_hf_15_info",
	Description: "Read the **ISO15693 (vicinity) tag details** of a tag on an attached Proxmark (the Iceman client's " +
		"`hf 15 info`) — UID, chip-family TYPE guess and manufacturer. Use it after `pm3_hf_search` shows an " +
		"ISO14443-B card.\n\n" +
		"This **energises the HF field**, so it is **Medium** risk (same tier as `pm3_hf_14a_info`): it reads only " +
		"— no dump, write, emulate, password attack, or clone. Output is a structured envelope (online/found, UID, " +
		"ATQB) plus the verbatim report; `found` is true only when a UID was reported and the client " +
		"did not say no tag was found. Parser patterns follow stable Iceman output and are not validated against a " +
		"live Proxmark5. Requires the Iceman `pm3` client on the host.\n\n" +
		"Source: native Proxmark integration (docs/catalog/gap-analysis.md pm3_* family).",
	Schema:    json.RawMessage(pm3PortSchema),
	Required:  nil,
	Risk:      risk.Medium,
	Group:     GroupHostTools,
	AgentOnly: false,
	Handler:   pm3HF15InfoHandler,
}

func pm3HF15InfoHandler(ctx context.Context, _ *Deps, p map[string]any) (string, error) {
	c := pm3ClientFromArgs(p)
	out, err := pm3Exec(ctx, c, "pm3_hf_15_info", "hf 15 info")
	if err != nil && out == "" {
		return "", err
	}
	body, _ := json.MarshalIndent(pm3.ParseISO15693(out), "", "  ")
	return string(body), nil
}

// --- pm3_hf_14b_info ----------------------------------------------------

var pm3HF14BInfoSpec = Spec{
	Name: "pm3_hf_14b_info",
	Description: "Read the **ISO14443-B card details** of a tag on an attached Proxmark (the Iceman client's " +
		"`hf 14b info`) — UID and ATQB. Use it after `pm3_hf_search` shows an " +
		"ISO14443-B card.\n\n" +
		"This **energises the HF field**, so it is **Medium** risk (same tier as `pm3_hf_14a_info`): it reads only " +
		"— no dump, write, emulate, password attack, or clone. Output is a structured envelope (online/found, UID, " +
		"ATQB) plus the verbatim report; `found` is true only when a UID was reported and the client " +
		"did not say no tag was found. Parser patterns follow stable Iceman output and are not validated against a " +
		"live Proxmark5. Requires the Iceman `pm3` client on the host.\n\n" +
		"Source: native Proxmark integration (docs/catalog/gap-analysis.md pm3_* family).",
	Schema:    json.RawMessage(pm3PortSchema),
	Required:  nil,
	Risk:      risk.Medium,
	Group:     GroupHostTools,
	AgentOnly: false,
	Handler:   pm3HF14BInfoHandler,
}

func pm3HF14BInfoHandler(ctx context.Context, _ *Deps, p map[string]any) (string, error) {
	c := pm3ClientFromArgs(p)
	out, err := pm3Exec(ctx, c, "pm3_hf_14b_info", "hf 14b info")
	if err != nil && out == "" {
		return "", err
	}
	body, _ := json.MarshalIndent(pm3.ParseISO14443B(out), "", "  ")
	return string(body), nil
}

// --- pm3_hf_iclass_info -------------------------------------------------

var pm3HFICLASSInfoSpec = Spec{
	Name: "pm3_hf_iclass_info",
	Description: "Read the **HID iCLASS card details** of a tag on an attached Proxmark (the Iceman client's " +
		"`hf iclass info`) — CSN and configuration block. Use it after `pm3_hf_search` shows an " +
		"iCLASS card.\n\n" +
		"This **energises the HF field**, so it is **Medium** risk (same tier as `pm3_hf_14a_info`): it reads only " +
		"the public CSN/config blocks — no key recovery, dump, write, emulate, or clone. Output is a structured " +
		"envelope (online/found, CSN, config) plus the verbatim report; `found` is true only when a CSN was " +
		"reported and the client did not say no tag was found. Parser patterns follow stable Iceman output and " +
		"are not validated against a live Proxmark5. Requires the Iceman `pm3` client on the host.\n\n" +
		"Source: native Proxmark integration (docs/catalog/gap-analysis.md pm3_* family).",
	Schema:    json.RawMessage(pm3PortSchema),
	Required:  nil,
	Risk:      risk.Medium,
	Group:     GroupHostTools,
	AgentOnly: false,
	Handler:   pm3HFICLASSInfoHandler,
}

func pm3HFICLASSInfoHandler(ctx context.Context, _ *Deps, p map[string]any) (string, error) {
	c := pm3ClientFromArgs(p)
	out, err := pm3Exec(ctx, c, "pm3_hf_iclass_info", "hf iclass info")
	if err != nil && out == "" {
		return "", err
	}
	body, _ := json.MarshalIndent(pm3.ParseICLASS(out), "", "  ")
	return string(body), nil
}

// --- pm3_lf_t55xx_detect ------------------------------------------------

var pm3LFT55xxDetectSpec = Spec{
	Name: "pm3_lf_t55xx_detect",
	Description: "Read the **T55xx configuration** of a low-frequency tag on an attached Proxmark (the Iceman " +
		"client's `lf t55xx detect`) — chip type, modulation, bit rate, Block0 and whether a password is set. " +
		"Use it after `pm3_lf_search` shows a T55xx / unknown LF tag.\n\n" +
		"This **energises the LF field**, so it is **Medium** risk (same tier as `pm3_lf_search`): it reads only " +
		"the configuration block — no password attack, dump, wipe, write, emulate, or clone. Output is a " +
		"structured envelope (online/found, chip type, modulation, bit rate, Block0, password_set) plus the " +
		"verbatim report; `found` is true only when a configuration was reported and the client did not say " +
		"detection failed. Parser patterns follow stable Iceman output and are not validated against a live " +
		"Proxmark5. Requires the Iceman `pm3` client on the host.\n\n" +
		"Source: native Proxmark integration (docs/catalog/gap-analysis.md pm3_* family).",
	Schema:    json.RawMessage(pm3PortSchema),
	Required:  nil,
	Risk:      risk.Medium,
	Group:     GroupHostTools,
	AgentOnly: false,
	Handler:   pm3LFT55xxDetectHandler,
}

func pm3LFT55xxDetectHandler(ctx context.Context, _ *Deps, p map[string]any) (string, error) {
	c := pm3ClientFromArgs(p)
	out, err := pm3Exec(ctx, c, "pm3_lf_t55xx_detect", "lf t55xx detect")
	if err != nil && out == "" {
		return "", err
	}
	body, _ := json.MarshalIndent(pm3.ParseT55xx(out), "", "  ")
	return string(body), nil
}

// --- pm3_hf_felica_info -------------------------------------------------

var pm3HFFeliCaInfoSpec = Spec{
	Name: "pm3_hf_felica_info",
	Description: "Read the **FeliCa card details** of a tag on an attached Proxmark (the Iceman client's " +
		"`hf felica info`) — IDm and PMm. Use it after `pm3_hf_search` shows a FeliCa card.\n\n" +
		"This **energises the HF field**, so it is **Medium** risk (same tier as `pm3_hf_14a_info`): it reads only " +
		"— no dump, write, emulate, or clone. Output is a structured envelope (online/found, IDm, PMm) plus the " +
		"verbatim report; `found` is true only when an 8-byte IDm was reported and the client did not say no tag " +
		"was found. Parser patterns follow stable Iceman output and are not validated against a live Proxmark5. " +
		"Pair with `nfc_felica_decode` for offline decoding. Requires the Iceman `pm3` client on the host.\n\n" +
		"Source: native Proxmark integration (docs/catalog/gap-analysis.md pm3_* family).",
	Schema:    json.RawMessage(pm3PortSchema),
	Required:  nil,
	Risk:      risk.Medium,
	Group:     GroupHostTools,
	AgentOnly: false,
	Handler:   pm3HFFeliCaInfoHandler,
}

func pm3HFFeliCaInfoHandler(ctx context.Context, _ *Deps, p map[string]any) (string, error) {
	c := pm3ClientFromArgs(p)
	out, err := pm3Exec(ctx, c, "pm3_hf_felica_info", "hf felica info")
	if err != nil && out == "" {
		return "", err
	}
	body, _ := json.MarshalIndent(pm3.ParseFeliCa(out), "", "  ")
	return string(body), nil
}

// --- pm3_hw_tune --------------------------------------------------------

var pm3HWTuneSpec = Spec{
	Name: "pm3_hw_tune",
	Description: "Measure the **LF/HF antenna health** of an attached Proxmark (the Iceman client's `hw tune`) — " +
		"antenna voltage at 125/134 kHz and 13.56 MHz plus the client's OK/unusable verdict. Use it to diagnose " +
		"weak or failed reads before blaming the tag.\n\n" +
		"This **briefly energises the LF and HF antennas** (no tag is addressed), so it is **Medium** risk, the same " +
		"tier as the other field-energising reads. Output is a structured envelope (per-band readings, optimal " +
		"point, status) plus the verbatim report. Parser patterns follow stable Iceman output and are not " +
		"validated against a live Proxmark5. Requires the Iceman `pm3` client on the host.\n\n" +
		"Source: native Proxmark integration (docs/catalog/gap-analysis.md pm3_* family).",
	Schema:    json.RawMessage(pm3PortSchema),
	Required:  nil,
	Risk:      risk.Medium,
	Group:     GroupHostTools,
	AgentOnly: false,
	Handler:   pm3HWTuneHandler,
}

func pm3HWTuneHandler(ctx context.Context, _ *Deps, p map[string]any) (string, error) {
	c := pm3ClientFromArgs(p)
	out, err := pm3Exec(ctx, c, "pm3_hw_tune", "hw tune")
	if err != nil && out == "" {
		return "", err
	}
	body, _ := json.MarshalIndent(pm3.ParseTune(out), "", "  ")
	return string(body), nil
}

// --- pm3_lf_hid_read ----------------------------------------------------

var pm3LFHIDReadSpec = Spec{
	Name: "pm3_lf_hid_read",
	Description: "Read the **HID Prox credential** of a tag on an attached Proxmark (the Iceman client's " +
		"`lf hid reader`) — wiegand format, facility code, card number and raw value. Use it after " +
		"`pm3_lf_search` shows an HID Prox tag.\n\n" +
		"This **energises the LF field**, so it is **Medium** risk (same tier as `pm3_lf_search`): it reads only " +
		"— no clone, write, emulate, or brute force. Output is a structured envelope (online/found, format, raw, " +
		"bits, facility_code, card_number, parity) plus the verbatim report; `found` is true only when a " +
		"credential was reported and the client did not say no tag was found. Parser patterns follow stable " +
		"Iceman output and are not validated against a live Proxmark5. Requires the Iceman `pm3` client on the " +
		"host.\n\n" +
		"Source: native Proxmark integration (docs/catalog/gap-analysis.md pm3_* family).",
	Schema:    json.RawMessage(pm3PortSchema),
	Required:  nil,
	Risk:      risk.Medium,
	Group:     GroupHostTools,
	AgentOnly: false,
	Handler:   pm3LFHIDReadHandler,
}

func pm3LFHIDReadHandler(ctx context.Context, _ *Deps, p map[string]any) (string, error) {
	c := pm3ClientFromArgs(p)
	out, err := pm3Exec(ctx, c, "pm3_lf_hid_read", "lf hid reader")
	if err != nil && out == "" {
		return "", err
	}
	body, _ := json.MarshalIndent(pm3.ParseHIDProx(out), "", "  ")
	return string(body), nil
}

// --- pm3_lf_em410x_read -------------------------------------------------

var pm3LFEM410xReadSpec = Spec{
	Name: "pm3_lf_em410x_read",
	Description: "Read the **EM410x ID** of a tag on an attached Proxmark (the Iceman client's " +
		"`lf em 410x reader`) — the 5-byte ID (13 hex digits for XL) and RF clock. Use it after " +
		"`pm3_lf_search` shows an EM410x tag.\n\n" +
		"This **energises the LF field**, so it is **Medium** risk (same tier as `pm3_lf_search`): it reads only " +
		"— no clone, write, emulate, or brute force. Output is a structured envelope (online/found, id, xl, rf) " +
		"plus the verbatim report; `found` is true only when an ID was reported and the client did not say no " +
		"tag was found. Parser patterns follow stable Iceman output and are not validated against a live " +
		"Proxmark5. Requires the Iceman `pm3` client on the host.\n\n" +
		"Source: native Proxmark integration (docs/catalog/gap-analysis.md pm3_* family).",
	Schema:    json.RawMessage(pm3PortSchema),
	Required:  nil,
	Risk:      risk.Medium,
	Group:     GroupHostTools,
	AgentOnly: false,
	Handler:   pm3LFEM410xReadHandler,
}

func pm3LFEM410xReadHandler(ctx context.Context, _ *Deps, p map[string]any) (string, error) {
	c := pm3ClientFromArgs(p)
	out, err := pm3Exec(ctx, c, "pm3_lf_em410x_read", "lf em 410x reader")
	if err != nil && out == "" {
		return "", err
	}
	body, _ := json.MarshalIndent(pm3.ParseEM410x(out), "", "  ")
	return string(body), nil
}

// --- pm3_lf_indala_read -------------------------------------------------

var pm3LFIndalaReadSpec = Spec{
	Name: "pm3_lf_indala_read",
	Description: "Read the **Indala (Motorola) credential** of a tag on an attached Proxmark (the Iceman client's " +
		"`lf indala reader`) — the raw 64/224-bit value and, when the client decodes it, facility code and card " +
		"number. Use it after `pm3_lf_search` shows an Indala tag.\n\n" +
		"This **energises the LF field**, so it is **Medium** risk (same tier as `pm3_lf_search`): it reads only " +
		"— no clone, write, emulate, or brute force. Output is a structured envelope (online/found, raw, bits, " +
		"facility_code, card_number) plus the verbatim report; `found` is true only when a raw credential was " +
		"reported and the client did not say no tag was found. Parser patterns follow stable Iceman output and " +
		"are not validated against a live Proxmark5. Requires the Iceman `pm3` client on the host.\n\n" +
		"Source: native Proxmark integration (docs/catalog/gap-analysis.md pm3_* family).",
	Schema:    json.RawMessage(pm3PortSchema),
	Required:  nil,
	Risk:      risk.Medium,
	Group:     GroupHostTools,
	AgentOnly: false,
	Handler:   pm3LFIndalaReadHandler,
}

func pm3LFIndalaReadHandler(ctx context.Context, _ *Deps, p map[string]any) (string, error) {
	c := pm3ClientFromArgs(p)
	out, err := pm3Exec(ctx, c, "pm3_lf_indala_read", "lf indala reader")
	if err != nil && out == "" {
		return "", err
	}
	body, _ := json.MarshalIndent(pm3.ParseIndala(out), "", "  ")
	return string(body), nil
}

// --- pm3_lf_awid_read ---------------------------------------------------

var pm3LFAWIDReadSpec = Spec{
	Name: "pm3_lf_awid_read",
	Description: "Read the **AWID credential** of a tag on an attached Proxmark (the Iceman client's " +
		"`lf awid reader`) — the format length (26/34/50 bit), facility code, card number and raw blob. " +
		"Use it after `pm3_lf_search` shows an AWID tag.\n\n" +
		"This **energises the LF field**, so it is **Medium** risk (same tier as `pm3_lf_search`): it reads only " +
		"— no clone, write, emulate, or brute force. Output is a structured envelope (online/found, format, " +
		"facility_code, card_number, raw) plus the verbatim report; `found` is true only when an AWID credential " +
		"line was reported and the client did not say no tag was found. Parser patterns follow stable Iceman " +
		"output and are not validated against a live Proxmark5. Requires the Iceman `pm3` client on the host.\n\n" +
		"Source: native Proxmark integration (docs/catalog/gap-analysis.md pm3_* family).",
	Schema:    json.RawMessage(pm3PortSchema),
	Required:  nil,
	Risk:      risk.Medium,
	Group:     GroupHostTools,
	AgentOnly: false,
	Handler:   pm3LFAWIDReadHandler,
}

func pm3LFAWIDReadHandler(ctx context.Context, _ *Deps, p map[string]any) (string, error) {
	c := pm3ClientFromArgs(p)
	out, err := pm3Exec(ctx, c, "pm3_lf_awid_read", "lf awid reader")
	if err != nil && out == "" {
		return "", err
	}
	body, _ := json.MarshalIndent(pm3.ParseAWID(out), "", "  ")
	return string(body), nil
}

// --- pm3_lf_paradox_read ------------------------------------------------

var pm3LFParadoxReadSpec = Spec{
	Name: "pm3_lf_paradox_read",
	Description: "Read the **Paradox credential** of a tag on an attached Proxmark (the Iceman client's " +
		"`lf paradox reader`) — facility code, card number and raw blob. " +
		"Use it after `pm3_lf_search` shows a Paradox tag.\n\n" +
		"This **energises the LF field**, so it is **Medium** risk (same tier as `pm3_lf_search`): it reads only " +
		"— no clone, write, emulate, or brute force. Output is a structured envelope (online/found, " +
		"facility_code, card_number, raw) plus the verbatim report; `found` is true only when a Paradox credential " +
		"line was reported and the client did not say no tag was found. Parser patterns follow stable Iceman " +
		"output and are not validated against a live Proxmark5. Requires the Iceman `pm3` client on the host.\n\n" +
		"Source: native Proxmark integration (docs/catalog/gap-analysis.md pm3_* family).",
	Schema:    json.RawMessage(pm3PortSchema),
	Required:  nil,
	Risk:      risk.Medium,
	Group:     GroupHostTools,
	AgentOnly: false,
	Handler:   pm3LFParadoxReadHandler,
}

func pm3LFParadoxReadHandler(ctx context.Context, _ *Deps, p map[string]any) (string, error) {
	c := pm3ClientFromArgs(p)
	out, err := pm3Exec(ctx, c, "pm3_lf_paradox_read", "lf paradox reader")
	if err != nil && out == "" {
		return "", err
	}
	body, _ := json.MarshalIndent(pm3.ParseParadox(out), "", "  ")
	return string(body), nil
}

// --- pm3_lf_pyramid_read ------------------------------------------------

var pm3LFPyramidReadSpec = Spec{
	Name: "pm3_lf_pyramid_read",
	Description: "Read the **Pyramid credential** of a tag on an attached Proxmark (the Iceman client's " +
		"`lf pyramid reader`) — facility code, card number and raw blob. " +
		"Use it after `pm3_lf_search` shows a Pyramid tag.\n\n" +
		"This **energises the LF field**, so it is **Medium** risk (same tier as `pm3_lf_search`): it reads only " +
		"— no clone, write, emulate, or brute force. Output is a structured envelope (online/found, " +
		"facility_code, card_number, raw) plus the verbatim report; `found` is true only when a Pyramid credential " +
		"line was reported and the client did not say no tag was found. Parser patterns follow stable Iceman " +
		"output and are not validated against a live Proxmark5. Requires the Iceman `pm3` client on the host.\n\n" +
		"Source: native Proxmark integration (docs/catalog/gap-analysis.md pm3_* family).",
	Schema:    json.RawMessage(pm3PortSchema),
	Required:  nil,
	Risk:      risk.Medium,
	Group:     GroupHostTools,
	AgentOnly: false,
	Handler:   pm3LFPyramidReadHandler,
}

func pm3LFPyramidReadHandler(ctx context.Context, _ *Deps, p map[string]any) (string, error) {
	c := pm3ClientFromArgs(p)
	out, err := pm3Exec(ctx, c, "pm3_lf_pyramid_read", "lf pyramid reader")
	if err != nil && out == "" {
		return "", err
	}
	body, _ := json.MarshalIndent(pm3.ParsePyramid(out), "", "  ")
	return string(body), nil
}

// --- pm3_lf_viking_read ------------------------------------------------

var pm3LFVikingReadSpec = Spec{
	Name: "pm3_lf_viking_read",
	Description: "Read the **Viking credential** of a tag on an attached Proxmark (the Iceman client's " +
		"`lf viking reader`) — card ID and raw blob. " +
		"Use it after `pm3_lf_search` shows a Viking tag.\n\n" +
		"This **energises the LF field**, so it is **Medium** risk (same tier as `pm3_lf_search`): it reads only " +
		"— no clone, write, emulate, or brute force. Output is a structured envelope (online/found, " +
		"card_id, raw) plus the verbatim report; `found` is true only when a Viking credential " +
		"line was reported and the client did not say no tag was found. Parser patterns follow stable Iceman " +
		"output and are not validated against a live Proxmark5. Requires the Iceman `pm3` client on the host.\n\n" +
		"Source: native Proxmark integration (docs/catalog/gap-analysis.md pm3_* family).",
	Schema:    json.RawMessage(pm3PortSchema),
	Required:  nil,
	Risk:      risk.Medium,
	Group:     GroupHostTools,
	AgentOnly: false,
	Handler:   pm3LFVikingReadHandler,
}

func pm3LFVikingReadHandler(ctx context.Context, _ *Deps, p map[string]any) (string, error) {
	c := pm3ClientFromArgs(p)
	out, err := pm3Exec(ctx, c, "pm3_lf_viking_read", "lf viking reader")
	if err != nil && out == "" {
		return "", err
	}
	body, _ := json.MarshalIndent(pm3.ParseViking(out), "", "  ")
	return string(body), nil
}

// --- pm3_lf_fdxb_read ------------------------------------------------

var pm3LFFDXBReadSpec = Spec{
	Name: "pm3_lf_fdxb_read",
	Description: "Read the **FDX-B animal tag** of a tag on an attached Proxmark (the Iceman client's " +
		"`lf fdxb reader`) — animal ID, country code and national code. " +
		"Use it after `pm3_lf_search` shows an FDX-B tag.\n\n" +
		"This **energises the LF field**, so it is **Medium** risk (same tier as `pm3_lf_search`): it reads only " +
		"— no clone, write, emulate, or brute force. Output is a structured envelope (online/found, " +
		"animal_id, country_code, national_code) plus the verbatim report; `found` is true only when an FDX-B credential " +
		"line was reported and the client did not say no tag was found. Parser patterns follow stable Iceman " +
		"output and are not validated against a live Proxmark5. Requires the Iceman `pm3` client on the host.\n\n" +
		"Source: native Proxmark integration (docs/catalog/gap-analysis.md pm3_* family).",
	Schema:    json.RawMessage(pm3PortSchema),
	Required:  nil,
	Risk:      risk.Medium,
	Group:     GroupHostTools,
	AgentOnly: false,
	Handler:   pm3LFFDXBReadHandler,
}

func pm3LFFDXBReadHandler(ctx context.Context, _ *Deps, p map[string]any) (string, error) {
	c := pm3ClientFromArgs(p)
	out, err := pm3Exec(ctx, c, "pm3_lf_fdxb_read", "lf fdxb reader")
	if err != nil && out == "" {
		return "", err
	}
	body, _ := json.MarshalIndent(pm3.ParseFDXB(out), "", "  ")
	return string(body), nil
}

// --- pm3_lf_ioprox_read ----------------------------------------------

var pm3LFIOProxReadSpec = Spec{
	Name: "pm3_lf_ioprox_read",
	Description: "Read the **Kantech ioProx credential** of a tag on an attached Proxmark (the Iceman client's " +
		"`lf io reader`) — XSF version, facility code, card number and raw blob. " +
		"Use it after `pm3_lf_search` shows an ioProx tag.\n\n" +
		"This **energises the LF field**, so it is **Medium** risk (same tier as `pm3_lf_search`): it reads only " +
		"— no clone, write, emulate, or brute force. Output is a structured envelope (online/found, " +
		"version, facility_code, card_number, raw) plus the verbatim report; `found` is true only when an ioProx credential " +
		"line was reported and the client did not say no tag was found. Parser patterns follow stable Iceman " +
		"output and are not validated against a live Proxmark5. Requires the Iceman `pm3` client on the host.\n\n" +
		"Source: native Proxmark integration (docs/catalog/gap-analysis.md pm3_* family).",
	Schema:    json.RawMessage(pm3PortSchema),
	Required:  nil,
	Risk:      risk.Medium,
	Group:     GroupHostTools,
	AgentOnly: false,
	Handler:   pm3LFIOProxReadHandler,
}

func pm3LFIOProxReadHandler(ctx context.Context, _ *Deps, p map[string]any) (string, error) {
	c := pm3ClientFromArgs(p)
	out, err := pm3Exec(ctx, c, "pm3_lf_ioprox_read", "lf io reader")
	if err != nil && out == "" {
		return "", err
	}
	body, _ := json.MarshalIndent(pm3.ParseIOProx(out), "", "  ")
	return string(body), nil
}

// --- pm3_lf_jablotron_read ----------------------------------------------

var pm3LFJablotronReadSpec = Spec{
	Name: "pm3_lf_jablotron_read",
	Description: "Read the **Jablotron credential** of a tag on an attached Proxmark (the Iceman client's " +
		"`lf jablotron reader`) — card number and raw blob. " +
		"Use it after `pm3_lf_search` shows a Jablotron tag.\n\n" +
		"This **energises the LF field**, so it is **Medium** risk (same tier as `pm3_lf_search`): it reads only " +
		"— no clone, write, emulate, or brute force. Output is a structured envelope (online/found, " +
		"card_number, raw) plus the verbatim report; `found` is true only when a Jablotron credential " +
		"line was reported and the client did not say no tag was found. Parser patterns follow stable Iceman " +
		"output and are not validated against a live Proxmark5. Requires the Iceman `pm3` client on the host.\n\n" +
		"Source: native Proxmark integration (docs/catalog/gap-analysis.md pm3_* family).",
	Schema:    json.RawMessage(pm3PortSchema),
	Required:  nil,
	Risk:      risk.Medium,
	Group:     GroupHostTools,
	AgentOnly: false,
	Handler:   pm3LFJablotronReadHandler,
}

func pm3LFJablotronReadHandler(ctx context.Context, _ *Deps, p map[string]any) (string, error) {
	c := pm3ClientFromArgs(p)
	out, err := pm3Exec(ctx, c, "pm3_lf_jablotron_read", "lf jablotron reader")
	if err != nil && out == "" {
		return "", err
	}
	body, _ := json.MarshalIndent(pm3.ParseJablotron(out), "", "  ")
	return string(body), nil
}

// --- pm3_lf_nexwatch_read ----------------------------------------------

var pm3LFNexWatchReadSpec = Spec{
	Name: "pm3_lf_nexwatch_read",
	Description: "Read the **NexWatch credential** of a tag on an attached Proxmark (the Iceman client's " +
		"`lf nexwatch reader`) — ID and raw blob. " +
		"Use it after `pm3_lf_search` shows a NexWatch tag.\n\n" +
		"This **energises the LF field**, so it is **Medium** risk (same tier as `pm3_lf_search`): it reads only " +
		"— no clone, write, emulate, or brute force. Output is a structured envelope (online/found, " +
		"id, raw) plus the verbatim report; `found` is true only when a NexWatch credential " +
		"line was reported and the client did not say no tag was found. Parser patterns follow stable Iceman " +
		"output and are not validated against a live Proxmark5. Requires the Iceman `pm3` client on the host.\n\n" +
		"Source: native Proxmark integration (docs/catalog/gap-analysis.md pm3_* family).",
	Schema:    json.RawMessage(pm3PortSchema),
	Required:  nil,
	Risk:      risk.Medium,
	Group:     GroupHostTools,
	AgentOnly: false,
	Handler:   pm3LFNexWatchReadHandler,
}

func pm3LFNexWatchReadHandler(ctx context.Context, _ *Deps, p map[string]any) (string, error) {
	c := pm3ClientFromArgs(p)
	out, err := pm3Exec(ctx, c, "pm3_lf_nexwatch_read", "lf nexwatch reader")
	if err != nil && out == "" {
		return "", err
	}
	body, _ := json.MarshalIndent(pm3.ParseNexWatch(out), "", "  ")
	return string(body), nil
}

// --- pm3_lf_gproxii_read -----------------------------------------------

var pm3LFGProxIIReadSpec = Spec{
	Name: "pm3_lf_gproxii_read",
	Description: "Read the **Guardall G-Prox II credential** of a tag on an attached Proxmark (the Iceman client's " +
		"`lf gproxii reader`) — facility code, card number and raw blob. " +
		"Use it after `pm3_lf_search` shows a G-Prox II tag.\n\n" +
		"This **energises the LF field**, so it is **Medium** risk (same tier as `pm3_lf_search`): it reads only " +
		"— no clone, write, emulate, or brute force. Output is a structured envelope (online/found, " +
		"facility_code, card_number, raw) plus the verbatim report; `found` is true only when a G-Prox II credential " +
		"line was reported and the client did not say no tag was found. Parser patterns follow stable Iceman " +
		"output and are not validated against a live Proxmark5. Requires the Iceman `pm3` client on the host.\n\n" +
		"Source: native Proxmark integration (docs/catalog/gap-analysis.md pm3_* family).",
	Schema:    json.RawMessage(pm3PortSchema),
	Required:  nil,
	Risk:      risk.Medium,
	Group:     GroupHostTools,
	AgentOnly: false,
	Handler:   pm3LFGProxIIReadHandler,
}

func pm3LFGProxIIReadHandler(ctx context.Context, _ *Deps, p map[string]any) (string, error) {
	c := pm3ClientFromArgs(p)
	out, err := pm3Exec(ctx, c, "pm3_lf_gproxii_read", "lf gproxii reader")
	if err != nil && out == "" {
		return "", err
	}
	body, _ := json.MarshalIndent(pm3.ParseGProxII(out), "", "  ")
	return string(body), nil
}

// --- pm3_lf_gallagher_read -----------------------------------------------

var pm3LFGallagherReadSpec = Spec{
	Name: "pm3_lf_gallagher_read",
	Description: "Read the **Gallagher credential** of a tag on an attached Proxmark (the Iceman client's " +
		"`lf gallagher reader`) — region, facility code, card number, issue level and raw blob. " +
		"Use it after `pm3_lf_search` shows a Gallagher tag.\n\n" +
		"This **energises the LF field**, so it is **Medium** risk (same tier as `pm3_lf_search`): it reads only " +
		"— no clone, write, emulate, or brute force. Output is a structured envelope (online/found, " +
		"region, facility_code, card_number, issue_level, raw) plus the verbatim report; `found` is true only when a Gallagher credential " +
		"line was reported and the client did not say no tag was found. Parser patterns follow stable Iceman " +
		"output and are not validated against a live Proxmark5. Requires the Iceman `pm3` client on the host.\n\n" +
		"Source: native Proxmark integration (docs/catalog/gap-analysis.md pm3_* family).",
	Schema:    json.RawMessage(pm3PortSchema),
	Required:  nil,
	Risk:      risk.Medium,
	Group:     GroupHostTools,
	AgentOnly: false,
	Handler:   pm3LFGallagherReadHandler,
}

func pm3LFGallagherReadHandler(ctx context.Context, _ *Deps, p map[string]any) (string, error) {
	c := pm3ClientFromArgs(p)
	out, err := pm3Exec(ctx, c, "pm3_lf_gallagher_read", "lf gallagher reader")
	if err != nil && out == "" {
		return "", err
	}
	body, _ := json.MarshalIndent(pm3.ParseGallagher(out), "", "  ")
	return string(body), nil
}

// --- pm3_lf_keri_read ----------------------------------------------------

var pm3LFKeriReadSpec = Spec{
	Name: "pm3_lf_keri_read",
	Description: "Read the **Keri credential** of a tag on an attached Proxmark (the Iceman client's " +
		"`lf keri reader`) — internal ID, facility code and card number (MS format) and raw blob. " +
		"Use it after `pm3_lf_search` shows a Keri tag.\n\n" +
		"This **energises the LF field**, so it is **Medium** risk (same tier as `pm3_lf_search`): it reads only " +
		"— no clone, write, emulate, or brute force. Output is a structured envelope (online/found, " +
		"internal_id, facility_code, card_number, raw) plus the verbatim report; `found` is true only when a Keri credential " +
		"line was reported and the client did not say no tag was found. Parser patterns follow stable Iceman " +
		"output and are not validated against a live Proxmark5. Requires the Iceman `pm3` client on the host.\n\n" +
		"Source: native Proxmark integration (docs/catalog/gap-analysis.md pm3_* family).",
	Schema:    json.RawMessage(pm3PortSchema),
	Required:  nil,
	Risk:      risk.Medium,
	Group:     GroupHostTools,
	AgentOnly: false,
	Handler:   pm3LFKeriReadHandler,
}

func pm3LFKeriReadHandler(ctx context.Context, _ *Deps, p map[string]any) (string, error) {
	c := pm3ClientFromArgs(p)
	out, err := pm3Exec(ctx, c, "pm3_lf_keri_read", "lf keri reader")
	if err != nil && out == "" {
		return "", err
	}
	body, _ := json.MarshalIndent(pm3.ParseKeri(out), "", "  ")
	return string(body), nil
}

// --- pm3_lf_noralsy_read -------------------------------------------------

var pm3LFNoralsyReadSpec = Spec{
	Name: "pm3_lf_noralsy_read",
	Description: "Read the **Noralsy credential** of a tag on an attached Proxmark (the Iceman client's " +
		"`lf noralsy reader`) — card number, year and raw blob. " +
		"Use it after `pm3_lf_search` shows a Noralsy tag.\n\n" +
		"This **energises the LF field**, so it is **Medium** risk (same tier as `pm3_lf_search`): it reads only " +
		"— no clone, write, emulate, or brute force. Output is a structured envelope (online/found, " +
		"card_number, year, raw) plus the verbatim report; `found` is true only when a Noralsy credential " +
		"line was reported and the client did not say no tag was found. Parser patterns follow stable Iceman " +
		"output and are not validated against a live Proxmark5. Requires the Iceman `pm3` client on the host.\n\n" +
		"Source: native Proxmark integration (docs/catalog/gap-analysis.md pm3_* family).",
	Schema:    json.RawMessage(pm3PortSchema),
	Required:  nil,
	Risk:      risk.Medium,
	Group:     GroupHostTools,
	AgentOnly: false,
	Handler:   pm3LFNoralsyReadHandler,
}

func pm3LFNoralsyReadHandler(ctx context.Context, _ *Deps, p map[string]any) (string, error) {
	c := pm3ClientFromArgs(p)
	out, err := pm3Exec(ctx, c, "pm3_lf_noralsy_read", "lf noralsy reader")
	if err != nil && out == "" {
		return "", err
	}
	body, _ := json.MarshalIndent(pm3.ParseNoralsy(out), "", "  ")
	return string(body), nil
}

// --- pm3_lf_securakey_read ----------------------------------------------------

var pm3LFSecurakeyReadSpec = Spec{
	Name: "pm3_lf_securakey_read",
	Description: "Read the **Securakey credential** of a tag on an attached Proxmark (the Iceman client's " +
		"`lf securakey reader`) — facility code, card number and raw blob. " +
		"Use it after `pm3_lf_search` shows a Securakey tag.\n\n" +
		"This **energises the LF field**, so it is **Medium** risk (same tier as `pm3_lf_search`): it reads only " +
		"— no clone, write, emulate, or brute force. Output is a structured envelope (online/found, " +
		"facility_code, card_number, raw) plus the verbatim report; `found` is true only when a Securakey credential " +
		"line was reported and the client did not say no tag was found. Parser patterns follow stable Iceman " +
		"output and are not validated against a live Proxmark5. Requires the Iceman `pm3` client on the host.\n\n" +
		"Source: native Proxmark integration (docs/catalog/gap-analysis.md pm3_* family).",
	Schema:    json.RawMessage(pm3PortSchema),
	Required:  nil,
	Risk:      risk.Medium,
	Group:     GroupHostTools,
	AgentOnly: false,
	Handler:   pm3LFSecurakeyReadHandler,
}

func pm3LFSecurakeyReadHandler(ctx context.Context, _ *Deps, p map[string]any) (string, error) {
	c := pm3ClientFromArgs(p)
	out, err := pm3Exec(ctx, c, "pm3_lf_securakey_read", "lf securakey reader")
	if err != nil && out == "" {
		return "", err
	}
	body, _ := json.MarshalIndent(pm3.ParseSecurakey(out), "", "  ")
	return string(body), nil
}

// --- pm3_lf_visa2000_read ----------------------------------------------------

var pm3LFVisa2000ReadSpec = Spec{
	Name: "pm3_lf_visa2000_read",
	Description: "Read the **Visa2000 credential** of a tag on an attached Proxmark (the Iceman client's " +
		"`lf visa2000 reader`) — card number and raw blob. " +
		"Use it after `pm3_lf_search` shows a Visa2000 tag.\n\n" +
		"This **energises the LF field**, so it is **Medium** risk (same tier as `pm3_lf_search`): it reads only " +
		"— no clone, write, emulate, or brute force. Output is a structured envelope (online/found, " +
		"card_number, raw) plus the verbatim report; `found` is true only when a Visa2000 credential " +
		"line was reported and the client did not say no tag was found. Parser patterns follow stable Iceman " +
		"output and are not validated against a live Proxmark5. Requires the Iceman `pm3` client on the host.\n\n" +
		"Source: native Proxmark integration (docs/catalog/gap-analysis.md pm3_* family).",
	Schema:    json.RawMessage(pm3PortSchema),
	Required:  nil,
	Risk:      risk.Medium,
	Group:     GroupHostTools,
	AgentOnly: false,
	Handler:   pm3LFVisa2000ReadHandler,
}

func pm3LFVisa2000ReadHandler(ctx context.Context, _ *Deps, p map[string]any) (string, error) {
	c := pm3ClientFromArgs(p)
	out, err := pm3Exec(ctx, c, "pm3_lf_visa2000_read", "lf visa2000 reader")
	if err != nil && out == "" {
		return "", err
	}
	body, _ := json.MarshalIndent(pm3.ParseVisa2000(out), "", "  ")
	return string(body), nil
}

// --- pm3_lf_pac_read ----------------------------------------------------

var pm3LFPACReadSpec = Spec{
	Name: "pm3_lf_pac_read",
	Description: "Read the **PAC/Stanley credential** of a tag on an attached Proxmark (the Iceman client's " +
		"`lf pac reader`) — card ID and raw blob. " +
		"Use it after `pm3_lf_search` shows a PAC/Stanley tag.\n\n" +
		"This **energises the LF field**, so it is **Medium** risk (same tier as `pm3_lf_search`): it reads only " +
		"— no clone, write, emulate, or brute force. Output is a structured envelope (online/found, " +
		"card_id, raw) plus the verbatim report; `found` is true only when a PAC credential " +
		"line was reported and the client did not say no tag was found. Parser patterns follow stable Iceman " +
		"output and are not validated against a live Proxmark5. Requires the Iceman `pm3` client on the host.\n\n" +
		"Source: native Proxmark integration (docs/catalog/gap-analysis.md pm3_* family).",
	Schema:    json.RawMessage(pm3PortSchema),
	Required:  nil,
	Risk:      risk.Medium,
	Group:     GroupHostTools,
	AgentOnly: false,
	Handler:   pm3LFPACReadHandler,
}

func pm3LFPACReadHandler(ctx context.Context, _ *Deps, p map[string]any) (string, error) {
	c := pm3ClientFromArgs(p)
	out, err := pm3Exec(ctx, c, "pm3_lf_pac_read", "lf pac reader")
	if err != nil && out == "" {
		return "", err
	}
	body, _ := json.MarshalIndent(pm3.ParsePAC(out), "", "  ")
	return string(body), nil
}

// --- pm3_lf_presco_read -------------------------------------------------

var pm3LFPrescoReadSpec = Spec{
	Name: "pm3_lf_presco_read",
	Description: "Read the **Presco credential** of a tag on an attached Proxmark (the Iceman client's " +
		"`lf presco reader`) — site code, user code and full code. " +
		"Use it after `pm3_lf_search` shows a Presco tag.\n\n" +
		"This **energises the LF field**, so it is **Medium** risk (same tier as `pm3_lf_search`): it reads only " +
		"— no clone, write, emulate, or brute force. Output is a structured envelope (online/found, " +
		"site_code, user_code, full_code) plus the verbatim report; `found` is true only when a Presco credential " +
		"line was reported and the client did not say no tag was found. Parser patterns follow stable Iceman " +
		"output and are not validated against a live Proxmark5. Requires the Iceman `pm3` client on the host.\n\n" +
		"Source: native Proxmark integration (docs/catalog/gap-analysis.md pm3_* family).",
	Schema:    json.RawMessage(pm3PortSchema),
	Required:  nil,
	Risk:      risk.Medium,
	Group:     GroupHostTools,
	AgentOnly: false,
	Handler:   pm3LFPrescoReadHandler,
}

func pm3LFPrescoReadHandler(ctx context.Context, _ *Deps, p map[string]any) (string, error) {
	c := pm3ClientFromArgs(p)
	out, err := pm3Exec(ctx, c, "pm3_lf_presco_read", "lf presco reader")
	if err != nil && out == "" {
		return "", err
	}
	body, _ := json.MarshalIndent(pm3.ParsePresco(out), "", "  ")
	return string(body), nil
}

// --- pm3_lf_idteck_read -------------------------------------------------

var pm3LFIdteckReadSpec = Spec{
	Name: "pm3_lf_idteck_read",
	Description: "Read the **Idteck credential** of a tag on an attached Proxmark (the Iceman client's " +
		"`lf idteck reader`) — card value and raw blob. " +
		"Use it after `pm3_lf_search` shows an Idteck tag.\n\n" +
		"This **energises the LF field**, so it is **Medium** risk (same tier as `pm3_lf_search`): it reads only " +
		"— no clone, write, emulate, or brute force. Output is a structured envelope (online/found, " +
		"card, raw) plus the verbatim report; `found` is true only when an Idteck credential " +
		"line was reported and the client did not say no tag was found. Parser patterns follow stable Iceman " +
		"output and are not validated against a live Proxmark5. Requires the Iceman `pm3` client on the host.\n\n" +
		"Source: native Proxmark integration (docs/catalog/gap-analysis.md pm3_* family).",
	Schema:    json.RawMessage(pm3PortSchema),
	Required:  nil,
	Risk:      risk.Medium,
	Group:     GroupHostTools,
	AgentOnly: false,
	Handler:   pm3LFIdteckReadHandler,
}

func pm3LFIdteckReadHandler(ctx context.Context, _ *Deps, p map[string]any) (string, error) {
	c := pm3ClientFromArgs(p)
	out, err := pm3Exec(ctx, c, "pm3_lf_idteck_read", "lf idteck reader")
	if err != nil && out == "" {
		return "", err
	}
	body, _ := json.MarshalIndent(pm3.ParseIdteck(out), "", "  ")
	return string(body), nil
}

// --- pm3_lf_motorola_read -------------------------------------------------

var pm3LFMotorolaReadSpec = Spec{
	Name: "pm3_lf_motorola_read",
	Description: "Read the **Motorola credential** of a tag on an attached Proxmark (the Iceman client's " +
		"`lf motorola reader`) — card value and raw blob. " +
		"Use it after `pm3_lf_search` shows an Motorola tag.\n\n" +
		"This **energises the LF field**, so it is **Medium** risk (same tier as `pm3_lf_search`): it reads only " +
		"— no clone, write, emulate, or brute force. Output is a structured envelope (online/found, " +
		"card, raw) plus the verbatim report; `found` is true only when an Motorola credential " +
		"line was reported and the client did not say no tag was found. Parser patterns follow stable Iceman " +
		"output and are not validated against a live Proxmark5. Requires the Iceman `pm3` client on the host.\n\n" +
		"Source: native Proxmark integration (docs/catalog/gap-analysis.md pm3_* family).",
	Schema:    json.RawMessage(pm3PortSchema),
	Required:  nil,
	Risk:      risk.Medium,
	Group:     GroupHostTools,
	AgentOnly: false,
	Handler:   pm3LFMotorolaReadHandler,
}

func pm3LFMotorolaReadHandler(ctx context.Context, _ *Deps, p map[string]any) (string, error) {
	c := pm3ClientFromArgs(p)
	out, err := pm3Exec(ctx, c, "pm3_lf_motorola_read", "lf motorola reader")
	if err != nil && out == "" {
		return "", err
	}
	body, _ := json.MarshalIndent(pm3.ParseMotorola(out), "", "  ")
	return string(body), nil
}

// --- pm3_lf_nedap_read -------------------------------------------------

var pm3LFNedapReadSpec = Spec{
	Name: "pm3_lf_nedap_read",
	Description: "Read the **Nedap credential** of a tag on an attached Proxmark (the Iceman client's " +
		"`lf nedap reader`) — card value and raw blob. " +
		"Use it after `pm3_lf_search` shows a Nedap tag.\n\n" +
		"This **energises the LF field**, so it is **Medium** risk (same tier as `pm3_lf_search`): it reads only " +
		"— no clone, write, emulate, or brute force. Output is a structured envelope (online/found, " +
		"card, raw) plus the verbatim report; `found` is true only when a Nedap credential " +
		"line was reported and the client did not say no tag was found. Parser patterns follow stable Iceman " +
		"output and are not validated against a live Proxmark5. Requires the Iceman `pm3` client on the host.\n\n" +
		"Source: native Proxmark integration (docs/catalog/gap-analysis.md pm3_* family).",
	Schema:    json.RawMessage(pm3PortSchema),
	Required:  nil,
	Risk:      risk.Medium,
	Group:     GroupHostTools,
	AgentOnly: false,
	Handler:   pm3LFNedapReadHandler,
}

func pm3LFNedapReadHandler(ctx context.Context, _ *Deps, p map[string]any) (string, error) {
	c := pm3ClientFromArgs(p)
	out, err := pm3Exec(ctx, c, "pm3_lf_nedap_read", "lf nedap reader")
	if err != nil && out == "" {
		return "", err
	}
	body, _ := json.MarshalIndent(pm3.ParseNedap(out), "", "  ")
	return string(body), nil
}

// --- pm3_lf_cotag_read -------------------------------------------------

var pm3LFCotagReadSpec = Spec{
	Name: "pm3_lf_cotag_read",
	Description: "Read the **Cotag credential** of a tag on an attached Proxmark (the Iceman client's " +
		"`lf cotag reader`) — card value and raw blob. " +
		"Use it after `pm3_lf_search` shows a Cotag tag.\n\n" +
		"This **energises the LF field**, so it is **Medium** risk (same tier as `pm3_lf_search`): it reads only " +
		"— no clone, write, emulate, or brute force. Output is a structured envelope (online/found, " +
		"card, raw) plus the verbatim report; `found` is true only when a Cotag credential " +
		"line was reported and the client did not say no tag was found. Parser patterns follow stable Iceman " +
		"output and are not validated against a live Proxmark5. Requires the Iceman `pm3` client on the host.\n\n" +
		"Source: native Proxmark integration (docs/catalog/gap-analysis.md pm3_* family).",
	Schema:    json.RawMessage(pm3PortSchema),
	Required:  nil,
	Risk:      risk.Medium,
	Group:     GroupHostTools,
	AgentOnly: false,
	Handler:   pm3LFCotagReadHandler,
}

func pm3LFCotagReadHandler(ctx context.Context, _ *Deps, p map[string]any) (string, error) {
	c := pm3ClientFromArgs(p)
	out, err := pm3Exec(ctx, c, "pm3_lf_cotag_read", "lf cotag reader")
	if err != nil && out == "" {
		return "", err
	}
	body, _ := json.MarshalIndent(pm3.ParseCotag(out), "", "  ")
	return string(body), nil
}

// --- pm3_hf_mfdes_info -------------------------------------------------

var pm3HFMFDesInfoSpec = Spec{
	Name: "pm3_hf_mfdes_info",
	Description: "Read the **MIFARE DESFire card details** of a tag on an attached Proxmark (the Iceman client's " +
		"`hf mfdes info`) — UID, vendor, generation (EV1/EV2/EV3/Light) and storage size. " +
		"Use it after `pm3_hf_search` or `pm3_hf_14a_info` shows a DESFire card.\n\n" +
		"This **energises the HF field**, so it is **Medium** risk (same tier as `pm3_hf_search`): it reads only " +
		"— no authentication, key recovery, dump, write, or format. Output is a structured envelope (online/found, " +
		"uid, vendor, generation, storage_size) plus the verbatim report; `found` is true only when a UID " +
		"line was reported and the client did not say no tag was found. Parser patterns follow stable Iceman " +
		"output and are not validated against a live Proxmark5. Requires the Iceman `pm3` client on the host.\n\n" +
		"Source: native Proxmark integration (docs/catalog/gap-analysis.md pm3_* family).",
	Schema:    json.RawMessage(pm3PortSchema),
	Required:  nil,
	Risk:      risk.Medium,
	Group:     GroupHostTools,
	AgentOnly: false,
	Handler:   pm3HFMFDesInfoHandler,
}

func pm3HFMFDesInfoHandler(ctx context.Context, _ *Deps, p map[string]any) (string, error) {
	c := pm3ClientFromArgs(p)
	out, err := pm3Exec(ctx, c, "pm3_hf_mfdes_info", "hf mfdes info")
	if err != nil && out == "" {
		return "", err
	}
	body, _ := json.MarshalIndent(pm3.ParseMFDes(out), "", "  ")
	return string(body), nil
}

// --- pm3_hf_mfp_info ---------------------------------------------------

var pm3HFMFPInfoSpec = Spec{
	Name: "pm3_hf_mfp_info",
	Description: "Read the **MIFARE Plus card details** of a tag on an attached Proxmark (the Iceman client's " +
		"`hf mfp info`) — UID, variant type and security level (SL0–SL3) where reported. " +
		"Use it after `pm3_hf_search` or `pm3_hf_14a_info` shows a MIFARE Plus card.\n\n" +
		"This **energises the HF field**, so it is **Medium** risk (same tier as `pm3_hf_search`): it reads only " +
		"— no authentication, key recovery, dump, or write. Output is a structured envelope (online/found, " +
		"uid, type, security_level) plus the verbatim report; `found` is true only when a UID " +
		"line was reported and the client did not say no tag was found. Parser patterns follow stable Iceman " +
		"output and are not validated against a live Proxmark5. Requires the Iceman `pm3` client on the host.\n\n" +
		"Source: native Proxmark integration (docs/catalog/gap-analysis.md pm3_* family).",
	Schema:    json.RawMessage(pm3PortSchema),
	Required:  nil,
	Risk:      risk.Medium,
	Group:     GroupHostTools,
	AgentOnly: false,
	Handler:   pm3HFMFPInfoHandler,
}

func pm3HFMFPInfoHandler(ctx context.Context, _ *Deps, p map[string]any) (string, error) {
	c := pm3ClientFromArgs(p)
	out, err := pm3Exec(ctx, c, "pm3_hf_mfp_info", "hf mfp info")
	if err != nil && out == "" {
		return "", err
	}
	body, _ := json.MarshalIndent(pm3.ParseMFP(out), "", "  ")
	return string(body), nil
}

// --- pm3_hf_legic_info -------------------------------------------------

var pm3HFLegicInfoSpec = Spec{
	Name: "pm3_hf_legic_info",
	Description: "Read the **LEGIC Prime card details** of a tag on an attached Proxmark (the Iceman client's " +
		"`hf legic info`) — manufacturer code (MCD), serial number (MSN) and CRC (MCC) where reported. " +
		"Use it after `pm3_hf_search` shows a LEGIC card.\n\n" +
		"This **energises the HF field**, so it is **Medium** risk (same tier as `pm3_hf_search`): it reads only " +
		"— no dump, write, or emulation. Output is a structured envelope (online/found, " +
		"mcd, msn, mcc) plus the verbatim report; `found` is true only when an MSN " +
		"line was reported and the client did not say no tag was found. Parser patterns follow stable Iceman " +
		"output and are not validated against a live Proxmark5. Requires the Iceman `pm3` client on the host.\n\n" +
		"Source: native Proxmark integration (docs/catalog/gap-analysis.md pm3_* family).",
	Schema:    json.RawMessage(pm3PortSchema),
	Required:  nil,
	Risk:      risk.Medium,
	Group:     GroupHostTools,
	AgentOnly: false,
	Handler:   pm3HFLegicInfoHandler,
}

func pm3HFLegicInfoHandler(ctx context.Context, _ *Deps, p map[string]any) (string, error) {
	c := pm3ClientFromArgs(p)
	out, err := pm3Exec(ctx, c, "pm3_hf_legic_info", "hf legic info")
	if err != nil && out == "" {
		return "", err
	}
	body, _ := json.MarshalIndent(pm3.ParseLegic(out), "", "  ")
	return string(body), nil
}

// --- pm3_hf_topaz_read -------------------------------------------------

var pm3HFTopazReadSpec = Spec{
	Name: "pm3_hf_topaz_read",
	Description: "Read the **Topaz (NFC Forum Type 1) tag details** of a tag on an attached Proxmark (the Iceman " +
		"client's `hf topaz reader`) — UID, ATQA and header ROM bytes where reported. " +
		"Use it after `pm3_hf_search` shows a Topaz tag.\n\n" +
		"This **energises the HF field**, so it is **Medium** risk (same tier as `pm3_hf_search`): it reads only " +
		"— no dump, write, or emulation. Output is a structured envelope (online/found, " +
		"uid, atqa, hr) plus the verbatim report; `found` is true only when a UID " +
		"line was reported and the client did not say no tag was found. Parser patterns follow stable Iceman " +
		"output and are not validated against a live Proxmark5. Requires the Iceman `pm3` client on the host.\n\n" +
		"Source: native Proxmark integration (docs/catalog/gap-analysis.md pm3_* family).",
	Schema:    json.RawMessage(pm3PortSchema),
	Required:  nil,
	Risk:      risk.Medium,
	Group:     GroupHostTools,
	AgentOnly: false,
	Handler:   pm3HFTopazReadHandler,
}

func pm3HFTopazReadHandler(ctx context.Context, _ *Deps, p map[string]any) (string, error) {
	c := pm3ClientFromArgs(p)
	out, err := pm3Exec(ctx, c, "pm3_hf_topaz_read", "hf topaz reader")
	if err != nil && out == "" {
		return "", err
	}
	body, _ := json.MarshalIndent(pm3.ParseTopaz(out), "", "  ")
	return string(body), nil
}

// --- pm3_hf_mf_info ----------------------------------------------------

var pm3HFMFInfoSpec = Spec{
	Name: "pm3_hf_mf_info",
	Description: "Read the **MIFARE Classic details** of a card on an attached Proxmark (the Iceman " +
		"client's `hf mf info`) — UID, ATQA, SAK, PRNG weakness, static-nonce flag and any magic-card " +
		"(Gen1a/Gen2/...) capability lines. Use it after `pm3_hf_search` shows a MIFARE Classic card.\n\n" +
		"This **energises the HF field**, so it is **Medium** risk (same tier as `pm3_hf_search`): it reads only " +
		"— no key recovery, dump, write, or emulation (the client's magic-card detection only probes). Output is " +
		"a structured envelope (online/found, uid, atqa, sak, prng, static_nonce, magic) plus the verbatim " +
		"report; `found` is true only when a UID line was reported and the client did not say no tag was found. " +
		"Parser patterns follow stable Iceman output and are not validated against a live Proxmark5. Requires " +
		"the Iceman `pm3` client on the host.\n\n" +
		"Source: native Proxmark integration (docs/catalog/gap-analysis.md pm3_* family).",
	Schema:    json.RawMessage(pm3PortSchema),
	Required:  nil,
	Risk:      risk.Medium,
	Group:     GroupHostTools,
	AgentOnly: false,
	Handler:   pm3HFMFInfoHandler,
}

func pm3HFMFInfoHandler(ctx context.Context, _ *Deps, p map[string]any) (string, error) {
	c := pm3ClientFromArgs(p)
	out, err := pm3Exec(ctx, c, "pm3_hf_mf_info", "hf mf info")
	if err != nil && out == "" {
		return "", err
	}
	body, _ := json.MarshalIndent(pm3.ParseMF(out), "", "  ")
	return string(body), nil
}

// --- pm3_lf_em4x05_info ------------------------------------------------

var pm3LFEM4x05InfoSpec = Spec{
	Name: "pm3_lf_em4x05_info",
	Description: "Read the **EM4x05/EM4x69 chip details** of an LF tag on an attached Proxmark (the Iceman " +
		"client's `lf em 4x05_info`) — chip type, tuning capacitor and serial number. Use it after " +
		"`pm3_lf_search` or `pm3_lf_t55xx_detect` suggests an EM4x05-family tag.\n\n" +
		"This **energises the LF field**, so it is **Medium** risk (same tier as `pm3_lf_search`): it reads only " +
		"— no write, wipe, password attack, or emulation. Output is a structured envelope (online/found, " +
		"chip_type, cap_type, serial) plus the verbatim report; `found` is true only when a chip type or serial " +
		"was reported and the client did not report a failure. Parser patterns follow stable Iceman output and " +
		"are not validated against a live Proxmark5. Requires the Iceman `pm3` client on the host.\n\n" +
		"Source: native Proxmark integration (docs/catalog/gap-analysis.md pm3_* family).",
	Schema:    json.RawMessage(pm3PortSchema),
	Required:  nil,
	Risk:      risk.Medium,
	Group:     GroupHostTools,
	AgentOnly: false,
	Handler:   pm3LFEM4x05InfoHandler,
}

func pm3LFEM4x05InfoHandler(ctx context.Context, _ *Deps, p map[string]any) (string, error) {
	c := pm3ClientFromArgs(p)
	out, err := pm3Exec(ctx, c, "pm3_lf_em4x05_info", "lf em 4x05_info")
	if err != nil && out == "" {
		return "", err
	}
	body, _ := json.MarshalIndent(pm3.ParseEM4x05(out), "", "  ")
	return string(body), nil
}
