package tools

import (
	"context"
	"strings"
	"testing"

	"github.com/xunholy/promptzero/internal/risk"
)

// TestPM3SpecsRegistered pins the milestone-1 Proxmark tool surface: the
// four names, their risk tiers, and their router group. These tiers encode
// a safety decision (reads that energise a tag field are Medium) — a silent
// change to them should fail a test, not ship.
func TestPM3SpecsRegistered(t *testing.T) {
	cases := []struct {
		name string
		risk risk.Level
	}{
		{"pm3_hw_status", risk.Low},
		{"pm3_hw_version", risk.Low},
		{"pm3_lf_search", risk.Medium},
		{"pm3_hf_search", risk.Medium},
		{"pm3_hf_14a_info", risk.Medium},
		{"pm3_hf_mfu_info", risk.Medium},
		{"pm3_hf_15_info", risk.Medium},
		{"pm3_hf_14b_info", risk.Medium},
		{"pm3_hf_iclass_info", risk.Medium},
		{"pm3_lf_t55xx_detect", risk.Medium},
		{"pm3_hf_felica_info", risk.Medium},
		{"pm3_hw_tune", risk.Medium},
		{"pm3_lf_hid_read", risk.Medium},
		{"pm3_lf_em410x_read", risk.Medium},
		{"pm3_lf_indala_read", risk.Medium},
		{"pm3_lf_awid_read", risk.Medium},
		{"pm3_lf_paradox_read", risk.Medium},
		{"pm3_lf_pyramid_read", risk.Medium},
		{"pm3_lf_viking_read", risk.Medium},
		{"pm3_lf_fdxb_read", risk.Medium},
		{"pm3_lf_ioprox_read", risk.Medium},
		{"pm3_lf_jablotron_read", risk.Medium},
		{"pm3_lf_nexwatch_read", risk.Medium},
		{"pm3_lf_gproxii_read", risk.Medium},
		{"pm3_lf_gallagher_read", risk.Medium},
		{"pm3_lf_keri_read", risk.Medium},
		{"pm3_lf_noralsy_read", risk.Medium},
		{"pm3_lf_securakey_read", risk.Medium},
		{"pm3_lf_visa2000_read", risk.Medium},
		{"pm3_lf_pac_read", risk.Medium},
		{"pm3_lf_presco_read", risk.Medium},
		{"pm3_lf_idteck_read", risk.Medium},
		{"pm3_lf_motorola_read", risk.Medium},
		{"pm3_lf_nedap_read", risk.Medium},
		{"pm3_lf_cotag_read", risk.Medium},
		{"pm3_hf_mfdes_info", risk.Medium},
		{"pm3_hf_mfp_info", risk.Medium},
		{"pm3_hf_legic_info", risk.Medium},
		{"pm3_hf_topaz_read", risk.Medium},
		{"pm3_hf_mf_info", risk.Medium},
		{"pm3_lf_em4x05_info", risk.Medium},
	}
	for _, tc := range cases {
		spec, ok := Get(tc.name)
		if !ok {
			t.Errorf("%s not registered", tc.name)
			continue
		}
		if spec.Risk != tc.risk {
			t.Errorf("%s risk = %v, want %v", tc.name, spec.Risk, tc.risk)
		}
		if spec.Group != GroupHostTools {
			t.Errorf("%s group = %v, want %v", tc.name, spec.Group, GroupHostTools)
		}
		if spec.Handler == nil {
			t.Errorf("%s has nil handler", tc.name)
		}
	}
}

// TestPM3ClientNotInstalled verifies every pm3 handler degrades to a clear,
// actionable "client not found" message (not a device error, not a panic)
// when the Iceman binary is absent — the common first-run state.
func TestPM3ClientNotInstalled(t *testing.T) {
	t.Setenv("PROMPTZERO_PM3_BIN", "/nonexistent/path/to/pm3-xyzzy")
	t.Setenv("PROMPTZERO_PM3_PORT", "")

	for _, name := range []string{"pm3_hw_status", "pm3_hw_version", "pm3_lf_search", "pm3_hf_search", "pm3_hf_14a_info", "pm3_hf_mfu_info", "pm3_hf_15_info", "pm3_hf_14b_info", "pm3_hf_iclass_info", "pm3_lf_t55xx_detect", "pm3_hf_felica_info", "pm3_hw_tune", "pm3_lf_hid_read", "pm3_lf_em410x_read", "pm3_lf_indala_read", "pm3_lf_awid_read", "pm3_lf_paradox_read", "pm3_lf_pyramid_read", "pm3_lf_viking_read", "pm3_lf_fdxb_read", "pm3_lf_ioprox_read", "pm3_lf_jablotron_read", "pm3_lf_nexwatch_read", "pm3_lf_gproxii_read", "pm3_lf_gallagher_read", "pm3_lf_keri_read", "pm3_lf_noralsy_read", "pm3_lf_securakey_read", "pm3_lf_visa2000_read", "pm3_lf_pac_read", "pm3_lf_presco_read", "pm3_lf_idteck_read", "pm3_lf_motorola_read", "pm3_lf_nedap_read", "pm3_lf_cotag_read", "pm3_hf_mfdes_info", "pm3_hf_mfp_info", "pm3_hf_legic_info", "pm3_hf_topaz_read", "pm3_hf_mf_info", "pm3_lf_em4x05_info"} {
		spec, ok := Get(name)
		if !ok {
			t.Fatalf("%s not registered", name)
		}
		_, err := spec.Handler(context.Background(), &Deps{}, map[string]any{})
		if err == nil {
			t.Errorf("%s: want error when client binary missing, got nil", name)
			continue
		}
		if !strings.Contains(err.Error(), "pm3 client not found") {
			t.Errorf("%s: error = %q, want the install-the-client message", name, err.Error())
		}
	}
}

// TestPM3PortOverride confirms the per-call port arg is accepted (handler
// does not reject it) and still routes through the not-installed guard.
func TestPM3PortOverride(t *testing.T) {
	t.Setenv("PROMPTZERO_PM3_BIN", "/nonexistent/path/to/pm3-xyzzy")
	spec, _ := Get("pm3_hw_version")
	_, err := spec.Handler(context.Background(), &Deps{}, map[string]any{"port": "/dev/ttyACM9"})
	if err == nil || !strings.Contains(err.Error(), "pm3 client not found") {
		t.Fatalf("err = %v, want not-found with port override honoured", err)
	}
}
