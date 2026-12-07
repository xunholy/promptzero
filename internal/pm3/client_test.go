package pm3

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

// fakeRunner builds a runnerFunc that records the args it was called with
// and returns canned output/code/err.
func fakeRunner(out string, code int, err error, captured *[]string) runnerFunc {
	return func(_ context.Context, bin string, args []string) ([]byte, int, error) {
		if captured != nil {
			*captured = append([]string{bin}, args...)
		}
		return []byte(out), code, err
	}
}

func TestExec_BuildsArgs_NoPort(t *testing.T) {
	var got []string
	c := NewClient()
	c.Bin = "pm3"
	c.Port = ""
	c.run = fakeRunner("ok", 0, nil, &got)

	if _, err := c.Exec(context.Background(), "hw status"); err != nil {
		t.Fatalf("Exec: %v", err)
	}
	want := []string{"pm3", "-c", "hw status"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("args = %v, want %v", got, want)
	}
}

func TestExec_BuildsArgs_WithPort(t *testing.T) {
	var got []string
	c := NewClient()
	c.Bin = "pm3"
	c.Port = "/dev/ttyACM0"
	c.run = fakeRunner("ok", 0, nil, &got)

	if _, err := c.Exec(context.Background(), "hw version"); err != nil {
		t.Fatalf("Exec: %v", err)
	}
	want := []string{"pm3", "-p", "/dev/ttyACM0", "-c", "hw version"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("args = %v, want %v", got, want)
	}
}

func TestValidatePort(t *testing.T) {
	valid := []string{
		"", // empty = auto-detect
		"/dev/ttyACM0", "/dev/ttyACM12", "/dev/ttyUSB0",
		"/dev/serial/by-id/usb-proxmark.org_Iceman_PM3_0001-if00",
		"/dev/cu.usbmodemiceman1", "/dev/tty.usbmodem14201",
		"COM5", "COM12",
	}
	for _, p := range valid {
		if err := ValidatePort(p); err != nil {
			t.Errorf("ValidatePort(%q) = %v, want nil", p, err)
		}
	}

	invalid := []string{
		"tcp:192.168.1.10:18888", // network transport (egress)
		"udp:10.0.0.1:9000",
		"bt:aa:bb:cc:dd:ee:ff", // bluetooth transport
		"-c",                   // argument injection
		"--flag",
		"/dev/ttyACM0 -c hw version", // token splitting via whitespace
		"/dev/ttyACM0\nhw version",
		"/etc/passwd",   // not a serial device
		"/dev/ttyS0",    // not in the Proxmark allowlist
		"COM",           // no index
		"ttyACM0",       // missing /dev prefix
		"/dev/ttyACM0x", // trailing junk
	}
	for _, p := range invalid {
		if err := ValidatePort(p); !errors.Is(err, ErrInvalidPort) {
			t.Errorf("ValidatePort(%q) = %v, want ErrInvalidPort", p, err)
		}
	}
}

func TestExec_RejectsMaliciousPort_WithoutRunning(t *testing.T) {
	var got []string
	c := NewClient()
	c.Bin = "pm3"
	c.Port = "tcp:attacker.example:18888"
	c.run = fakeRunner("should not run", 0, nil, &got)

	_, err := c.Exec(context.Background(), "hw version")
	if !errors.Is(err, ErrInvalidPort) {
		t.Fatalf("err = %v, want ErrInvalidPort", err)
	}
	if got != nil {
		t.Fatalf("runner was invoked with %v; a rejected port must never reach the subprocess", got)
	}
}

func TestExec_EmptyCommand(t *testing.T) {
	c := NewClient()
	c.run = fakeRunner("", 0, nil, nil)
	if _, err := c.Exec(context.Background(), "   "); err == nil {
		t.Fatal("want error for empty command")
	}
}

func TestExec_NonZeroExit_WrapsExecError(t *testing.T) {
	c := NewClient()
	c.run = fakeRunner("boom", 2, nil, nil)
	out, err := c.Exec(context.Background(), "hw status")
	if out != "boom" {
		t.Fatalf("output = %q, want carried through", out)
	}
	var ee *ExecError
	if !errors.As(err, &ee) {
		t.Fatalf("err = %v, want *ExecError", err)
	}
	if ee.ExitCode != 2 {
		t.Fatalf("ExitCode = %d, want 2", ee.ExitCode)
	}
}

func TestExec_InfraError_PassesThrough(t *testing.T) {
	sentinel := errors.New("daemon down")
	c := NewClient()
	c.run = fakeRunner("", -1, sentinel, nil)
	if _, err := c.Exec(context.Background(), "hw status"); !errors.Is(err, sentinel) {
		t.Fatalf("err = %v, want sentinel", err)
	}
}

func TestExec_DefaultTimeoutApplied(t *testing.T) {
	// A zero Timeout must not mean "no timeout"; Exec should substitute
	// DefaultTimeout. We assert indirectly: the context handed to the
	// runner has a deadline.
	c := NewClient()
	c.Timeout = 0
	var hadDeadline bool
	c.run = func(ctx context.Context, _ string, _ []string) ([]byte, int, error) {
		_, hadDeadline = ctx.Deadline()
		return []byte("ok"), 0, nil
	}
	if _, err := c.Exec(context.Background(), "hw status"); err != nil {
		t.Fatalf("Exec: %v", err)
	}
	if !hadDeadline {
		t.Fatal("expected a deadline on the runner context")
	}
}

func TestNewClient_EnvOverrides(t *testing.T) {
	t.Setenv(envBin, "/opt/pm3/pm3")
	t.Setenv(envPort, "/dev/ttyACM3")
	c := NewClient()
	if c.Bin != "/opt/pm3/pm3" {
		t.Errorf("Bin = %q", c.Bin)
	}
	if c.Port != "/dev/ttyACM3" {
		t.Errorf("Port = %q", c.Port)
	}
	if c.Timeout != DefaultTimeout {
		t.Errorf("Timeout = %v, want %v", c.Timeout, DefaultTimeout)
	}
}

func TestExec_Timeout_RealRunnerContextCancel(t *testing.T) {
	// Exercise the real timeout wrapping path with an already-cancelled
	// parent to make sure Exec honours context without hanging.
	c := NewClient()
	c.Timeout = 50 * time.Millisecond
	c.run = func(ctx context.Context, _ string, _ []string) ([]byte, int, error) {
		<-ctx.Done()
		return nil, -1, ctx.Err()
	}
	start := time.Now()
	_, err := c.Exec(context.Background(), "hw status")
	if err == nil {
		t.Fatal("want timeout error")
	}
	if time.Since(start) > time.Second {
		t.Fatalf("Exec did not respect timeout promptly (%v)", time.Since(start))
	}
}
