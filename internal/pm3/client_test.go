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
