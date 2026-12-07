// Package pm3 drives the Iceman Proxmark command-line client (`pm3`) as a
// host subprocess and surfaces its text output as Go values. It is the
// native integration substrate for the Proxmark3 RDV4/Easy and the
// Proxmark5 — PromptZero shells out to the operator-installed `pm3`
// binary exactly the way an operator would at a shell, parses the
// client's human-readable output, and exposes the result through the
// pm3_* [internal/tools.Spec] family.
//
// # Why shell out instead of a native transport
//
// The `pm3` client is the de-facto, stable, scriptable contract for the
// whole Proxmark line; reimplementing its USB protocol in Go is
// multi-month work and would have to track beta Proxmark5 firmware as it
// moves. Shelling out to the maintained Iceman client gives every
// command the firmware supports (LF / HF / UHF) for the cost of parsing
// text. This mirrors how the project already treats external toolchains
// (see internal/containerbridge), but runs on the host rather than in a
// container because a live USB device cannot be driven through the
// Docker bridge (no --device passthrough).
//
// # One-shot vs session
//
// This file implements one-shot invocation: `pm3 [-p PORT] -c "<cmd>"`,
// which starts the client, runs a single command, and exits. It is the
// right shape for stateless reads (hw status/version, lf/hf search). A
// persistent REPL session for stateful multi-command flows (sniff
// start/stop, nested attacks) is a later milestone and will live in a
// sibling session.go.
//
// # Binary + port resolution
//
// The client binary defaults to "pm3" (resolved via PATH) and can be
// overridden with PROMPTZERO_PM3_BIN. The serial port defaults to empty,
// which lets the Iceman client auto-detect the attached device; set
// PROMPTZERO_PM3_PORT (or pass a per-call override) to pin it.
package pm3

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"
)

// Defaults and environment overrides.
const (
	// DefaultBin is the client binary name resolved via PATH when no
	// override is configured.
	DefaultBin = "pm3"

	// DefaultTimeout caps a single one-shot invocation. Antenna-energising
	// reads (lf/hf search) complete in a few seconds; the generous cap
	// absorbs client start-up and a slow USB enumerate.
	DefaultTimeout = 30 * time.Second

	envBin  = "PROMPTZERO_PM3_BIN"
	envPort = "PROMPTZERO_PM3_PORT"
)

// validSerialPort is the allowlist a configured port must match: a local
// serial device only. It deliberately excludes the Iceman client's network
// transport syntaxes (`tcp:host:port`, `udp:…`, `bt:MAC`) — the `port` field
// is an LLM-reachable tool argument, and a read-tier recon command must not
// be steerable into opening a network/Bluetooth connection (egress is gated
// elsewhere in the project). Covers Linux (/dev/ttyACM*, /dev/ttyUSB*,
// /dev/serial/by-id/…), macOS (/dev/cu.*, /dev/tty.*) and Windows (COM*).
var validSerialPort = regexp.MustCompile(
	`^(/dev/tty(ACM|USB)[0-9]+|/dev/serial/by-id/[A-Za-z0-9_.+-]+|/dev/(cu|tty)\.[A-Za-z0-9_.+-]+|COM[0-9]+)$`,
)

// ErrInvalidPort is returned (wrapped) when a configured port is not an
// allowlisted local serial device.
var ErrInvalidPort = errors.New("pm3: invalid serial port")

// ValidatePort enforces the serial-only allowlist on a configured port.
// An empty port is valid — it lets the Iceman client auto-detect the
// attached device. A non-empty value must be a local serial device: values
// starting with '-' (argument injection) or containing ':' or whitespace
// (network transports, token splitting) are rejected before they can reach
// the subprocess argv, as is anything outside [validSerialPort].
func ValidatePort(port string) error {
	p := strings.TrimSpace(port)
	if p == "" {
		return nil
	}
	if strings.HasPrefix(p, "-") {
		return fmt.Errorf("%w %q: must not start with '-'", ErrInvalidPort, p)
	}
	if strings.ContainsAny(p, ": \t\r\n") {
		return fmt.Errorf("%w %q: network transports (tcp:/udp:/bt:) and whitespace are not allowed — pass a local serial device", ErrInvalidPort, p)
	}
	if !validSerialPort.MatchString(p) {
		return fmt.Errorf("%w %q: expected a serial device such as /dev/ttyACM0, /dev/serial/by-id/..., /dev/cu.usbmodem... or COM5", ErrInvalidPort, p)
	}
	return nil
}

// ErrClientNotFound is returned (wrapped) when the `pm3` binary cannot be
// located on PATH. Handlers surface this distinctly so the operator can
// fix their host toolchain rather than mistaking it for a device fault.
var ErrClientNotFound = errors.New("pm3 client binary not found")

// ExecError reports that the `pm3` client ran but exited non-zero. Note
// that the Iceman client frequently reports *command* failures in its
// stdout banner while still exiting zero (the same shape as the Flipper
// CLI), so a nil ExecError does not prove the command succeeded — callers
// must also inspect the output. ExecError specifically captures a
// process-level non-zero exit.
type ExecError struct {
	ExitCode int
	Output   string
}

func (e *ExecError) Error() string {
	out := strings.TrimSpace(e.Output)
	if len(out) > 240 {
		out = out[:240] + "…"
	}
	return fmt.Sprintf("pm3 client exited with code %d: %s", e.ExitCode, out)
}

// runnerFunc executes a prepared command and returns its combined
// stdout+stderr, the process exit code (0 on success, -1 when the process
// did not run to a normal exit), and an error for infrastructure-level
// failures (binary missing, context cancelled). A non-zero exit is NOT an
// error at this layer — it is reported via the returned code so Exec can
// wrap it in a typed [ExecError].
type runnerFunc func(ctx context.Context, bin string, args []string) (out []byte, code int, err error)

// Client is a configured handle to the `pm3` command-line client. The
// zero value is not usable; construct with [NewClient]. Exported fields
// may be adjusted after construction (e.g. a per-call Port override).
type Client struct {
	// Bin is the client binary (name on PATH or absolute path).
	Bin string

	// Port is the serial device passed as `-p`. Empty lets the Iceman
	// client auto-detect the attached Proxmark.
	Port string

	// Timeout caps a single invocation. Zero uses DefaultTimeout.
	Timeout time.Duration

	// run is the injection seam for tests. Nil uses the real exec
	// runner; package-internal tests set it to a fake.
	run runnerFunc
}

// NewClient builds a Client from the environment defaults
// (PROMPTZERO_PM3_BIN, PROMPTZERO_PM3_PORT), falling back to the "pm3"
// binary on PATH and client-side auto-detection of the port.
func NewClient() *Client {
	return &Client{
		Bin:     firstNonEmpty(os.Getenv(envBin), DefaultBin),
		Port:    strings.TrimSpace(os.Getenv(envPort)),
		Timeout: DefaultTimeout,
	}
}

// binName returns the configured binary or the default.
func (c *Client) binName() string {
	if b := strings.TrimSpace(c.Bin); b != "" {
		return b
	}
	return DefaultBin
}

// runner returns the configured runner or the real exec runner.
func (c *Client) runner() runnerFunc {
	if c.run != nil {
		return c.run
	}
	return execRunner
}

// Available reports whether the client binary can be located on PATH. It
// does not prove a Proxmark is attached — only that the toolchain exists.
func (c *Client) Available() bool {
	_, err := exec.LookPath(c.binName())
	return err == nil
}

// Exec runs a single `pm3` command (`pm3 [-p PORT] -c "<command>"`) and
// returns its combined output. The returned error is non-nil only for
// infrastructure failures: a missing binary ([ErrClientNotFound]), a
// timeout, or a non-zero process exit ([ExecError]). In-band command
// failures that the client prints while exiting zero are left in the
// returned string for the caller's parser to detect — Exec never
// fabricates success.
func (c *Client) Exec(ctx context.Context, command string) (string, error) {
	command = strings.TrimSpace(command)
	if command == "" {
		return "", errors.New("pm3: empty command")
	}
	// Enforce the serial-only allowlist before the port can reach the
	// subprocess argv — covers both the per-call override and the
	// PROMPTZERO_PM3_PORT value baked in by NewClient.
	if err := ValidatePort(c.Port); err != nil {
		return "", err
	}

	args := make([]string, 0, 4)
	if p := strings.TrimSpace(c.Port); p != "" {
		args = append(args, "-p", p)
	}
	args = append(args, "-c", command)

	timeout := c.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	out, code, err := c.runner()(runCtx, c.binName(), args)
	outStr := string(out)
	if err != nil {
		return outStr, err
	}
	if code != 0 {
		return outStr, &ExecError{ExitCode: code, Output: outStr}
	}
	return outStr, nil
}

// execRunner is the production runnerFunc. It resolves the binary,
// streams combined output into a buffer, and distinguishes a clean
// non-zero exit (reported via code) from an infrastructure failure
// (reported via err).
func execRunner(ctx context.Context, bin string, args []string) ([]byte, int, error) {
	if _, err := exec.LookPath(bin); err != nil {
		return nil, -1, fmt.Errorf("%w: %q", ErrClientNotFound, bin)
	}

	cmd := exec.CommandContext(ctx, bin, args...)
	var buf bytes.Buffer
	cmd.Stdout = &buf
	cmd.Stderr = &buf

	err := cmd.Run()
	if ctxErr := ctx.Err(); errors.Is(ctxErr, context.DeadlineExceeded) {
		return buf.Bytes(), -1, fmt.Errorf("pm3: command timed out: %q", strings.Join(args, " "))
	}

	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		// Ran to completion with a non-zero status — not an
		// infra error; hand the code back to Exec to wrap.
		return buf.Bytes(), exitErr.ExitCode(), nil
	}
	if err != nil {
		return buf.Bytes(), -1, err
	}
	return buf.Bytes(), 0, nil
}

// firstNonEmpty returns the first argument that is non-empty after
// trimming, or "".
func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}
