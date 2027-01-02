package sandbox

import (
	"context"
	"errors"
	"fmt"
)

// Exit codes of dbbox. 4 is not used.
const (
	ExitOK      = 0 // Success.
	ExitRuntime = 1 // Runtime, OS, I/O, network, or daemon error.
	ExitUsage   = 2 // Invalid CLI usage, identifier, flag conflict, or config.
	ExitRefusal = 3 // Security or policy refusal (PII gate, sanitizer, foreign PID, lctn).

	ExitIntegrity = 5 // Snapshot manifest or verification integrity failure.
	ExitStateIO   = 6 // Fatal evidence or state persistence failure.
)

// ErrStillStopping is returned when a server has been asked to stop and has not
// ended in time. It goes on shutting down.
var ErrStillStopping = errors.New("the server is still shutting down")

// Reason tells programs why something failed. It is empty when nothing fits; more
// values can be added.
type Reason string

const (
	ReasonNotFound       Reason = "not_found"   // no sandbox or snapshot has that name
	ReasonNotRunning     Reason = "not_running" // the sandbox must run for this
	ReasonRunning        Reason = "running"     // the sandbox must not run for this
	ReasonExists         Reason = "exists"      // a sandbox or snapshot with that name is there
	ReasonBusy           Reason = "busy"        // something uses it, often it helps to try again later
	ReasonOffline        Reason = "offline"     // a download is needed and not allowed
	ReasonPortInUse      Reason = "port_in_use"
	ReasonMissingLibrary Reason = "missing_library"  // the server needs a library of the system
	ReasonEngineNotFound Reason = "engine_not_found" // no server for this version, system or folder
	ReasonLoadFailed     Reason = "load_failed"      // the dump was refused or has an error
	ReasonNotLoaded      Reason = "not_loaded"       // the load of its dump was interrupted
	ReasonCanceled       Reason = "canceled"         // the caller cancelled the context
)

// ExitError carries an explicit process exit code and optional actionable hint.
// Its Reason may be in an error inside it, see ReasonOf.
type ExitError struct {
	Code   int
	Reason Reason
	Msg    string
	Hint   string
	Err    error
}

// Because sets the reason of e and returns e.
func (e *ExitError) Because(r Reason) *ExitError {
	e.Reason = r
	return e
}

// ReasonOf returns the first reason that err or an error inside it has.
func ReasonOf(err error) Reason {
	var ee *ExitError
	for e := err; errors.As(e, &ee); e = ee.Err {
		if ee.Reason != "" {
			return ee.Reason
		}
	}
	if errors.Is(err, context.Canceled) {
		return ReasonCanceled
	}
	return ""
}

func (e *ExitError) Error() string {
	if e == nil {
		return ""
	}
	base := e.Msg
	if base == "" && e.Err != nil {
		base = e.Err.Error()
	} else if e.Err != nil && e.Msg != "" {
		base = fmt.Sprintf("%s: %v", e.Msg, e.Err)
	}
	if e.Hint != "" {
		return fmt.Sprintf("%s (hint: %s)", base, e.Hint)
	}
	return base
}

func (e *ExitError) Unwrap() error { return e.Err }

// NewExitError constructs an ExitError with the given exit code.
func NewExitError(code int, msg string, err error) *ExitError {
	return &ExitError{Code: code, Msg: msg, Err: err}
}

// NewExitErrorWithHint constructs an ExitError with an actionable user hint.
func NewExitErrorWithHint(code int, msg, hint string, err error) *ExitError {
	return &ExitError{Code: code, Msg: msg, Hint: hint, Err: err}
}

// WrapExitError puts msg in front of err and keeps its exit code, reason and hint.
func WrapExitError(msg string, err error) *ExitError {
	out := &ExitError{Code: ExitCode(err), Msg: msg, Err: err}
	if ee, ok := err.(*ExitError); ok {
		plain := *ee
		plain.Hint = ""
		out.Hint, out.Err = ee.Hint, &plain
	}
	return out
}

// ExitCode extracts the exit code from err, defaulting to ExitOK for nil and
// ExitRuntime for non-ExitError failures.
func ExitCode(err error) int {
	if err == nil {
		return ExitOK
	}
	var ee *ExitError
	if errors.As(err, &ee) && ee.Code > 0 {
		return ee.Code
	}
	return ExitRuntime
}

// DiagnosedError captures classified daemon startup or pre-flight failures.
type DiagnosedError struct {
	Reason      Reason
	Retryable   bool
	Summary     string
	Remediation string
	Cause       error
}

func (d *DiagnosedError) Error() string {
	if d == nil {
		return ""
	}
	if d.Remediation != "" {
		return fmt.Sprintf("%s: %s", d.Summary, d.Remediation)
	}
	return d.Summary
}

func (d *DiagnosedError) Unwrap() error { return d.Cause }
