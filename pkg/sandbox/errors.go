package sandbox

import (
	"errors"
	"fmt"
)

// Exit codes aligned across dbbox and embedders such as ProdMask.
const (
	ExitOK        = 0 // Success.
	ExitRuntime   = 1 // Runtime, OS, I/O, network, or daemon error.
	ExitUsage     = 2 // Invalid CLI usage, identifier, flag conflict, or config.
	ExitRefusal   = 3 // Security or policy refusal (PII gate, sanitizer, foreign PID, lctn).
	ExitReserved  = 4 // Reserved for embedder licence errors.
	ExitIntegrity = 5 // Snapshot manifest or verification integrity failure.
	ExitStateIO   = 6 // Fatal evidence or state persistence failure.
)

// ExitError carries an explicit process exit code and optional actionable hint.
type ExitError struct {
	Code int
	Msg  string
	Hint string
	Err  error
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
	Code        string // e.g. "PORT_CONFLICT", "MISSING_LIB", "VCRUNTIME", "QUARANTINE", "BOOT_FAILED"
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
