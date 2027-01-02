package dbbox

import (
	"context"
	"errors"

	"github.com/ProdMask/dbbox/internal/sandbox"
)

// Reason tells a program why a call failed. More reasons can be added.
type Reason string

const (
	ReasonInvalidArgument Reason = "invalid_argument" // a name or an option can't be used like this
	ReasonNotFound        Reason = "not_found"        // no sandbox or snapshot has that name
	ReasonNotRunning      Reason = "not_running"      // the sandbox must run for this
	ReasonRunning         Reason = "running"          // the sandbox must not run for this
	ReasonExists          Reason = "exists"           // a sandbox or snapshot with that name is there
	ReasonBusy            Reason = "busy"             // something uses it, often it helps to try again later
	ReasonOffline         Reason = "offline"          // a download is needed and not allowed
	ReasonPortInUse       Reason = "port_in_use"
	ReasonMissingLibrary  Reason = "missing_library"  // the server needs a library of the system
	ReasonEngineNotFound  Reason = "engine_not_found" // no server for this version, system or folder
	ReasonLoadFailed      Reason = "load_failed"      // the dump was refused or has an error
	ReasonNotLoaded       Reason = "not_loaded"       // the load of its dump was interrupted: make the sandbox again with Recreate
	ReasonCanceled        Reason = "canceled"         // your context was cancelled or its time is over
)

// Error is the type of all errors of this package. Get it with errors.As. It wraps
// what caused it, also the error of your own function in Run or LoadGate, so
// errors.Is finds that. When your function returns the error of another call of this
// package, Run can have the Reason of that call.
type Error struct {
	// Reason is empty when none of the reasons fits.
	Reason Reason
	// ExitCode is what the dbbox command would end with: 2 for a wrong name or
	// option, 3 for a refused dump, 5 for damaged files, 6 when the state can't be
	// saved, otherwise 1.
	ExitCode int
	// Message says what happened. Its text can change, use Reason to decide.
	Message string
	// Hint says what to do about it, for people who use the dbbox command. It can
	// be empty.
	Hint string

	cause error
}

// Error returns the message and the hint.
func (e *Error) Error() string {
	if e.Hint == "" {
		return e.Message
	}
	return e.Message + " (hint: " + e.Hint + ")"
}

// Unwrap returns the error behind this one, for errors.Is.
func (e *Error) Unwrap() error { return e.cause }

func invalidArgument(message string) error {
	return &Error{Reason: ReasonInvalidArgument, ExitCode: sandbox.ExitUsage, Message: message}
}

// publicError turns an error of the internal packages into an *Error.
func publicError(ctx context.Context, err error) error {
	if err == nil {
		return nil
	}
	out := &Error{
		Reason:   Reason(sandbox.ReasonOf(err)),
		ExitCode: sandbox.ExitCode(err),
		Message:  err.Error(),
		cause:    err,
	}
	var ee *sandbox.ExitError
	if errors.As(err, &ee) && ee.Hint != "" {
		plain := *ee
		plain.Hint = ""
		out.Message, out.Hint = plain.Error(), ee.Hint
	}
	switch {
	case ctx != nil && ctx.Err() != nil:
		out.Reason = ReasonCanceled
	case out.Reason == "" && out.ExitCode == sandbox.ExitUsage:
		out.Reason = ReasonInvalidArgument
	}
	return out
}
