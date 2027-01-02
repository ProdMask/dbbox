package supervisor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/ProdMask/dbbox/internal/sandbox"
)

// The background process sends its error as JSON. Nothing may get lost.
func TestErrorsKeepTheirPartsAcrossTheFrame(t *testing.T) {
	for _, tc := range []struct {
		sent error
		want sandbox.ExitError
	}{
		{formatStartupFailure(nil, &sandbox.DiagnosedError{Reason: sandbox.ReasonPortInUse, Summary: "the port is taken", Remediation: "pass --port"}, 1, ""),
			sandbox.ExitError{Code: 1, Reason: sandbox.ReasonPortInUse, Msg: "the port is taken", Hint: "pass --port"}},
		{sandbox.NewExitError(sandbox.ExitStateIO, "write", errors.New("disk full")), sandbox.ExitError{Code: 6, Msg: "write: disk full"}},
		{fmt.Errorf("start: %w", context.Canceled), sandbox.ExitError{Code: 1, Reason: sandbox.ReasonCanceled, Msg: "start: context canceled"}},
	} {
		raw, err := json.Marshal(errorFrame(tc.sent))
		if err != nil {
			t.Fatal(err)
		}
		var frame ReadinessFrame
		if err := json.Unmarshal(raw, &frame); err != nil {
			t.Fatal(err)
		}
		if got := frame.err(); *got != tc.want {
			t.Errorf("%v: got %+v, want %+v", tc.sent, *got, tc.want)
		}
	}
}

func TestStartupFailureTellsTheReadinessError(t *testing.T) {
	ready := errors.New("server @@datadir does not match")
	for name, err := range map[string]error{
		"diagnosed":            formatStartupFailure(ready, &sandbox.DiagnosedError{Summary: "exited with status 1", Remediation: "look at the log"}, 1, "tail"),
		"diagnosed with cause": formatStartupFailure(ready, &sandbox.DiagnosedError{Summary: "exited with status 1", Cause: errors.New("disk")}, 1, "tail"),
		"not diagnosed":        formatStartupFailure(ready, nil, 1, "tail"),
	} {
		if !errors.Is(err, ready) || !strings.Contains(err.Error(), ready.Error()) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if got := formatStartupFailure(nil, &sandbox.DiagnosedError{Summary: "exited"}, 1, "").Error(); got != "exited" {
		t.Errorf("without a readiness error: %q", got)
	}
}
