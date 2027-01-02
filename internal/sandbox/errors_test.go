package sandbox

import (
	"context"
	"errors"
	"fmt"
	"testing"
)

func TestReasonOf(t *testing.T) {
	missing := NewExitError(ExitRuntime, "no such sandbox", nil).Because(ReasonNotFound)
	for name, tc := range map[string]struct {
		err  error
		want Reason
	}{
		"nil":                   {nil, ""},
		"no reason":             {NewExitError(ExitUsage, "bad flag", nil), ""},
		"direct":                {missing, ReasonNotFound},
		"inside":                {NewExitError(ExitRuntime, "outer", fmt.Errorf("middle: %w", missing)), ReasonNotFound},
		"outer one wins":        {NewExitError(ExitRuntime, "outer", missing).Because(ReasonBusy), ReasonBusy},
		"wrapped":               {WrapExitError("outer", missing), ReasonNotFound},
		"canceled":              {fmt.Errorf("wait: %w", context.Canceled), ReasonCanceled},
		"canceled in ExitError": {NewExitError(ExitRuntime, "wait", context.Canceled), ReasonCanceled},
		"a timeout of our own":  {NewExitError(ExitRuntime, "wait", context.DeadlineExceeded), ""},
		"other error":           {errors.New("disk full"), ""},
	} {
		if got := ReasonOf(tc.err); got != tc.want {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
	}
}
