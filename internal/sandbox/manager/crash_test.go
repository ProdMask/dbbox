package manager

import (
	"context"
	"slices"
	"testing"

	"github.com/ProdMask/dbbox/internal/sandbox"
)

func TestUpAfterACrashSaysSoInOneLine(t *testing.T) {
	const note = "the server was not shut down cleanly last time and repairs its data now"
	for summary, want := range map[string]string{"": note, "1 [ERROR] last words": note + ": 1 [ERROR] last words"} {
		h := newTestHarness(t, nil)
		inst := upStopped(t, h, "shop")
		h.sup.states[inst.ID] = sandbox.RuntimeState{State: sandbox.StateCrashed, LastCrashSummary: summary}
		res, err := h.mgr.Up(context.Background(), UpOptions{Name: "shop"})
		if err != nil || !slices.Contains(res.Warnings, want) {
			t.Errorf("warnings %q, %v, want %q", res.Warnings, err, want)
		}
		if res, err := h.mgr.Up(context.Background(), UpOptions{Name: "shop"}); err != nil || slices.Contains(res.Warnings, want) {
			t.Errorf("while it runs: %q, %v", res.Warnings, err)
		}
	}
}
