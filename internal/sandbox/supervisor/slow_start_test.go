package supervisor

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/ProdMask/dbbox/internal/sandbox"
)

// A healthy server can need minutes on a busy computer. Nobody guesses the flag.
func TestErrorOfASlowStartNamesTheFlag(t *testing.T) {
	fix := newTestFixture(t)
	inst := fix.createInstance(t, "slow", func(i *sandbox.Instance) { i.BootTimeout = "1s" })
	mgr := fix.newManager("DBBOX_TEST_READY_DELAY_MS=8000")
	mgr.Hooks.(*fakeDBHooks).readyDelayMS = 8000 // for the one without a process of its own
	_, up := mgr.StartDetached(context.Background(), inst, 0)
	temporary := fix.createInstance(t, "temporary", func(i *sandbox.Instance) { i.BootTimeout, i.Ephemeral = "1s", true })
	run := mgr.RunEphemeral(context.Background(), temporary, func(sandbox.RuntimeState) error { return nil })
	for name, err := range map[string]error{"up": up, "run": run} {
		var exit *sandbox.ExitError
		if !errors.As(err, &exit) || !strings.Contains(exit.Msg, "was not ready after 1s") || !strings.Contains(exit.Hint, "--boot-timeout") || !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
