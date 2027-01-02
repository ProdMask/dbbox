package supervisor

import (
	"testing"
	"time"
)

// Real servers count COM_QUIT in Questions. Each idle check opens its own
// connection, so between two checks the counter grows by two: the quit of the
// previous check and the SHOW STATUS of this one.
func TestIdleTTLTrackerIgnoresItsOwnChecks(t *testing.T) {
	const ttl = 60 * time.Second
	start := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	run := func(step int64) (expired bool) {
		var tr idleTTLTracker
		for i := range int64(5) {
			expired = tr.observe(idleSample{
				threads:   1,
				questions: 100 + i*step,
				at:        start.Add(time.Duration(i) * 30 * time.Second),
			}, ttl)
			if expired {
				return true
			}
		}
		return false
	}
	if !run(2) {
		t.Error("an unused server never expired: the check's own connection counted as activity")
	}
	// The cheapest use by somebody else is connect and quit.
	if run(3) {
		t.Error("a server in use expired")
	}
}
