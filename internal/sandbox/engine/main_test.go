package engine

import (
	"os"
	"testing"
	"time"
)

// sleepEnv turns this program into a server that runs.
const sleepEnv = "DBBOX_ENGINE_TEST_SLEEP"

func TestMain(m *testing.M) {
	if os.Getenv(sleepEnv) != "" {
		time.Sleep(time.Minute)
		os.Exit(0)
	}
	SearchInstalled = false
	os.Exit(m.Run())
}
