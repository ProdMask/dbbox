//go:build linux

package procinfo

import (
	"os"
	"strings"
	"testing"
)

// The start id must not depend on the wall clock: /proc/stat's btime moves when
// the clock is corrected.
func TestLinuxStartID(t *testing.T) {
	info, err := Inspect(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	stat, err := os.ReadFile("/proc/self/stat")
	if err != nil {
		t.Fatal(err)
	}
	ticks := strings.Fields(string(stat[strings.LastIndexByte(string(stat), ')')+1:]))[19]
	want := ticks
	if boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id"); err == nil {
		want = strings.TrimSpace(string(boot)) + ":" + ticks
	}
	if info.StartID != want {
		t.Fatalf("StartID = %q, want %q", info.StartID, want)
	}
}
