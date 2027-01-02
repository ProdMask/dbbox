package waiting

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

func TestNote(t *testing.T) {
	defer func(d time.Duration) { Interval = d }(Interval)
	Interval = 20 * time.Millisecond

	var quick bytes.Buffer
	Note(&quick, "waiting for x")()
	if quick.Len() != 0 {
		t.Errorf("a short wait wrote %q", quick.String())
	}

	var slow bytes.Buffer
	done := Note(&slow, "waiting for x")
	time.Sleep(300 * time.Millisecond)
	done()
	written := slow.String()
	if n := strings.Count(written, "waiting for x ("); n < 2 {
		t.Errorf("a long wait wrote %d lines: %q", n, written)
	}
	time.Sleep(50 * time.Millisecond)
	done()
	if slow.String() != written {
		t.Error("written after the wait was over")
	}

	Note(nil, "waiting for x")()
}
