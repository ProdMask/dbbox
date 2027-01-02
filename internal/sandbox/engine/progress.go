package engine

import (
	"fmt"
	"io"
	"os"
	"time"
)

func (m *Manager) notef(format string, args ...any) {
	if m != nil && m.Progress != nil {
		fmt.Fprintf(m.Progress, format+"\n", args...)
	}
}

// progressLine rewrites one line with a percentage every few seconds. On
// anything but a terminal it prints nothing.
type progressLine struct {
	w     io.Writer
	last  time.Time
	shown bool
}

func (m *Manager) newProgressLine() *progressLine {
	if m == nil || !isTerminal(m.Progress) {
		return &progressLine{}
	}
	return &progressLine{w: m.Progress, last: time.Now()}
}

func (l *progressLine) show(done, total int64) {
	if l.w == nil || total <= 0 || time.Since(l.last) < percentageInterval {
		return
	}
	l.last, l.shown = time.Now(), true
	fmt.Fprintf(l.w, "\r%3d%% (%s)", done*100/total, sizeProgress(done, total))
}

func (l *progressLine) end() {
	if l.shown {
		fmt.Fprintln(l.w)
	}
}

var isTerminal = func(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	fi, err := f.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

func megabytes(n int64) string {
	return fmt.Sprintf("%d MB", (n+500_000)/1_000_000)
}

func sizeProgress(done, total int64) string {
	if total <= 0 {
		return megabytes(done)
	}
	return fmt.Sprintf("%d of %s", (done+500_000)/1_000_000, megabytes(total))
}
