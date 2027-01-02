// Package waiting tells the user what a command waits for.
package waiting

import (
	"fmt"
	"io"
	"sync"
	"time"
)

// Interval is the time before the first line and between two lines.
var Interval = 5 * time.Second

// Note writes text and the time that has passed to w at every Interval, until
// done is called. A nil w gets nothing.
func Note(w io.Writer, text string) (done func()) {
	return NoteFunc(w, func() string { return text })
}

// NoteFunc is Note with a text that can change while the command waits.
func NoteFunc(w io.Writer, text func() string) (done func()) {
	if w == nil {
		return func() {}
	}
	start := time.Now()
	stop, stopped := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(stopped)
		ticker := time.NewTicker(Interval)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				fmt.Fprintf(w, "%s (%s)\n", text(), time.Since(start).Round(time.Second))
			}
		}
	}()
	return sync.OnceFunc(func() {
		close(stop)
		<-stopped
	})
}
