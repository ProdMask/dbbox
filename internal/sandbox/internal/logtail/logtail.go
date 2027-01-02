// Package logtail shows the end of a server log.
package logtail

import (
	"fmt"
	"io"
	"os"
	"strings"
)

const (
	maxLines = 20
	maxBytes = 32 << 10
)

// Print writes the last lines of the log file to w. It writes nothing when w is nil
// or the log is empty. A dump can put any text into the log, also what clears the
// screen, so control characters are replaced.
func Print(w io.Writer, path string) {
	if w == nil {
		return
	}
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return
	}
	start := max(0, fi.Size()-maxBytes)
	data, err := io.ReadAll(io.NewSectionReader(f, start, maxBytes))
	text := strings.TrimSpace(string(data))
	if err != nil || text == "" {
		return
	}
	lines := strings.Split(text, "\n")
	fmt.Fprintln(w, "The end of the server log:")
	for _, line := range lines[max(0, len(lines)-maxLines):] {
		fmt.Fprintf(w, "  %s\n", strings.Map(plain, strings.TrimRight(line, "\r")))
	}
}

func plain(r rune) rune {
	if (r < 0x20 && r != '\t') || r == 0x7f {
		return '?'
	}
	return r
}
