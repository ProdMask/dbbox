package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"syscall"
	"time"

	"github.com/ProdMask/dbbox/internal/sandbox"
)

const (
	defaultLogTailLines = 100
	logTailChunkBytes   = 64 * 1024
	logFollowChunkBytes = 32 * 1024
	logFollowPollPeriod = 50 * time.Millisecond
)

func printLogsUsage(w io.Writer, cfg Config) {
	fmt.Fprintf(w, `Usage: %s logs <name> [flags]

Show the end of a log of a sandbox.

Flags:
  --server      The log of the database server (default)
  --supervisor  The log of the background process that watches the server
  --load        The log of the last dump load
  --tail <N>    How many lines to show (default: 100)
  --follow      Go on and show new lines until Ctrl+C
`, cfg.cmdName())
}

func runLogs(ctx context.Context, args []string, cfg Config) int {
	fs := newFlagSet("logs")
	var (
		showServer     bool
		showSupervisor bool
		showLoad       bool
		tailLines      int
		follow         bool
	)
	fs.BoolVar(&showServer, "server", false, "show server error.log")
	fs.BoolVar(&showSupervisor, "supervisor", false, "show supervisor.log")
	fs.BoolVar(&showLoad, "load", false, "show dump load.log")
	fs.IntVar(&tailLines, "tail", defaultLogTailLines, "number of trailing lines to print")
	fs.BoolVar(&follow, "follow", false, "follow appended log output")

	parsed, err := parseInterspersedFlags(fs, args)
	if errors.Is(err, flag.ErrHelp) {
		printLogsUsage(cfg.Stdout, cfg)
		return sandbox.ExitOK
	}
	if err != nil {
		return reportError(cfg, err)
	}
	if parsed.hasDashDash || len(parsed.positionals) != 1 {
		return reportError(cfg, sandbox.NewExitErrorWithHint(
			sandbox.ExitUsage,
			"logs requires exactly one sandbox name",
			fmt.Sprintf("usage: %s logs <name> [--server|--supervisor|--load] [--tail N] [--follow]", cfg.cmdName()),
			nil,
		))
	}
	if tailLines < 0 {
		return reportError(cfg, sandbox.NewExitError(sandbox.ExitUsage, fmt.Sprintf("invalid --tail %d: must be >= 0", tailLines), nil))
	}

	selectorCount := 0
	if showServer {
		selectorCount++
	}
	if showSupervisor {
		selectorCount++
	}
	if showLoad {
		selectorCount++
	}
	if selectorCount > 1 {
		return reportError(cfg, sandbox.NewExitErrorWithHint(
			sandbox.ExitUsage,
			"multiple log selectors specified",
			"pass at most one of --server, --supervisor, or --load",
			nil,
		))
	}
	if selectorCount == 0 {
		showServer = true
	}

	name := parsed.positionals[0]
	if err := sandbox.ValidateName(name); err != nil {
		return reportError(cfg, err)
	}

	mgr, err := newManager(cfg)
	if err != nil {
		return reportError(cfg, err)
	}

	// Resolve ID lock-free (Tier 1 names.json read only) so logs --follow never
	// blocks on Tier 2 instance.lock held by up/snap or breaks on snapshot state.
	instID, err := mgr.ResolveInstanceID(ctx, name)
	if err != nil {
		return reportError(cfg, err)
	}

	logsDir := mgr.Layout.LogsDir(instID)
	if _, statErr := os.Lstat(logsDir); statErr == nil {
		if err := sandbox.VerifyNoSymlinkDir(logsDir); err != nil {
			return reportError(cfg, sandbox.NewExitError(sandbox.ExitRefusal, fmt.Sprintf("refusing unsafe logs directory %q", logsDir), err))
		}
	}

	var logPath string
	switch {
	case showSupervisor:
		logPath = mgr.Layout.SupervisorLogPath(instID)
	case showLoad:
		logPath = mgr.Layout.LoadLogPath(instID)
	default:
		logPath = mgr.Layout.ErrorLogPath(instID)
	}

	out := plainTextWriter{cfg.Stdout}
	offset, lastInfo, err := streamInitialLogTail(logPath, tailLines, follow, out)
	if err == nil && follow {
		err = followLogFile(ctx, logsDir, logPath, offset, lastInfo, out)
	}
	if errors.Is(err, syscall.EPIPE) {
		return sandbox.ExitOK // The program that reads the log has seen enough.
	}
	return reportError(cfg, err)
}

// streamInitialLogTail emits the last tailLines lines of logPath in O(1) memory
// using a two-pass algorithm: Pass 1 locates startOffset walking backward with
// a single fixed 64 KiB buffer (slicing strictly to nRead so concurrent
// truncation never emits NUL bytes), and Pass 2 streams [startOffset, size)
// directly to out via io.NewSectionReader + io.CopyBuffer.
func streamInitialLogTail(logPath string, tailLines int, allowMissing bool, out io.Writer) (int64, os.FileInfo, error) {
	f, fi, err := openRegularLogNoFollow(logPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			if allowMissing {
				return 0, nil, nil
			}
			return 0, nil, sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("log file %q does not exist", logPath), err)
		}
		return 0, nil, err
	}
	defer func() { _ = f.Close() }()

	size := fi.Size()
	if size <= 0 || tailLines == 0 {
		return size, fi, nil
	}

	buf := make([]byte, logTailChunkBytes)
	startOffset, err := findTailStartOffset(f, size, tailLines, buf)
	if err != nil {
		return 0, nil, sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("scan log tail from %q", logPath), err)
	}

	if startOffset >= size {
		return size, fi, nil
	}

	sr := io.NewSectionReader(f, startOffset, size-startOffset)
	written, err := io.CopyBuffer(out, sr, buf)
	if err != nil {
		return 0, nil, sandbox.NewExitError(sandbox.ExitRuntime, "write log output", err)
	}
	return startOffset + written, fi, nil
}

func findTailStartOffset(f *os.File, size int64, n int, buf []byte) (int64, error) {
	if size <= 0 || n <= 0 {
		return size, nil
	}

	pos := size
	linesNeeded := n
	ignoreFinalNewline := true

	for pos > 0 {
		readSize := int64(len(buf))
		if readSize > pos {
			readSize = pos
		}
		pos -= readSize

		nRead, err := f.ReadAt(buf[:readSize], pos)
		if err != nil && !errors.Is(err, io.EOF) {
			return 0, err
		}
		chunk := buf[:nRead]
		if len(chunk) == 0 {
			continue
		}

		scanEnd := len(chunk)
		if ignoreFinalNewline {
			ignoreFinalNewline = false
			if chunk[scanEnd-1] == '\n' {
				scanEnd--
			}
		}

		for i := scanEnd - 1; i >= 0; i-- {
			if chunk[i] == '\n' {
				linesNeeded--
				if linesNeeded == 0 {
					return pos + int64(i+1), nil
				}
			}
		}
	}

	return 0, nil
}

func followLogFile(ctx context.Context, logsDir, logPath string, offset int64, lastInfo os.FileInfo, out io.Writer) error {
	ticker := time.NewTicker(logFollowPollPeriod)
	defer ticker.Stop()

	buf := make([]byte, logFollowChunkBytes)
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			if _, statErr := os.Lstat(logsDir); statErr == nil {
				if err := sandbox.VerifyNoSymlinkDir(logsDir); err != nil {
					return sandbox.NewExitError(sandbox.ExitRefusal, fmt.Sprintf("refusing unsafe logs directory %q", logsDir), err)
				}
			}

			f, fi, err := openRegularLogNoFollow(logPath)
			if err != nil {
				if errors.Is(err, os.ErrNotExist) {
					// Reset tracking so delete+recreate streams from byte 0.
					offset = 0
					lastInfo = nil
					continue
				}
				return err
			}

			// Detect file rotation or truncation.
			if (lastInfo != nil && !os.SameFile(lastInfo, fi)) || fi.Size() < offset {
				offset = 0
			}
			lastInfo = fi

			if fi.Size() > offset {
				if _, seekErr := f.Seek(offset, io.SeekStart); seekErr != nil {
					_ = f.Close()
					return sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("seek log file %q", logPath), seekErr)
				}
				n, copyErr := io.CopyBuffer(out, io.LimitReader(f, fi.Size()-offset), buf)
				offset += n
				if copyErr != nil && !errors.Is(copyErr, io.EOF) {
					_ = f.Close()
					return sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("stream log file %q", logPath), copyErr)
				}
			}
			_ = f.Close()
		}
	}
}
