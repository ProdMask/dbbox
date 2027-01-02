package loader

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/ProdMask/dbbox/internal/sandbox"
)

type dumpFile struct {
	io.Reader
	io.Closer
}

// OpenDump opens an SQL file and unpacks gzip, whatever the name of the file.
// Files in another format give ExitUsage and a hint.
func OpenDump(path string) (io.ReadCloser, error) { return openDump(path, nil) }

// openDump refuses a file that is not the one that checked describes, or that was
// written since then.
func openDump(path string, checked os.FileInfo) (io.ReadCloser, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("failed to open dump %q", path), err)
	}
	if checked != nil {
		now, err := f.Stat()
		if err != nil || !os.SameFile(now, checked) || now.Size() != checked.Size() || !now.ModTime().Equal(checked.ModTime()) {
			_ = f.Close()
			return nil, dumpChanged(path)
		}
	}
	r, err := decodeDump(f)
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	return dumpFile{r, f}, nil
}

func dumpChanged(path string) error {
	return sandbox.NewExitErrorWithHint(
		sandbox.ExitRefusal,
		fmt.Sprintf("the dump %q has changed since it was checked", path),
		"run the command again when nothing writes the file any more",
		nil,
	).Because(sandbox.ReasonLoadFailed)
}

// OpenInput is OpenDump for standard input. The end of ctx also ends the wait for
// input that does not come.
func OpenInput(ctx context.Context, stdin io.Reader) (io.ReadCloser, error) {
	return openWaiting(ctx, func() (io.ReadCloser, error) { return io.NopCloser(stdin), nil })
}

// openWaiting opens what another program or a person still writes. Opening and
// reading can take for ever, so both happen in the background, and the returned
// reader ends with the error of ctx when ctx is over.
func openWaiting(ctx context.Context, open func() (io.ReadCloser, error)) (io.ReadCloser, error) {
	pr, pw := io.Pipe()
	stop := context.AfterFunc(ctx, func() { _ = pw.CloseWithError(ctx.Err()) })
	go func() {
		defer stop()
		f, err := open()
		if err == nil {
			_, err = io.Copy(pw, f)
			_ = f.Close()
		}
		_ = pw.CloseWithError(err)
	}()
	r, err := decodeDump(pr)
	if err != nil {
		_ = pr.Close()
		return nil, err
	}
	return dumpFile{r, pr}, nil
}

func decodeDump(r io.Reader) (io.Reader, error) {
	br := bufio.NewReaderSize(r, lexerBufSize)
	head, err := br.Peek(6)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, sandbox.NewExitError(sandbox.ExitRuntime, "failed reading SQL dump stream", err)
	}
	if !bytes.HasPrefix(head, []byte{0x1f, 0x8b}) {
		return br, checkDumpFormat(head)
	}
	zr, err := gzip.NewReader(br)
	if err != nil {
		return nil, sandbox.NewExitError(sandbox.ExitRuntime, "failed to decompress gzip dump", err)
	}
	zr.Multistream(false)
	unpacked := bufio.NewReaderSize(&gzipMembers{src: br, zr: zr}, lexerBufSize)
	// An error of the packed data shows up again when the dump is read.
	head, _ = unpacked.Peek(6)
	return unpacked, checkDumpFormat(head)
}

func checkDumpFormat(head []byte) error {
	for _, f := range []struct{ magic, name string }{
		{"PK\x03\x04", "zip"},
		{"BZh", "bzip2"},
		{"\xfd7zXZ\x00", "xz"},
		{"\x28\xb5\x2f\xfd", "zstd"},
	} {
		if bytes.HasPrefix(head, []byte(f.magic)) {
			return sandbox.NewExitErrorWithHint(
				sandbox.ExitUsage,
				fmt.Sprintf("the dump is packed with %s, which is not supported", f.name),
				"unpack it first, or pack it with gzip",
				nil,
			)
		}
	}
	if bytes.HasPrefix(head, []byte{0xff, 0xfe}) || bytes.HasPrefix(head, []byte{0xfe, 0xff}) {
		return sandbox.NewExitErrorWithHint(
			sandbox.ExitUsage,
			"the dump is a UTF-16 file; Windows PowerShell writes it that way with '>'",
			"make the dump again with --result-file=dump.sql instead of '> dump.sql'",
			nil,
		)
	}
	return nil
}

// gzipMembers reads all members of a gzip file one after the other and ignores
// zeros behind the last one, as gunzip does.
type gzipMembers struct {
	src *bufio.Reader
	zr  *gzip.Reader
}

func (g *gzipMembers) Read(p []byte) (int, error) {
	n, err := g.zr.Read(p)
	if !errors.Is(err, io.EOF) {
		return n, err
	}
	for {
		next, err := g.src.Peek(1)
		if err != nil {
			return n, err
		}
		if next[0] != 0 {
			break
		}
		_, _ = g.src.Discard(1)
	}
	if err := g.zr.Reset(g.src); err != nil {
		return n, err
	}
	g.zr.Multistream(false)
	return n, nil
}
