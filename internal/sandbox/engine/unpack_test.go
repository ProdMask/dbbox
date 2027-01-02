package engine

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"io"
	"math/rand/v2"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ulikunitz/xz"
)

type countingReader struct {
	r     io.Reader
	reads int
}

func (c *countingReader) Read(p []byte) (int, error) {
	c.reads++
	return c.r.Read(p)
}

func TestOpenTarStream_ReadsXZInLargeBlocks(t *testing.T) {
	body := make([]byte, 1<<20)
	for i := range body {
		body[i] = byte(i * i >> 7)
	}
	xzBytes := writeTarXZFile(t, filepath.Join(t.TempDir(), "a.tar.xz"), []archiveEntry{{Name: "m/bin/mysqld", Body: body}})

	src := &countingReader{r: bytes.NewReader(xzBytes)}
	stream, err := openTarStream(src, "tar.xz")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(io.Discard, stream); err != nil {
		t.Fatal(err)
	}
	if src.reads > 10 {
		t.Fatalf("%d reads for %d compressed bytes, want a few large ones", src.reads, len(xzBytes))
	}
}

func TestExtractArchive_StopsWhenCancelled(t *testing.T) {
	tmp := t.TempDir()
	entries := []archiveEntry{
		{Name: "m/bin/mysqld", Body: bytes.Repeat([]byte("x"), 1<<20)},
		{Name: "m/mysql-test/big", Body: bytes.Repeat([]byte("y"), 1<<20)},
	}
	writeTarGZFile(t, filepath.Join(tmp, "a.tar.gz"), entries)
	writeTarXZFile(t, filepath.Join(tmp, "a.tar.xz"), entries)
	writeZipFile(t, filepath.Join(tmp, "a.zip"), entries)

	for _, format := range []string{"tar.gz", "tar.xz", "zip"} {
		t.Run(format, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			err := extractArchive(ctx, filepath.Join(tmp, "a."+format), format, t.TempDir(), nil)
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("got %v, want context.Canceled", err)
			}
		})
	}
}

func TestExtractArchive_StopsInTheMiddleOfAFile(t *testing.T) {
	arc := filepath.Join(t.TempDir(), "a.tar.xz")
	f, err := os.Create(arc)
	if err != nil {
		t.Fatal(err)
	}
	pr, pw := io.Pipe()
	go func() {
		tw := tar.NewWriter(pw)
		_ = tw.WriteHeader(&tar.Header{Name: "m/bin/mysqld", Typeflag: tar.TypeReg, Mode: 0o755, Size: 64 << 20})
		_, _ = io.CopyN(tw, zeros{}, 64<<20)
		_ = pw.CloseWithError(tw.Close())
	}()
	if err := compressXZ(f, pr); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	dest := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		for ctx.Err() == nil {
			if fi, err := os.Stat(filepath.Join(dest, "bin", "mysqld")); err == nil && fi.Size() > 0 {
				cancel()
			}
			time.Sleep(time.Millisecond)
		}
	}()
	defer cancel()
	if err := extractArchive(ctx, arc, "tar.xz", dest, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v, want context.Canceled", err)
	}
	if fi, err := os.Stat(filepath.Join(dest, "bin", "mysqld")); err != nil || fi.Size() == 64<<20 {
		t.Fatalf("file was written to the end (%v, %v)", fi, err)
	}
}

type zeros struct{}

func (zeros) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

func compressXZ(w io.Writer, r io.Reader) error {
	xw, err := xz.NewWriter(w)
	if err != nil {
		return err
	}
	if _, err := io.Copy(xw, r); err != nil {
		return err
	}
	return xw.Close()
}

func TestExtractArchive_LimitGrowsWithTheArchive(t *testing.T) {
	oldBase, oldCeiling := maxArchiveExtractBytes, maxArchiveExtractCeiling
	t.Cleanup(func() { maxArchiveExtractBytes, maxArchiveExtractCeiling = oldBase, oldCeiling })

	noise := make([]byte, 64<<10)
	_, _ = rand.NewChaCha8([32]byte{}).Read(noise)
	tmp := t.TempDir()
	entries := []archiveEntry{{Name: "m/bin/mysqld", Body: append(noise, make([]byte, 64<<10)...)}}
	writeTarGZFile(t, filepath.Join(tmp, "a.tar.gz"), entries)
	writeZipFile(t, filepath.Join(tmp, "a.zip"), entries)

	for _, format := range []string{"tar.gz", "zip"} {
		maxArchiveExtractBytes, maxArchiveExtractCeiling = 1<<10, 1<<30
		if err := extractArchive(context.Background(), filepath.Join(tmp, "a."+format), format, t.TempDir(), nil); err != nil {
			t.Errorf("%s: normal ratio refused: %v", format, err)
		}
		maxArchiveExtractCeiling = 100 << 10
		if err := extractArchive(context.Background(), filepath.Join(tmp, "a."+format), format, t.TempDir(), nil); err == nil {
			t.Errorf("%s: 128 KiB unpacked with a ceiling of 100 KiB", format)
		}
	}

	maxArchiveExtractBytes, maxArchiveExtractCeiling = oldBase, oldCeiling
	for size, want := range map[int64]int64{61_608_108: 4 << 30, 880_055_484: 16 << 30} {
		if got := extractLimit(size); got != want {
			t.Errorf("limit for %d bytes: %d, want %d", size, got, want)
		}
	}
}

func TestShouldKeepArchivePath(t *testing.T) {
	for p, want := range map[string]bool{
		"bin/mysqld":                      true,
		"bin/mysqld-debug":                false,
		"bin/mysqld-debug.exe":            false,
		"lib/plugin/auth_socket.so":       true,
		"lib/plugin/debug":                false,
		"lib/plugin/debug/auth_socket.so": false,
		"lib/plugin/debugger.so":          true,
		"mysql-test/t/a.test":             false,
		"mariadb-test/t/a.test":           false,
		"share/english/errmsg.sys":        true,
		"scripts/mariadb-install-db":      true,
	} {
		if got := shouldKeepArchivePath(p); got != want {
			t.Errorf("%s: %t, want %t", p, got, want)
		}
	}
}
