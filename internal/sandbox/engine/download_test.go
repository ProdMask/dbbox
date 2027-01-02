package engine

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ProdMask/dbbox/internal/sandbox/flock"
)

// quickRetries shortens the waits of a download for a test.
func quickRetries(t *testing.T, idle time.Duration) {
	t.Helper()
	oldIdle, oldWait := downloadIdleLimit, downloadRetryWait
	downloadIdleLimit, downloadRetryWait = idle, time.Millisecond
	t.Cleanup(func() { downloadIdleLimit, downloadRetryWait = oldIdle, oldWait })
}

// flakyArchive serves archive with Range support, but lets the first cuts
// requests end after a quarter of the file.
func flakyArchive(t *testing.T, archive []byte, cuts int32, hits *atomic.Int32, cut func(http.ResponseWriter, *http.Request)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if hits.Add(1) > cuts {
			http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(archive))
			return
		}
		start := 0
		if v := r.Header.Get("Range"); v != "" {
			if _, err := fmt.Sscanf(v, "bytes=%d-", &start); err != nil {
				t.Errorf("Range %q: %v", v, err)
			}
			w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, len(archive)-1, len(archive)))
		}
		w.Header().Set("Content-Length", fmt.Sprint(len(archive)-start))
		if start > 0 {
			w.WriteHeader(http.StatusPartialContent)
		}
		_, _ = w.Write(archive[start:min(start+len(archive)/4, len(archive))])
		w.(http.Flusher).Flush()
		cut(w, r)
	}
}

func dropConnection(w http.ResponseWriter, _ *http.Request) { panic(http.ErrAbortHandler) }
func goSilent(_ http.ResponseWriter, r *http.Request)       { <-r.Context().Done() }

func TestDownload_ContinuesAfterALostOrSilentConnection(t *testing.T) {
	for name, cut := range map[string]func(http.ResponseWriter, *http.Request){"lost": dropConnection, "silent": goSilent} {
		t.Run(name, func(t *testing.T) {
			limit := 10 * time.Second
			if name == "silent" {
				limit = 500 * time.Millisecond
			}
			quickRetries(t, limit)
			archive := mockEngineZip(t)
			var hits atomic.Int32
			m := newMockManager(t, archive, flakyArchive(t, archive, 2, &hits, cut))
			var out bytes.Buffer
			m.Progress = &out
			res, err := m.Resolve(context.Background(), mysql84, "")
			if err != nil || res.Source != "downloaded" {
				t.Fatalf("%+v, %v\n%s", res, err, out.String())
			}
			if hits.Load() != 3 || strings.Count(out.String(), "trying again") != 2 {
				t.Fatalf("%d requests, output:\n%s", hits.Load(), out.String())
			}
		})
	}
}

func TestDownload_SaysThatTheNextRunContinues(t *testing.T) {
	quickRetries(t, 300*time.Millisecond)
	archive := bytes.Repeat([]byte("0123456789"), 900_000)
	for name, tc := range map[string]struct {
		cut  func(http.ResponseWriter, *http.Request)
		want string
	}{
		"lost":   {dropConnection, "lost the connection to 127.0.0.1"},
		"silent": {goSilent, "no data from 127.0.0.1"},
	} {
		t.Run(name, func(t *testing.T) {
			var hits atomic.Int32
			m := newMockManager(t, archive, flakyArchive(t, archive, 100, &hits, tc.cut))
			_, err := m.Resolve(context.Background(), mysql84, "")
			if err == nil {
				t.Fatal("expected an error")
			}
			for _, want := range []string{tc.want, "run the command again", "continues at", "of 9 MB", "--engine-dir"} {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("%q is missing in: %v", want, err)
				}
			}
			for _, bad := range []string{".part", "context", "write"} {
				if strings.Contains(err.Error(), bad) {
					t.Errorf("%q in: %v", bad, err)
				}
			}
		})
	}
}

func TestDownload_SaysWhatToDo(t *testing.T) {
	quickRetries(t, 10*time.Second)
	for status, tc := range map[int]struct {
		tries int32
		want  []string
	}{
		404: {1, []string{"does not have mysql-8.4.4.zip", "update this program", "DBBOX_MIRROR_URL", "--engine-dir"}},
		401: {1, []string{"HTTP 401", "DBBOX_MIRROR_URL"}},
		503: {3, []string{"HTTP 503", "try again later", "--engine-dir"}},
	} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			var hits atomic.Int32
			m := newMockManager(t, []byte("x"), func(w http.ResponseWriter, _ *http.Request) {
				hits.Add(1)
				w.WriteHeader(status)
			})
			_, err := m.Resolve(context.Background(), mysql84, "")
			if err == nil || hits.Load() != tc.tries {
				t.Fatalf("%v after %d requests, want an error after %d", err, hits.Load(), tc.tries)
			}
			for _, want := range tc.want {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("%q is missing in: %v", want, err)
				}
			}
		})
	}
	t.Run("no server", func(t *testing.T) {
		m := newMockManager(t, []byte("x"), nil)
		m.MirrorURL = "http://127.0.0.1:1"
		_, err := m.Resolve(context.Background(), mysql84, "")
		if err == nil || !strings.Contains(err.Error(), "cannot reach 127.0.0.1:1") || !strings.Contains(err.Error(), "check the network") {
			t.Fatalf("got %v", err)
		}
	})
}

func TestDownload_StopsAtOnceWhenCancelled(t *testing.T) {
	archive := bytes.Repeat([]byte("0123456789"), 900_000)
	var hits atomic.Int32
	m := newMockManager(t, archive, flakyArchive(t, archive, 100, &hits, goSilent))
	ctx, cancel := context.WithCancel(context.Background())
	var start time.Time
	go func() {
		defer cancel()
		part := filepath.Join(m.Layout.DownloadsDir(), sha256Hex(archive)+".part")
		for end := time.Now().Add(30 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
			if fi, err := os.Stat(part); err == nil && fi.Size() >= int64(len(archive)/4) {
				break
			}
		}
		start = time.Now()
	}()
	_, err := m.Resolve(ctx, mysql84, "")
	if err == nil || !strings.Contains(err.Error(), "download stopped") || !strings.Contains(err.Error(), "continues at 2 of 9 MB") {
		t.Fatalf("got %v", err)
	}
	if strings.Contains(err.Error(), "network") {
		t.Fatalf("the user stopped it, the network is fine: %v", err)
	}
	if time.Since(start) > 5*time.Second || hits.Load() != 1 {
		t.Fatalf("took %s and %d requests", time.Since(start), hits.Load())
	}
}

type writerFunc func(p []byte) (int, error)

func (fn writerFunc) Write(p []byte) (int, error) { return fn(p) }

func TestInstall_SaysThatItWaitsForAnotherProcess(t *testing.T) {
	m := newMockManager(t, []byte("x"), nil)
	lock, err := flock.Acquire(context.Background(), m.Layout.EngineLockPath(filepath.Base(engineDirOf(m))))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lock.Release() }()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	m.Progress = writerFunc(func(p []byte) (int, error) {
		if strings.Contains(string(p), "Waiting for another process that installs mysql-8.4.4") {
			cancel()
		}
		return len(p), nil
	})
	if _, err := m.Resolve(ctx, mysql84, ""); !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v, want the end after the text", err)
	}
}

func TestProgress(t *testing.T) {
	archive := mockEngineZip(t)
	slow := func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", fmt.Sprint(len(archive)))
		for part := archive; len(part) > 0; {
			n := min(len(part), len(archive)/10+1)
			_, _ = w.Write(part[:n])
			w.(http.Flusher).Flush()
			part = part[n:]
			time.Sleep(20 * time.Millisecond)
		}
	}
	oldInterval, oldTerminal := percentageInterval, isTerminal
	percentageInterval = 30 * time.Millisecond
	t.Cleanup(func() { percentageInterval, isTerminal = oldInterval, oldTerminal })

	for _, terminal := range []bool{false, true} {
		t.Run(fmt.Sprintf("terminal %t", terminal), func(t *testing.T) {
			isTerminal = func(w io.Writer) bool { return w != nil && terminal }
			m := newMockManager(t, archive, slow)
			var out bytes.Buffer
			m.Progress = &out
			if _, err := m.Resolve(context.Background(), mysql84, ""); err != nil {
				t.Fatal(err)
			}
			start := fmt.Sprintf("Downloading mysql 8.4.4 (%s) from %s\n", megabytes(int64(len(archive))), hostOf(m.Manifest.Engines["mysql@8.4"].Platforms[runtime.GOOS+"/"+runtime.GOARCH].URL))
			got := out.String()
			if !strings.HasPrefix(got, start) || !strings.HasSuffix(got, "\nUnpacking mysql 8.4.4\n") {
				t.Fatalf("got %q", got)
			}
			if strings.Contains(got, "%") != terminal {
				t.Fatalf("percentage on terminal=%t: %q", terminal, got)
			}

			// Nothing to say when the engine is there.
			out.Reset()
			if _, err := m.Resolve(context.Background(), mysql84, ""); err != nil || out.Len() != 0 {
				t.Fatalf("%v, %q", err, out.String())
			}
		})
	}
}

func TestInstall_UsesACompleteDownloadWithoutTheNetwork(t *testing.T) {
	archive := mockEngineZip(t)
	m := newMockManager(t, archive, func(http.ResponseWriter, *http.Request) { t.Error("unexpected request") })
	if err := os.MkdirAll(m.Layout.DownloadsDir(), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(m.Layout.DownloadsDir(), sha256Hex(archive)+".part"), archive, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Resolve(context.Background(), mysql84, ""); err != nil {
		t.Fatal(err)
	}
}

func TestInstall_ChecksTheDiskSpaceFirst(t *testing.T) {
	archive := mockEngineZip(t)
	size := int64(len(archive))
	old := freeSpace
	t.Cleanup(func() { freeSpace = old })

	var hits atomic.Int32
	m := newMockManager(t, archive, serveArchive(archive, &hits))
	freeSpace = func(string) (int64, bool) { return size - 1, true }
	if _, err := m.Resolve(context.Background(), mysql84, ""); err == nil || hits.Load() != 0 ||
		!strings.Contains(err.Error(), "not enough disk space") || !strings.Contains(err.Error(), "DBBOX_CACHE") {
		t.Fatalf("%v, %d requests", err, hits.Load())
	}

	var out bytes.Buffer
	m.Progress = &out
	freeSpace = func(string) (int64, bool) { return 3 * size, true }
	if _, err := m.Resolve(context.Background(), mysql84, ""); err != nil || !strings.HasPrefix(out.String(), "warning: mysql 8.4.4 needs about ") {
		t.Fatalf("%v, %q", err, out.String())
	}
	if free, ok := old(t.TempDir()); !ok || free <= 0 {
		t.Fatalf("free space of the temp folder: %d, %t", free, ok)
	}
}
