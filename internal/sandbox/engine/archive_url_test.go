package engine

import (
	"bytes"
	"context"
	"net/http"
	"path"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Vendors move old versions to another place. A program that was built before
// that must still find them.
func TestDownload_FromTheArchiveWhenTheFileHasMoved(t *testing.T) {
	archive := mockEngineZip(t)
	platform := runtime.GOOS + "/" + runtime.GOARCH
	for name, tc := range map[string]struct {
		archiveURL, mirror bool
		ok                 bool
	}{
		"moved":              {archiveURL: true, ok: true},
		"no archive":         {},
		"not for the mirror": {archiveURL: true, mirror: true},
	} {
		t.Run(name, func(t *testing.T) {
			var archiveHits atomic.Int32
			m := newMockManager(t, archive, func(w http.ResponseWriter, r *http.Request) {
				if !strings.HasPrefix(r.URL.Path, "/old/") {
					http.NotFound(w, r)
					return
				}
				archiveHits.Add(1)
				http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(archive))
			})
			entry := m.Manifest.Engines["mysql@8.4"].Platforms[platform]
			base := strings.TrimSuffix(entry.URL, "/mysql-8.4.4.zip")
			if tc.archiveURL {
				entry.ArchiveURL = base + "/old/mysql-8.4.4.zip"
			}
			m.Manifest.Engines["mysql@8.4"].Platforms[platform] = entry
			if tc.mirror {
				m.MirrorURL = base + "/mirror"
			}
			var out bytes.Buffer
			m.Progress = &out
			_, err := m.Resolve(context.Background(), mysql84, "")
			if (err == nil) != tc.ok || (archiveHits.Load() > 0) != tc.ok {
				t.Fatalf("%d requests to the archive, %v\n%s", archiveHits.Load(), err, out.String())
			}
			if err != nil && !strings.Contains(err.Error(), "does not have mysql-8.4.4.zip (HTTP 404)") {
				t.Errorf("got %v", err)
			}
		})
	}
}

func TestEmbeddedManifest_MySQLFilesAlsoHaveAnArchiveAddress(t *testing.T) {
	m, err := EmbeddedManifest()
	if err != nil {
		t.Fatal(err)
	}
	for _, series := range []string{"mysql@8.4", "mysql@8.0"} {
		for platform, entry := range m.Engines[series].Platforms {
			if !strings.HasPrefix(entry.ArchiveURL, "https://downloads.mysql.com/archives/") || path.Base(entry.ArchiveURL) != path.Base(entry.URL) {
				t.Errorf("%s on %s: %q and %q", series, platform, entry.URL, entry.ArchiveURL)
			}
		}
	}
}
