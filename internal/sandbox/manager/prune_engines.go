package manager

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/ProdMask/dbbox/internal/sandbox"
	"github.com/ProdMask/dbbox/internal/sandbox/engine"
	"github.com/ProdMask/dbbox/internal/sandbox/flock"
)

// keepDownload is how long an interrupted download can be continued.
const keepDownload = 24 * time.Hour

var engineFolder = regexp.MustCompile(`^(mysql|mariadb)-[0-9.]+-(windows|linux|darwin)-(amd64|arm64)$`)

// engineLeftovers removes engine folders that were not unpacked to the end and
// old partial downloads, unless an installation is using them.
func (p *pruner) engineLeftovers() {
	layout := p.m.Layout
	unlessInstalling := func(key string, do func()) {
		lock, ok, err := flock.TryAcquire(layout.EngineLockPath(key))
		if err != nil || !ok {
			return
		}
		defer func() { _ = lock.Release() }()
		do()
	}

	entries, _ := os.ReadDir(layout.EnginesDir())
	for _, de := range entries {
		path := filepath.Join(layout.EnginesDir(), de.Name())
		if !de.IsDir() || !engineFolder.MatchString(de.Name()) || engine.Unpacked(path) {
			continue
		}
		unlessInstalling(de.Name(), func() {
			if fileExists(path) && !engine.Unpacked(path) {
				p.removeLeftover(de.Name(), path, "engine that was not completely unpacked", func() error { return sandbox.RemoveAllWithRetry(path) })
			}
		})
	}

	manifest, err := p.m.EngineAvailable()
	if err != nil {
		manifest = &engine.Manifest{}
	}
	entries, _ = os.ReadDir(layout.DownloadsDir())
	for _, de := range entries {
		sum, isPart := strings.CutSuffix(de.Name(), ".part")
		path := filepath.Join(layout.DownloadsDir(), de.Name())
		if !isPart || !de.Type().IsRegular() || p.fileAge(path) < keepDownload {
			continue
		}
		remove := func() {
			if p.fileAge(path) >= keepDownload {
				p.removeLeftover(de.Name(), path, "download that was not finished", func() error { return sandbox.RemoveWithRetry(path) })
			}
		}
		if key, ok := manifest.KeyOfArchive(sum); ok {
			unlessInstalling(key, remove)
		} else {
			remove()
		}
	}
}
