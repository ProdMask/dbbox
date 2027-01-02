package engine

import (
	"bytes"
	"context"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/ProdMask/dbbox/internal/sandbox"
)

// MySQL publishes security updates as 8.4.13.1, but the programs in such an archive
// still call themselves 8.4.13.
func TestInstall_VersionWithAnUpdateNumber(t *testing.T) {
	ctx := context.Background()
	archive := mockEngineZip(t) // reports 8.4.4
	var hits atomic.Int32
	m := newMockManager(t, archive, serveArchive(archive, &hits))

	// An installation from before the update.
	if res, err := m.Resolve(ctx, mysql84, ""); err != nil || res.Spec.Version != "8.4.4" {
		t.Fatalf("got %+v, %v", res.Spec, err)
	}
	platform := runtime.GOOS + "/" + runtime.GOARCH
	entry := m.Manifest.Engines["mysql@8.4"].Platforms[platform]
	entry.Version = "8.4.4.1"
	m.Manifest.Engines["mysql@8.4"].Platforms[platform] = entry

	var notes bytes.Buffer
	m.Progress = &notes
	if res, err := m.Resolve(ctx, mysql84, ""); err != nil || res.Spec.Version != "8.4.4" {
		t.Errorf("the installed server is not used any more: %+v, %v", res.Spec, err)
	}
	if !strings.Contains(notes.String(), "mysql 8.4.4.1 is available") {
		t.Errorf("no word about the update: %q", notes.String())
	}

	res, err := m.Install(ctx, mysql84)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(m.Layout.EnginesDir(), EngineCacheKey("mysql", "8.4.4.1", runtime.GOOS, runtime.GOARCH))
	if res.Spec.Version != "8.4.4.1" || res.BaseDir != dir || hits.Load() != 2 {
		t.Errorf("got %+v after %d downloads", res, hits.Load())
	}
	for asked, want := range map[string]string{"8.4": "8.4.4.1", "8.4.4": "8.4.4", "8.4.4.1": "8.4.4.1"} {
		res, err := m.Resolve(ctx, sandbox.EngineSpec{Family: "mysql", Version: asked}, "")
		if err != nil || res.Source != "cache" || res.Spec.Version != want {
			t.Errorf("mysql@%s: %+v from %s, %v", asked, res.Spec, res.Source, err)
		}
	}
	if items, err := m.VerifyCached(context.Background()); err != nil || len(items) != 2 {
		t.Errorf("verify: %d, %v", len(items), err)
	}
	if _, err := m.RemoveCached(ctx, sandbox.EngineSpec{Family: "mysql", Version: "8.4.4"}, false); err != nil {
		t.Fatal(err)
	}
	if items, err := m.ListInstalled(); err != nil || len(items) != 1 || items[0].Version != "8.4.4.1" {
		t.Errorf("after the removal of 8.4.4: %+v, %v", items, err)
	}
}
