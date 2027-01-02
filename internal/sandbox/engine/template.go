package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ProdMask/dbbox/internal/sandbox"
	"github.com/ProdMask/dbbox/internal/sandbox/flock"
)

const templateMadeSentinel = ".made"

type templateMadeMarker struct {
	SchemaVersion int            `json:"schema_version"`
	Key           string         `json:"key"`
	Family        string         `json:"family"`
	Version       string         `json:"version"`
	LCTN          int            `json:"lower_case_table_names"`
	PageSize      string         `json:"page_size"`
	CreatedAt     time.Time      `json:"created_at"`
	Files         []templateFile `json:"files"`
}

// TemplateCacheKey returns the canonical golden template cache directory key
// for an engine family, exact version, and lower_case_table_names setting.
func TemplateCacheKey(family, version string, lctn int) string {
	return fmt.Sprintf("%s-%s-lctn%d-p16k",
		strings.ToLower(strings.TrimSpace(family)),
		strings.TrimSpace(version),
		lctn,
	)
}

// EnsureGoldenTemplate initializes (or reuses) a pre-initialized golden datadir
// template under <cache>/templates/<key>/data guarded by Tier 3 lock
// layout.TemplateLockPath(key) (outside the template directory).
//
// Templates without a .made sentinel, or whose files differ from the list in it,
// are wiped and rebuilt cleanly.
// Before atomically writing .made, instance-unique files (auto.cnf, *.pem,
// *.pid, *.err, and my.ini) are scrubbed from tplDataDir so every cloned
// sandbox generates its own server_uuid and TLS certificates.
func EnsureGoldenTemplate(
	ctx context.Context,
	layout sandbox.Layout,
	driver Driver,
	basedir string,
	spec sandbox.EngineSpec,
	cfg TemplateConfig,
) (string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if driver == nil {
		return "", sandbox.NewExitError(sandbox.ExitRuntime, "engine driver is nil", nil)
	}
	if strings.TrimSpace(basedir) == "" {
		return "", sandbox.NewExitError(sandbox.ExitUsage, "engine basedir is required for golden template initialization", nil)
	}
	if cfg.LCTN < 0 || cfg.LCTN > 2 {
		return "", sandbox.NewExitError(sandbox.ExitUsage, fmt.Sprintf("invalid lower_case_table_names=%d", cfg.LCTN), nil)
	}

	version := firstNonEmpty(cfg.Version, spec.Version)
	if version == "" {
		return "", sandbox.NewExitError(sandbox.ExitUsage, "engine version is required for golden template initialization", nil)
	}
	cfg.Version = version

	key := TemplateCacheKey(driver.Family(), version, cfg.LCTN)

	// Acquire Tier 3 lock strictly outside the template directory that may be wiped.
	lock, err := flock.Acquire(ctx, layout.TemplateLockPath(key))
	if err != nil {
		return "", sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("acquire golden template lock for %s", key), err)
	}
	defer func() { _ = lock.Release() }()
	_ = lock.WriteHolderInfo(os.Getpid())

	tplDir := filepath.Join(layout.TemplatesDir(), key)
	tplDataDir := filepath.Join(tplDir, "data")
	madePath := filepath.Join(tplDir, templateMadeSentinel)

	if made, ok := readTemplate(tplDir); ok && (cfg.BadMadeAt.IsZero() || !made.CreatedAt.Equal(cfg.BadMadeAt)) {
		return tplDataDir, nil
	}

	// Wipe any incomplete or damaged template directory before rebuilding.
	if _, err := os.Stat(tplDir); err == nil {
		if err := sandbox.RemoveAllWithRetry(tplDir); err != nil {
			return "", sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("wipe incomplete golden template %q", tplDir), err)
		}
	}
	if err := os.MkdirAll(tplDataDir, 0o700); err != nil {
		return "", sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("create golden template datadir %q", tplDataDir), err)
	}

	if err := driver.InitGoldenTemplate(ctx, basedir, tplDataDir, cfg); err != nil {
		_ = sandbox.RemoveAllWithRetry(tplDir)
		return "", err
	}

	if err := scrubGoldenTemplateDataDir(tplDataDir); err != nil {
		_ = sandbox.RemoveAllWithRetry(tplDir)
		return "", sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("scrub golden template datadir %q", tplDataDir), err)
	}

	files, err := syncTemplateFiles(tplDataDir)
	if err != nil {
		_ = sandbox.RemoveAllWithRetry(tplDir)
		return "", sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("write golden template %q to disk", tplDataDir), err)
	}

	marker := templateMadeMarker{
		SchemaVersion: sandbox.StateSchemaVersion,
		Key:           key,
		Family:        driver.Family(),
		Version:       version,
		LCTN:          cfg.LCTN,
		PageSize:      "16k",
		CreatedAt:     time.Now().UTC(),
		Files:         files,
	}
	markerBytes, err := json.MarshalIndent(marker, "", "  ")
	if err != nil {
		_ = sandbox.RemoveAllWithRetry(tplDir)
		return "", sandbox.NewExitError(sandbox.ExitRuntime, "encode golden template .made sentinel", err)
	}
	markerBytes = append(markerBytes, '\n')

	if err := sandbox.AtomicWriteFile(madePath, markerBytes, 0o600); err != nil {
		_ = sandbox.RemoveAllWithRetry(tplDir)
		return "", sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("write golden template .made sentinel %q", madePath), err)
	}

	return tplDataDir, nil
}

// scrubGoldenTemplateDataDir removes instance-unique and transient files from a
// newly initialized template datadir before sealing with .made:
// auto.cnf, *.pem, *.pid, *.err, and my.ini (case-insensitive).
func scrubGoldenTemplateDataDir(tplDataDir string) error {
	var toRemove []string
	err := filepath.WalkDir(tplDataDir, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			return nil
		}
		if shouldScrubTemplateFile(d.Name()) {
			toRemove = append(toRemove, p)
		}
		return nil
	})
	if err != nil {
		return err
	}
	for _, p := range toRemove {
		if err := sandbox.RemoveWithRetry(p); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("remove template file %q: %w", p, err)
		}
	}
	return nil
}

func shouldScrubTemplateFile(filename string) bool {
	lower := strings.ToLower(strings.TrimSpace(filename))
	if lower == "auto.cnf" || lower == "my.ini" {
		return true
	}
	return strings.HasSuffix(lower, ".pem") ||
		strings.HasSuffix(lower, ".pid") ||
		strings.HasSuffix(lower, ".err")
}

func isRegularFile(path string) bool {
	fi, err := os.Stat(path)
	return err == nil && fi.Mode().IsRegular()
}

func isExistingDir(path string) bool {
	fi, err := os.Stat(path)
	return err == nil && fi.IsDir()
}
