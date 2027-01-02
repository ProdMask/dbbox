package cli

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/ProdMask/dbbox/internal/sandbox"
)

const (
	defaultGitHubAPIBaseURL = "https://api.github.com"
	maxReleaseJSONBytes     = 4 << 20   // 4 MiB
	maxChecksumsFileBytes   = 1 << 20   // 1 MiB
	maxUpdateArchiveBytes   = 256 << 20 // 256 MiB
	maxUpdateBinaryBytes    = 256 << 20 // 256 MiB
	defaultUpdateTimeout    = 5 * time.Minute
)

var (
	githubRepoPattern = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)
	releaseTagPattern = regexp.MustCompile(`^v?(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z.-]+)?$`)
	sha256HexPattern  = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)

	errTokenRefused = errors.New("the token was refused")
)

// SelfUpdateConfig configures GitHub Releases self-update behavior for a
// standalone CLI binary. Embedders leave Config.SelfUpdate nil so the embedded
// sandbox subcommand never overwrites a parent host binary.
type SelfUpdateConfig struct {
	// Repo is the GitHub "<owner>/<repo>" slug (e.g., "ProdMask/dbbox").
	Repo string
	// BinaryName is the base executable name without extension (e.g., "dbbox").
	BinaryName string
	// APIBaseURL overrides the GitHub REST API base URL (default https://api.github.com).
	APIBaseURL string
	// HTTPClient optionally overrides the HTTP client used for API and asset downloads.
	HTTPClient *http.Client
	// GOOS and GOARCH optionally override runtime.GOOS / runtime.GOARCH.
	GOOS   string
	GOARCH string
	// ExecutablePath optionally overrides os.Executable() (primarily for tests).
	ExecutablePath string
	// AllowInsecureHTTP permits http:// URLs strictly for local loopback tests.
	AllowInsecureHTTP bool
	// SkipManagedInstallCheck disables package-manager path detection (tests).
	SkipManagedInstallCheck bool
}

type updateResult struct {
	SchemaVersion  int    `json:"schema_version"`
	App            string `json:"app"`
	Repo           string `json:"repo"`
	CurrentVersion string `json:"current_version"`
	TargetVersion  string `json:"target_version"`
	Asset          string `json:"asset,omitempty"`
	SHA256         string `json:"sha256,omitempty"`
	ReleaseURL     string `json:"release_url,omitempty"`
	ExecutablePath string `json:"executable_path,omitempty"`
	CheckOnly      bool   `json:"check_only"`
	UpdateNeeded   bool   `json:"update_needed"`
	UpToDate       bool   `json:"up_to_date"`
	Updated        bool   `json:"updated"`
	// OldExecutable is the replaced program when it could not be deleted yet.
	OldExecutable string `json:"old_executable_path,omitempty"`
}

type githubRelease struct {
	TagName    string        `json:"tag_name"`
	Name       string        `json:"name"`
	HTMLURL    string        `json:"html_url"`
	Draft      bool          `json:"draft"`
	Prerelease bool          `json:"prerelease"`
	Assets     []githubAsset `json:"assets"`
}

type githubAsset struct {
	Name               string `json:"name"`
	URL                string `json:"url"`
	BrowserDownloadURL string `json:"browser_download_url"`
	Size               int64  `json:"size"`
}

func runUpdate(ctx context.Context, args []string, cfg Config) int {
	if !cfg.selfUpdateEnabled() {
		return reportError(cfg, sandbox.NewExitErrorWithHint(
			sandbox.ExitUsage,
			"self-update is not enabled for this build",
			fmt.Sprintf("upgrade %s using your distribution package manager or release download", cfg.Command),
			nil,
		))
	}

	fs := newFlagSet("update")
	var (
		checkOnly bool
		targetVer string
		force     bool
		jsonOut   bool
	)
	fs.BoolVar(&checkOnly, "check", false, "check for a newer release without installing")
	fs.StringVar(&targetVer, "version", "", "install a specific release tag (e.g., v0.1.0)")
	fs.BoolVar(&force, "force", false, "reinstall even if already at or ahead of the target version")
	fs.BoolVar(&jsonOut, "json", false, "output result in JSON format")

	parsed, err := parseInterspersedFlags(fs, args)
	if errors.Is(err, flag.ErrHelp) {
		printUpdateUsage(cfg.Stdout, cfg)
		return sandbox.ExitOK
	}
	if err != nil {
		return reportError(cfg, err)
	}
	if len(parsed.positionals) > 0 || parsed.hasDashDash {
		return reportError(cfg, sandbox.NewExitError(sandbox.ExitUsage, "update takes no positional arguments", nil))
	}

	res, err := executeSelfUpdate(ctx, cfg, *cfg.SelfUpdate, checkOnly, strings.TrimSpace(targetVer), force)
	if err != nil {
		return reportError(cfg, err)
	}

	if jsonOut {
		if err := writeJSON(cfg.Stdout, res); err != nil {
			return reportError(cfg, err)
		}
		return sandbox.ExitOK
	}

	switch {
	case res.CheckOnly && res.UpdateNeeded:
		fmt.Fprintf(cfg.Stdout, "Update available for %s: %s -> %s\n", res.App, res.CurrentVersion, res.TargetVersion)
		if res.ReleaseURL != "" {
			fmt.Fprintf(cfg.Stdout, "Release: %s\n", res.ReleaseURL)
		}
		fmt.Fprintf(cfg.Stdout, "Run '%s update' to install.\n", cfg.Command)
	case res.CheckOnly:
		fmt.Fprintf(cfg.Stdout, "%s %s is up to date (latest: %s)\n", res.App, res.CurrentVersion, res.TargetVersion)
	case res.UpToDate && !res.Updated:
		fmt.Fprintf(cfg.Stdout, "%s %s is already up to date (latest: %s)\n", res.App, res.CurrentVersion, res.TargetVersion)
	case res.Updated:
		shortSHA := res.SHA256
		if len(shortSHA) > 12 {
			shortSHA = shortSHA[:12]
		}
		fmt.Fprintf(cfg.Stdout, "Updated %s: %s -> %s (sha256: %s...)\n", res.App, res.CurrentVersion, res.TargetVersion, shortSHA)
		if res.ExecutablePath != "" {
			fmt.Fprintf(cfg.Stdout, "Binary: %s\n", res.ExecutablePath)
		}
		if res.OldExecutable != "" {
			fmt.Fprintf(cfg.Stdout, "The old program is still running and stays as %s until the next update.\n", res.OldExecutable)
		}
	}
	return sandbox.ExitOK
}

func printUpdateUsage(w io.Writer, cfg Config) {
	fmt.Fprintf(w, `Usage: %s update [flags]

Check for a newer release on GitHub or install it. The download is compared with
the checksums.txt of the same release. 'self-update' does the same.

Flags:
  --check          Only say whether there is a newer release
  --version <tag>  Install this release, e.g. v0.1.0
  --force          Install although it is up to date or comes from a package manager
  --json           Print JSON
`, cfg.cmdName())
}

func executeSelfUpdate(
	ctx context.Context,
	cfg Config,
	ucfg SelfUpdateConfig,
	checkOnly bool,
	requestedTag string,
	force bool,
) (updateResult, error) {
	repo := strings.TrimSpace(ucfg.Repo)
	if !githubRepoPattern.MatchString(repo) {
		return updateResult{}, sandbox.NewExitError(
			sandbox.ExitRuntime,
			fmt.Sprintf("invalid self-update repository %q", repo),
			nil,
		)
	}
	binName := strings.TrimSpace(ucfg.BinaryName)
	if binName == "" {
		binName = cfg.Command
	}
	goos := strings.ToLower(strings.TrimSpace(ucfg.GOOS))
	if goos == "" {
		goos = runtime.GOOS
	}
	goarch := strings.ToLower(strings.TrimSpace(ucfg.GOARCH))
	if goarch == "" {
		goarch = runtime.GOARCH
	}

	if sandbox.OfflineByEnv(cfg.Getenv) {
		return updateResult{}, sandbox.NewExitErrorWithHint(
			sandbox.ExitRuntime,
			"offline mode enabled: cannot check for or download updates",
			"unset DBBOX_OFFLINE to check GitHub Releases",
			nil,
		).Because(sandbox.ReasonOffline)
	}

	if !checkOnly {
		if exe, err := resolveTargetExecutable(ucfg.ExecutablePath); err == nil {
			removeUpdateLeftovers(exe)
		}
	}

	explicitTag := ""
	if requestedTag != "" {
		if !releaseTagPattern.MatchString(requestedTag) {
			return updateResult{}, sandbox.NewExitErrorWithHint(
				sandbox.ExitUsage,
				fmt.Sprintf("invalid release version %q", requestedTag),
				"use a semantic version tag such as v0.1.0 or 0.1.0",
				nil,
			)
		}
		if !strings.HasPrefix(requestedTag, "v") {
			explicitTag = "v" + requestedTag
		} else {
			explicitTag = requestedTag
		}
	}

	apiBase := strings.TrimRight(strings.TrimSpace(ucfg.APIBaseURL), "/")
	if apiBase == "" {
		apiBase = defaultGitHubAPIBaseURL
	}
	if err := validateUpdateURL(apiBase, ucfg.AllowInsecureHTTP); err != nil {
		return updateResult{}, err
	}

	apiHost := ""
	if parsed, err := url.Parse(apiBase); err == nil {
		apiHost = strings.ToLower(parsed.Host)
	}

	client := buildUpdateHTTPClient(ucfg.HTTPClient, apiHost, ucfg.AllowInsecureHTTP)
	token := strings.TrimSpace(firstNonEmptyCLI(cfg.Getenv("GITHUB_TOKEN"), cfg.Getenv("GH_TOKEN")))

	rel, err := fetchGitHubRelease(ctx, client, apiBase, repo, explicitTag, cfg.Version, token)
	if errors.Is(err, errTokenRefused) {
		// The repository is public: an expired or foreign token is no reason to stop.
		if public, perr := fetchGitHubRelease(ctx, client, apiBase, repo, explicitTag, cfg.Version, ""); perr == nil {
			rel, err, token = public, nil, ""
		}
	}
	if err != nil {
		return updateResult{}, err
	}

	targetVersion := strings.TrimSpace(rel.TagName)
	if targetVersion == "" {
		return updateResult{}, sandbox.NewExitError(sandbox.ExitRuntime, "GitHub release metadata has empty tag_name", nil)
	}

	res := updateResult{
		SchemaVersion:  sandbox.OutputVersion,
		App:            cfg.Command,
		Repo:           repo,
		CurrentVersion: cfg.Version,
		TargetVersion:  targetVersion,
		ReleaseURL:     strings.TrimSpace(rel.HTMLURL),
		CheckOnly:      checkOnly,
	}

	updateNeeded := shouldUpdateVersion(cfg.Version, targetVersion, explicitTag != "", force)
	res.UpdateNeeded = updateNeeded
	res.UpToDate = !updateNeeded

	if !updateNeeded && !force {
		return res, nil
	}

	asset, ok := selectReleaseAsset(rel.Assets, binName, targetVersion, goos, goarch)
	if !ok {
		return updateResult{}, sandbox.NewExitErrorWithHint(
			sandbox.ExitRuntime,
			fmt.Sprintf("release %s does not include an archive for %s/%s", targetVersion, goos, goarch),
			fmt.Sprintf("check available artifacts at https://github.com/%s/releases/tag/%s or build from source with 'go install'", repo, targetVersion),
			nil,
		)
	}
	res.Asset = asset.Name

	checksumAsset, hasChecksum := selectChecksumAsset(rel.Assets, asset.Name)
	if !hasChecksum {
		return updateResult{}, sandbox.NewExitErrorWithHint(
			sandbox.ExitIntegrity,
			fmt.Sprintf("release %s is missing a SHA-256 checksums file for %s", targetVersion, asset.Name),
			"refusing to install an unverified binary; wait for a release with checksums.txt or verify manually",
			nil,
		)
	}

	if checkOnly {
		return res, nil
	}

	exePath, err := resolveTargetExecutable(ucfg.ExecutablePath)
	if err != nil {
		return updateResult{}, err
	}
	res.ExecutablePath = exePath

	if !ucfg.SkipManagedInstallCheck {
		if mgrName, mgrHint, immutable := detectManagedInstall(exePath, binName); mgrName != "" {
			if immutable || !force {
				return updateResult{}, sandbox.NewExitErrorWithHint(
					sandbox.ExitRuntime,
					fmt.Sprintf("%s appears to be managed by %s (%s)", cfg.Command, mgrName, exePath),
					mgrHint,
					nil,
				)
			}
		}
	}

	checksumURL, checksumUseAPI := resolveAssetDownloadTarget(checksumAsset, apiHost, token)
	assetURL, assetUseAPI := resolveAssetDownloadTarget(asset, apiHost, token)

	if err := validateUpdateURL(checksumURL, ucfg.AllowInsecureHTTP); err != nil {
		return updateResult{}, err
	}
	if err := validateUpdateURL(assetURL, ucfg.AllowInsecureHTTP); err != nil {
		return updateResult{}, err
	}

	checksumBytes, err := downloadAssetBytesLimited(ctx, client, checksumURL, cfg.Version, token, checksumUseAPI, maxChecksumsFileBytes)
	if err != nil {
		return updateResult{}, sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("download checksums asset %q", checksumAsset.Name), err)
	}
	expectedSHA, err := parseExpectedSHA256(checksumBytes, asset.Name, checksumAsset.Name)
	if err != nil {
		return updateResult{}, err
	}

	archiveBytes, actualSHA, err := downloadAndHashArchive(ctx, client, assetURL, cfg.Version, token, assetUseAPI, maxUpdateArchiveBytes)
	if err != nil {
		return updateResult{}, err
	}
	if subtle.ConstantTimeCompare([]byte(actualSHA), []byte(expectedSHA)) != 1 {
		return updateResult{}, sandbox.NewExitErrorWithHint(
			sandbox.ExitIntegrity,
			fmt.Sprintf("SHA-256 mismatch for %s: expected %s, got %s", asset.Name, expectedSHA, actualSHA),
			"the downloaded release archive did not match the published checksum; refusing to install",
			nil,
		)
	}

	binaryBytes, err := extractBinaryFromReleaseArchive(archiveBytes, asset.Name, binName, goos)
	if err != nil {
		return updateResult{}, err
	}
	if err := validateExecutableMagic(binaryBytes, goos); err != nil {
		return updateResult{}, err
	}

	if err := replaceExecutable(exePath, binaryBytes, goos, &res.OldExecutable); err != nil {
		return updateResult{}, err
	}

	res.SHA256 = actualSHA
	res.Updated = true
	res.UpToDate = false
	return res, nil
}

// removeUpdateLeftovers deletes programs that earlier updates moved aside and
// could not delete while they were running, and downloads of killed updates.
func removeUpdateLeftovers(exePath string) {
	dir, base := filepath.Dir(exePath), regexp.QuoteMeta(filepath.Base(exePath))
	replaced := regexp.MustCompile(`^` + base + `\.old(-[0-9a-f]{8})?$`)
	staged := regexp.MustCompile(`^\.` + base + `\.update-[0-9a-f]{12}$`)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		remove := replaced.MatchString(e.Name())
		if staged.MatchString(e.Name()) {
			// A fresh one can belong to an update that runs right now.
			fi, err := e.Info()
			remove = err == nil && time.Since(fi.ModTime()) > time.Hour
		}
		if remove {
			_ = os.Remove(filepath.Join(dir, e.Name()))
		}
	}
}

func firstNonEmptyCLI(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func validateUpdateURL(raw string, allowInsecureHTTP bool) error {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || parsed.Host == "" {
		return sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("invalid release URL %q", raw), err)
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme == "https" {
		return nil
	}
	if allowInsecureHTTP && scheme == "http" {
		return nil
	}
	return sandbox.NewExitError(
		sandbox.ExitIntegrity,
		fmt.Sprintf("refusing insecure release URL scheme %q in %q", parsed.Scheme, raw),
		nil,
	)
}

func buildUpdateHTTPClient(base *http.Client, apiHost string, allowInsecureHTTP bool) *http.Client {
	cp := &http.Client{Timeout: defaultUpdateTimeout}
	if base != nil {
		*cp = *base
		if cp.Timeout <= 0 {
			cp.Timeout = defaultUpdateTimeout
		}
	}
	origCheck := cp.CheckRedirect
	cp.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) >= 10 {
			return errors.New("stopped after 10 redirects")
		}
		if err := validateUpdateURL(req.URL.String(), allowInsecureHTTP); err != nil {
			return err
		}
		// Never forward GitHub API credentials to redirected asset hosts.
		if strings.ToLower(req.URL.Host) != apiHost {
			req.Header.Del("Authorization")
		}
		if origCheck != nil {
			return origCheck(req, via)
		}
		return nil
	}
	return cp
}

func fetchGitHubRelease(
	ctx context.Context,
	client *http.Client,
	apiBase, repo, explicitTag, currentVersion, token string,
) (githubRelease, error) {
	var endpoint string
	if explicitTag != "" {
		endpoint = fmt.Sprintf("%s/repos/%s/releases/tags/%s", apiBase, repo, url.PathEscape(explicitTag))
	} else {
		endpoint = fmt.Sprintf("%s/repos/%s/releases/latest", apiBase, repo)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return githubRelease{}, sandbox.NewExitError(sandbox.ExitRuntime, "build GitHub release API request", err)
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("User-Agent", "dbbox/"+strings.TrimSpace(currentVersion))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}

	resp, err := client.Do(req)
	if err != nil {
		return githubRelease{}, sandbox.NewExitErrorWithHint(
			sandbox.ExitRuntime,
			fmt.Sprintf("query GitHub Releases for %s", repo),
			"check network connectivity or set DBBOX_OFFLINE=1 when working offline",
			err,
		)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode == http.StatusNotFound {
		if explicitTag != "" {
			return githubRelease{}, sandbox.NewExitErrorWithHint(
				sandbox.ExitRuntime,
				fmt.Sprintf("release %s not found in github.com/%s", explicitTag, repo),
				fmt.Sprintf("verify available tags at https://github.com/%s/releases", repo),
				nil,
			)
		}
		return githubRelease{}, sandbox.NewExitErrorWithHint(
			sandbox.ExitRuntime,
			fmt.Sprintf("no published GitHub Releases found for %s", repo),
			fmt.Sprintf("check https://github.com/%s/releases or set GITHUB_TOKEN if accessing a private repository", repo),
			nil,
		)
	}
	if token != "" && (resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden) {
		return githubRelease{}, sandbox.NewExitErrorWithHint(
			sandbox.ExitRuntime,
			fmt.Sprintf("GitHub Releases API returned HTTP %d", resp.StatusCode),
			"renew or unset GITHUB_TOKEN (or GH_TOKEN), or retry later",
			errTokenRefused,
		)
	}
	if resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusTooManyRequests {
		return githubRelease{}, sandbox.NewExitErrorWithHint(
			sandbox.ExitRuntime,
			fmt.Sprintf("GitHub Releases API returned HTTP %d (rate limited or unauthorized)", resp.StatusCode),
			"set GITHUB_TOKEN (or GH_TOKEN) or retry later",
			nil,
		)
	}
	if resp.StatusCode != http.StatusOK {
		return githubRelease{}, sandbox.NewExitError(
			sandbox.ExitRuntime,
			fmt.Sprintf("GitHub Releases API returned HTTP %d", resp.StatusCode),
			nil,
		)
	}

	body, err := readLimited(resp.Body, maxReleaseJSONBytes, "GitHub release metadata")
	if err != nil {
		return githubRelease{}, err
	}

	var rel githubRelease
	if err := json.Unmarshal(body, &rel); err != nil {
		return githubRelease{}, sandbox.NewExitError(sandbox.ExitRuntime, "parse GitHub release JSON", err)
	}
	if rel.Draft {
		return githubRelease{}, sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("release %s is still a draft", rel.TagName), nil)
	}
	return rel, nil
}

func resolveAssetDownloadTarget(asset githubAsset, apiHost, token string) (downloadURL string, useAPIAuth bool) {
	if token != "" && strings.TrimSpace(asset.URL) != "" {
		if parsed, err := url.Parse(strings.TrimSpace(asset.URL)); err == nil && strings.ToLower(parsed.Host) == apiHost {
			return strings.TrimSpace(asset.URL), true
		}
	}
	return strings.TrimSpace(asset.BrowserDownloadURL), false
}

func downloadAssetBytesLimited(ctx context.Context, client *http.Client, rawURL, currentVersion, token string, useAPIAuth bool, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "dbbox/"+strings.TrimSpace(currentVersion))
	req.Header.Set("Accept-Encoding", "identity")
	if useAPIAuth && token != "" {
		req.Header.Set("Accept", "application/octet-stream")
		req.Header.Set("Authorization", "Bearer "+token)
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d from %s", resp.StatusCode, rawURL)
	}
	return readLimited(resp.Body, limit, rawURL)
}

func downloadAndHashArchive(ctx context.Context, client *http.Client, rawURL, currentVersion, token string, useAPIAuth bool, limit int64) ([]byte, string, error) {
	data, err := downloadAssetBytesLimited(ctx, client, rawURL, currentVersion, token, useAPIAuth, limit)
	if err != nil {
		return nil, "", sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("download release archive %q", rawURL), err)
	}
	sum := sha256.Sum256(data)
	return data, hex.EncodeToString(sum[:]), nil
}

func readLimited(r io.Reader, limit int64, label string) ([]byte, error) {
	lr := &io.LimitedReader{R: r, N: limit + 1}
	data, err := io.ReadAll(lr)
	if err != nil {
		return nil, sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("read %s", label), err)
	}
	if int64(len(data)) > limit {
		return nil, sandbox.NewExitError(
			sandbox.ExitRuntime,
			fmt.Sprintf("%s exceeded maximum allowed size (%d bytes)", label, limit),
			nil,
		)
	}
	return data, nil
}

// --- SemVer Parsing & Comparison ---

type semver struct {
	major int
	minor int
	patch int
	pre   []string
}

func parseSemver(raw string) (semver, bool) {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, "v")
	if idx := strings.IndexByte(s, '+'); idx >= 0 {
		s = s[:idx]
	}
	var preParts []string
	if idx := strings.IndexByte(s, '-'); idx >= 0 {
		preStr := s[idx+1:]
		s = s[:idx]
		if preStr == "" {
			return semver{}, false
		}
		preParts = strings.Split(preStr, ".")
	}
	core := strings.Split(s, ".")
	if len(core) != 3 {
		return semver{}, false
	}
	maj, err1 := strconv.Atoi(core[0])
	min, err2 := strconv.Atoi(core[1])
	pat, err3 := strconv.Atoi(core[2])
	if err1 != nil || err2 != nil || err3 != nil || maj < 0 || min < 0 || pat < 0 {
		return semver{}, false
	}
	return semver{major: maj, minor: min, patch: pat, pre: preParts}, true
}

func compareSemver(a, b semver) int {
	if a.major != b.major {
		return cmpInt(a.major, b.major)
	}
	if a.minor != b.minor {
		return cmpInt(a.minor, b.minor)
	}
	if a.patch != b.patch {
		return cmpInt(a.patch, b.patch)
	}
	if len(a.pre) == 0 && len(b.pre) == 0 {
		return 0
	}
	if len(a.pre) == 0 {
		return 1
	}
	if len(b.pre) == 0 {
		return -1
	}
	n := len(a.pre)
	if len(b.pre) < n {
		n = len(b.pre)
	}
	for i := 0; i < n; i++ {
		if a.pre[i] == b.pre[i] {
			continue
		}
		an, aErr := strconv.Atoi(a.pre[i])
		bn, bErr := strconv.Atoi(b.pre[i])
		switch {
		case aErr == nil && bErr == nil:
			return cmpInt(an, bn)
		case aErr == nil:
			return -1
		case bErr == nil:
			return 1
		case a.pre[i] < b.pre[i]:
			return -1
		default:
			return 1
		}
	}
	return cmpInt(len(a.pre), len(b.pre))
}

func cmpInt(a, b int) int {
	if a < b {
		return -1
	}
	if a > b {
		return 1
	}
	return 0
}

func shouldUpdateVersion(current, target string, explicitTarget, force bool) bool {
	if force {
		return true
	}
	curV, curOK := parseSemver(current)
	tgtV, tgtOK := parseSemver(target)
	if explicitTarget {
		if curOK && tgtOK {
			return compareSemver(curV, tgtV) != 0
		}
		return strings.TrimPrefix(strings.TrimSpace(current), "v") != strings.TrimPrefix(strings.TrimSpace(target), "v")
	}
	if !curOK {
		// Unversioned local dev builds should always offer a real release.
		return true
	}
	if !tgtOK {
		return strings.TrimPrefix(strings.TrimSpace(current), "v") != strings.TrimPrefix(strings.TrimSpace(target), "v")
	}
	return compareSemver(curV, tgtV) < 0
}

// --- Release Asset & Checksum Selection ---

func selectReleaseAsset(assets []githubAsset, binName, tag, goos, goarch string) (githubAsset, bool) {
	wantExts := []string{".tar.gz", ".tgz"}
	if goos == "windows" {
		wantExts = []string{".zip"}
	}

	osTokens := []string{strings.ToLower(goos)}
	if goos == "darwin" {
		osTokens = append(osTokens, "macos", "osx")
	}
	archTokens := []string{strings.ToLower(goarch)}
	switch goarch {
	case "amd64":
		archTokens = append(archTokens, "x86_64", "x64")
	case "arm64":
		archTokens = append(archTokens, "aarch64")
	}

	verNoV := strings.TrimPrefix(strings.TrimSpace(tag), "v")
	binLower := strings.ToLower(binName)

	// Pass 1: prefer canonical GoReleaser names (<bin>_<ver>_<os>_<arch>.<ext> or <bin>-v<ver>-<os>-<arch>.<ext>).
	for _, ext := range wantExts {
		for _, osTok := range osTokens {
			for _, archTok := range archTokens {
				candidates := []string{
					fmt.Sprintf("%s_%s_%s_%s%s", binLower, verNoV, osTok, archTok, ext),
					fmt.Sprintf("%s_%s_%s_%s%s", binLower, strings.ToLower(tag), osTok, archTok, ext),
					fmt.Sprintf("%s-%s-%s-%s%s", binLower, verNoV, osTok, archTok, ext),
					fmt.Sprintf("%s-%s-%s-%s%s", binLower, strings.ToLower(tag), osTok, archTok, ext),
					fmt.Sprintf("%s_%s_%s%s", binLower, osTok, archTok, ext),
					fmt.Sprintf("%s-%s-%s%s", binLower, osTok, archTok, ext),
				}
				for _, cand := range candidates {
					for _, a := range assets {
						if strings.ToLower(a.Name) == cand {
							return a, true
						}
					}
				}
			}
		}
	}

	// Pass 2: fallback token match on prefix + os + arch + extension (excluding checksum/sig files).
	for _, a := range assets {
		lower := strings.ToLower(a.Name)
		if !strings.HasPrefix(lower, binLower+"_") && !strings.HasPrefix(lower, binLower+"-") {
			continue
		}
		extMatched := false
		for _, ext := range wantExts {
			if strings.HasSuffix(lower, ext) {
				extMatched = true
				break
			}
		}
		if !extMatched {
			continue
		}
		tokens := splitAssetTokens(lower)
		if containsAnyToken(tokens, osTokens) && containsAnyToken(tokens, archTokens) {
			return a, true
		}
	}
	return githubAsset{}, false
}

func splitAssetTokens(name string) []string {
	return strings.FieldsFunc(name, func(r rune) bool {
		return r == '_' || r == '-' || r == '.'
	})
}

func containsAnyToken(tokens, want []string) bool {
	for _, t := range tokens {
		for _, w := range want {
			if t == w {
				return true
			}
		}
	}
	return false
}

func selectChecksumAsset(assets []githubAsset, targetAssetName string) (githubAsset, bool) {
	targetLower := strings.ToLower(targetAssetName)
	preferred := []string{
		targetLower + ".sha256",
		targetLower + ".sha256sum",
		"checksums.txt",
		"sha256sums.txt",
		"sha256sums",
	}
	for _, want := range preferred {
		for _, a := range assets {
			if strings.ToLower(a.Name) == want {
				return a, true
			}
		}
	}
	return githubAsset{}, false
}

func parseExpectedSHA256(checksumData []byte, assetName, checksumAssetName string) (string, error) {
	lines := strings.Split(string(checksumData), "\n")
	wantFile := strings.ToLower(strings.TrimSpace(assetName))
	isPerAssetFile := strings.HasPrefix(strings.ToLower(checksumAssetName), wantFile+".sha256")

	for _, rawLine := range lines {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) == 1 && isPerAssetFile && sha256HexPattern.MatchString(fields[0]) {
			return strings.ToLower(fields[0]), nil
		}
		if len(fields) < 2 {
			continue
		}
		digest := strings.TrimSpace(fields[0])
		if !sha256HexPattern.MatchString(digest) {
			continue
		}
		filePart := strings.TrimSpace(strings.TrimPrefix(fields[1], "*"))
		filePart = strings.TrimPrefix(filePart, "./")
		if strings.ToLower(path.Base(strings.ReplaceAll(filePart, `\`, "/"))) == wantFile {
			return strings.ToLower(digest), nil
		}
	}

	return "", sandbox.NewExitErrorWithHint(
		sandbox.ExitIntegrity,
		fmt.Sprintf("checksums file %q does not contain a valid SHA-256 entry for %s", checksumAssetName, assetName),
		"refusing to install an unverified release binary",
		nil,
	)
}

// --- Safe Archive Extraction & Executable Magic Verification ---

func extractBinaryFromReleaseArchive(archiveBytes []byte, assetName, binName, goos string) ([]byte, error) {
	wantExe := binName
	if goos == "windows" {
		wantExe += ".exe"
	}
	wantLower := strings.ToLower(wantExe)
	lowerAsset := strings.ToLower(assetName)

	switch {
	case strings.HasSuffix(lowerAsset, ".zip"):
		return extractBinaryFromZip(archiveBytes, wantLower)
	case strings.HasSuffix(lowerAsset, ".tar.gz"), strings.HasSuffix(lowerAsset, ".tgz"):
		return extractBinaryFromTarGZ(archiveBytes, wantLower)
	default:
		return nil, sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("unsupported release archive format %q", assetName), nil)
	}
}

func validateArchiveEntryPath(raw string) (string, error) {
	if strings.ContainsRune(raw, 0) {
		return "", sandbox.NewExitError(sandbox.ExitIntegrity, "release archive contains NUL byte in entry path", nil)
	}
	norm := strings.ReplaceAll(raw, `\`, "/")
	if strings.HasPrefix(norm, "/") || (len(norm) >= 2 && norm[1] == ':') {
		return "", sandbox.NewExitError(sandbox.ExitIntegrity, fmt.Sprintf("release archive contains unsafe absolute path %q", raw), nil)
	}
	cleaned := path.Clean(norm)
	if cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return "", sandbox.NewExitError(sandbox.ExitIntegrity, fmt.Sprintf("release archive contains path traversal %q", raw), nil)
	}
	return cleaned, nil
}

func extractBinaryFromZip(archiveBytes []byte, wantBaseLower string) ([]byte, error) {
	zr, err := zip.NewReader(bytes.NewReader(archiveBytes), int64(len(archiveBytes)))
	if err != nil {
		return nil, sandbox.NewExitError(sandbox.ExitRuntime, "open release zip archive", err)
	}

	var matched *zip.File
	for _, f := range zr.File {
		cleaned, err := validateArchiveEntryPath(f.Name)
		if err != nil {
			return nil, err
		}
		if f.FileInfo().IsDir() {
			continue
		}
		if strings.ToLower(path.Base(cleaned)) != wantBaseLower {
			continue
		}
		if f.Mode()&os.ModeSymlink != 0 || !f.Mode().IsRegular() {
			return nil, sandbox.NewExitError(sandbox.ExitIntegrity, fmt.Sprintf("release archive entry %q is not a regular file", f.Name), nil)
		}
		if matched != nil {
			return nil, sandbox.NewExitError(sandbox.ExitIntegrity, fmt.Sprintf("release archive contains multiple %q executables", wantBaseLower), nil)
		}
		matched = f
	}
	if matched == nil {
		return nil, sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("release archive does not contain executable %q", wantBaseLower), nil)
	}

	rc, err := matched.Open()
	if err != nil {
		return nil, sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("open %q in release zip", matched.Name), err)
	}
	defer func() { _ = rc.Close() }()

	data, err := readLimited(rc, maxUpdateBinaryBytes, matched.Name)
	if err != nil {
		return nil, err
	}
	if len(data) == 0 {
		return nil, sandbox.NewExitError(sandbox.ExitIntegrity, fmt.Sprintf("extracted executable %q is empty", matched.Name), nil)
	}
	return data, nil
}

func extractBinaryFromTarGZ(archiveBytes []byte, wantBaseLower string) ([]byte, error) {
	gz, err := gzip.NewReader(bytes.NewReader(archiveBytes))
	if err != nil {
		return nil, sandbox.NewExitError(sandbox.ExitRuntime, "decompress release tar.gz archive", err)
	}
	defer func() { _ = gz.Close() }()

	// Bound total decompressed stream to mitigate decompression bombs.
	lr := &io.LimitedReader{R: gz, N: maxUpdateBinaryBytes*2 + 1}
	tr := tar.NewReader(lr)

	var found []byte
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, sandbox.NewExitError(sandbox.ExitRuntime, "read release tar.gz archive", err)
		}
		cleaned, err := validateArchiveEntryPath(hdr.Name)
		if err != nil {
			return nil, err
		}
		if hdr.Typeflag == tar.TypeDir {
			continue
		}
		if strings.ToLower(path.Base(cleaned)) != wantBaseLower {
			continue
		}
		if hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeRegA {
			return nil, sandbox.NewExitError(sandbox.ExitIntegrity, fmt.Sprintf("release archive entry %q is not a regular file", hdr.Name), nil)
		}
		if found != nil {
			return nil, sandbox.NewExitError(sandbox.ExitIntegrity, fmt.Sprintf("release archive contains multiple %q executables", wantBaseLower), nil)
		}
		data, err := readLimited(tr, maxUpdateBinaryBytes, hdr.Name)
		if err != nil {
			return nil, err
		}
		if len(data) == 0 {
			return nil, sandbox.NewExitError(sandbox.ExitIntegrity, fmt.Sprintf("extracted executable %q is empty", hdr.Name), nil)
		}
		found = data
	}
	if lr.N <= 0 {
		return nil, sandbox.NewExitError(sandbox.ExitRuntime, "release archive decompressed stream exceeded maximum size", nil)
	}
	if found == nil {
		return nil, sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("release archive does not contain executable %q", wantBaseLower), nil)
	}
	return found, nil
}

func validateExecutableMagic(data []byte, goos string) error {
	switch goos {
	case "windows":
		if len(data) < 2 || data[0] != 'M' || data[1] != 'Z' {
			return sandbox.NewExitError(sandbox.ExitIntegrity, "downloaded binary does not have a valid Windows PE (MZ) header", nil)
		}
	case "linux":
		if len(data) < 4 || !bytes.Equal(data[:4], []byte{0x7f, 'E', 'L', 'F'}) {
			return sandbox.NewExitError(sandbox.ExitIntegrity, "downloaded binary does not have a valid Linux ELF header", nil)
		}
	case "darwin":
		if len(data) < 4 {
			return sandbox.NewExitError(sandbox.ExitIntegrity, "downloaded binary is truncated (missing Mach-O header)", nil)
		}
		magic := data[:4]
		valid := bytes.Equal(magic, []byte{0xfe, 0xed, 0xfa, 0xce}) ||
			bytes.Equal(magic, []byte{0xfe, 0xed, 0xfa, 0xcf}) ||
			bytes.Equal(magic, []byte{0xce, 0xfa, 0xed, 0xfe}) ||
			bytes.Equal(magic, []byte{0xcf, 0xfa, 0xed, 0xfe}) ||
			bytes.Equal(magic, []byte{0xca, 0xfe, 0xba, 0xbe}) ||
			bytes.Equal(magic, []byte{0xbe, 0xba, 0xfe, 0xca})
		if !valid {
			return sandbox.NewExitError(sandbox.ExitIntegrity, "downloaded binary does not have a valid macOS Mach-O header", nil)
		}
	}
	return nil
}

// --- Executable Resolution, Managed-Install Guard & Atomic Replacement ---

func resolveTargetExecutable(override string) (string, error) {
	p := strings.TrimSpace(override)
	if p == "" {
		exe, err := os.Executable()
		if err != nil {
			return "", sandbox.NewExitError(sandbox.ExitRuntime, "locate current executable path", err)
		}
		p = exe
	}
	if resolved, err := filepath.EvalSymlinks(p); err == nil {
		p = resolved
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("resolve absolute path for %q", p), err)
	}
	return abs, nil
}

func detectManagedInstall(exePath, binName string) (managerName, hint string, immutable bool) {
	norm := strings.ToLower(strings.ReplaceAll(filepath.ToSlash(exePath), `\`, "/"))
	switch {
	case strings.HasPrefix(norm, "/nix/store/"):
		return "Nix", "upgrade via your Nix configuration or profile (the Nix store is read-only)", true
	case strings.Contains(norm, "/cellar/"), strings.Contains(norm, "/homebrew/"):
		return "Homebrew", fmt.Sprintf("run 'brew upgrade %s' instead (or pass --force to override)", binName), false
	case strings.Contains(norm, "/scoop/apps/"):
		return "Scoop", fmt.Sprintf("run 'scoop update %s' instead (or pass --force to override)", binName), false
	}
	return "", "", false
}

func replaceExecutable(targetPath string, newBinary []byte, goos string, oldPath *string) error {
	dir := filepath.Dir(targetPath)
	base := filepath.Base(targetPath)

	mode := os.FileMode(0o755)
	if fi, err := os.Stat(targetPath); err == nil {
		if m := fi.Mode().Perm(); m != 0 {
			mode = m | 0o100
		}
	}

	suffix, err := updateRandomHex(6)
	if err != nil {
		return sandbox.NewExitError(sandbox.ExitRuntime, "generate update staging suffix", err)
	}
	stagedPath := filepath.Join(dir, fmt.Sprintf(".%s.update-%s", base, suffix))

	f, err := os.OpenFile(stagedPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
	if err != nil {
		return sandbox.NewExitErrorWithHint(
			sandbox.ExitRuntime,
			fmt.Sprintf("create update staging file in %q", dir),
			"check write permissions on the installation directory",
			err,
		)
	}

	cleanupStaged := true
	defer func() {
		if cleanupStaged {
			_ = sandbox.RemoveWithRetry(stagedPath)
		}
	}()

	if _, err := f.Write(newBinary); err != nil {
		_ = f.Close()
		return sandbox.NewExitError(sandbox.ExitRuntime, "write staged binary", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return sandbox.NewExitError(sandbox.ExitRuntime, "sync staged binary", err)
	}
	if err := f.Close(); err != nil {
		return sandbox.NewExitError(sandbox.ExitRuntime, "close staged binary", err)
	}
	if goos != "windows" && runtime.GOOS != "windows" {
		if err := os.Chmod(stagedPath, mode); err != nil {
			return sandbox.NewExitError(sandbox.ExitRuntime, "chmod staged binary", err)
		}
	}

	if goos == "windows" || runtime.GOOS == "windows" {
		return swapExecutableWindows(targetPath, stagedPath, &cleanupStaged, oldPath)
	}

	if err := sandbox.RenameWithRetry(stagedPath, targetPath); err != nil {
		return sandbox.NewExitErrorWithHint(
			sandbox.ExitRuntime,
			fmt.Sprintf("replace executable %q", targetPath),
			"check write permissions on the installation directory",
			err,
		)
	}
	cleanupStaged = false

	if df, err := os.Open(dir); err == nil {
		_ = df.Sync()
		_ = df.Close()
	}
	return nil
}

// swapExecutableWindows performs a rollback-safe rename dance because Windows
// permits renaming a running executable within the same directory while
// disallowing in-place overwrites or unlinks of the active image.
func swapExecutableWindows(targetPath, stagedPath string, cleanupStaged *bool, oldPath *string) error {
	backupPath := targetPath + ".old"
	if _, err := os.Stat(backupPath); err == nil {
		if rmErr := os.Remove(backupPath); rmErr != nil {
			// Previous .old may still be locked by another running process; use unique backup name.
			suffix, sErr := updateRandomHex(4)
			if sErr != nil {
				return sandbox.NewExitError(sandbox.ExitRuntime, "generate Windows backup filename", sErr)
			}
			backupPath = fmt.Sprintf("%s.old-%s", targetPath, suffix)
		}
	}

	if err := sandbox.RenameWithRetry(targetPath, backupPath); err != nil {
		return sandbox.NewExitErrorWithHint(
			sandbox.ExitRuntime,
			fmt.Sprintf("move current executable %q aside for replacement", targetPath),
			"check the permissions of the folder, or end other programs that use this file",
			err,
		)
	}

	if err := sandbox.RenameWithRetry(stagedPath, targetPath); err != nil {
		// Roll back original executable immediately on failure.
		_ = sandbox.RenameWithRetry(backupPath, targetPath)
		return sandbox.NewExitError(sandbox.ExitRuntime, fmt.Sprintf("install new executable %q", targetPath), err)
	}
	*cleanupStaged = false

	// Best-effort cleanup: succeeds when replacing a non-running file; on live
	// Windows self-update, Windows holds the renamed image until process exit
	// and the next update cleans up targetPath + ".old".
	if err := os.Remove(backupPath); err != nil {
		*oldPath = backupPath
	}
	return nil
}

func updateRandomHex(n int) (string, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}
