<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="./assets/dbbox-logo-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="./assets/dbbox-logo-light.svg">
    <img alt="dbbox by ProdMask" src="./assets/dbbox-logo-light.svg" width="320">
  </picture>
</p>

<p align="center">
  <strong>Fast, Docker-less local MySQL &amp; MariaDB sandboxes with instant Copy-on-Write snapshots.</strong><br>
  Single zero-CGO Go binary &amp; embeddable Go library — by <a href="https://github.com/ProdMask/ProdMask">ProdMask</a>.
</p>

<p align="center">
  <a href="https://github.com/ProdMask/dbbox/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/ProdMask/dbbox/actions/workflows/ci.yml/badge.svg"></a>
  <a href="https://github.com/ProdMask/dbbox/releases"><img alt="GitHub Release" src="https://img.shields.io/github/v/release/ProdMask/dbbox?sort=semver"></a>
  <a href="https://pkg.go.dev/github.com/ProdMask/dbbox/pkg/sandbox"><img alt="Go Reference" src="https://pkg.go.dev/badge/github.com/ProdMask/dbbox/pkg/sandbox.svg"></a>
  <a href="https://goreportcard.com/report/github.com/ProdMask/dbbox"><img alt="Go Report Card" src="https://goreportcard.com/badge/github.com/ProdMask/dbbox"></a>
  <a href="./LICENSE"><img alt="License" src="https://img.shields.io/badge/license-Apache--2.0-blue.svg"></a>
</p>

---

Spinning up a clean, version-pinned MySQL or MariaDB instance for local development, SQL dump inspection, or integration testing shouldn't require Docker Desktop, multi-GB VMs, or messy manual installs.

`dbbox` boots native, SHA-256-verified MySQL and MariaDB servers in **under 2 seconds** (warm) using pre-initialized golden `datadir` templates, snapshots data instantaneously via filesystem Copy-on-Write (`APFS`, `FICLONE`, `ReFS`), and keeps zero orphan daemons behind with OS-native process containment.

## Install

### Go (`go install`)

```bash
go install github.com/ProdMask/dbbox/cmd/dbbox@latest
```

### Prebuilt Static Binaries

Download the archive for Linux, macOS, or Windows (`amd64` / `arm64`) from [GitHub Releases](https://github.com/ProdMask/dbbox/releases), verify against `checksums.txt`, and place `dbbox` on your `PATH`.

### Self-Update

Once installed, check for or install newer verified releases directly from GitHub Releases:

```bash
dbbox update --check
dbbox update
```

## 30-Second Quickstart

```bash
# 1. Boot a named MySQL 8.4 sandbox and safely load a compressed SQL dump
dbbox up --engine mysql@8.4 --from shop.sql.gz --name shop

# 2. Save an instant Copy-on-Write checkpoint
dbbox snap save shop clean

# 3. Inspect or mutate data using the bundled client (passwords stay redacted in dsn by default)
dbbox dsn shop
dbbox sql shop -e "DELETE FROM orders LIMIT 100;"

# 4. Roll back to the clean checkpoint in milliseconds
dbbox snap restore shop clean

# 5. Run integration tests against a disposable MariaDB 11.8 sandbox (zero orphans on exit)
dbbox run --engine mariadb@11.8 --from schema.sql -- go test ./...

# 6. Stop and clean up
dbbox down shop
```

## How `dbbox` Compares

| Capability | `dbbox` | Docker / Compose | Testcontainers | `dbdeployer` | DBngin |
| :--- | :---: | :---: | :---: | :---: | :---: |
| Requires Docker / VM | **No** | Yes | Yes | No | No |
| Warm start time | **< 2s** (golden template) | 5–15s + daemon | 5–15s + daemon | ~3–10s | ~2–5s |
| Instant CoW snapshots | **Yes** (`APFS` / `FICLONE` / `ReFS`) | Manual volume copy | No | No | No |
| Ephemeral test runner (`run -- cmd`) | **Built-in** (OS containment) | Custom scripts | Library-only | No | No |
| Safe SQL dump sanitizer | **Built-in** | No | No | No | No |
| Cross-platform | **Linux · macOS · Windows** | All | All | Linux · macOS | macOS · Windows GUI |
| Embeddable Go library | **Yes (`pkg/sandbox`)** | Daemon SDK | Go SDK (needs Docker) | No | No |

## Supported Engines & Platforms

`dbbox` embeds a SHA-256-pinned vendor manifest ([manifest.json](./pkg/sandbox/engine/manifest.json)) and also supports `--engine-dir <path>`, local mirrors (`DBBOX_MIRROR_URL`), and strict offline mode (`DBBOX_OFFLINE=1`).

| Engine Spec | Pinned Release | `windows/amd64` | `linux/amd64` | `linux/arm64` | `darwin/arm64` | `darwin/amd64` |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| `mysql@8.4` | `8.4.13` (`8.4.11` Intel macOS) | Auto | Auto | Auto | Auto | Auto |
| `mysql@8.0` | `8.0.46` | Auto | Auto | Auto | Auto | Auto |
| `mariadb@11.8` | `11.8.10` | Auto | Auto | System / `--engine-dir` | Homebrew / `--engine-dir` | Homebrew / `--engine-dir` |
| `mariadb@10.11` | `10.11.20` | Auto | Auto | System / `--engine-dir` | Homebrew / `--engine-dir` | Homebrew / `--engine-dir` |

*MariaDB does not publish official generic macOS or Linux `arm64` tarballs; `dbbox` automatically discovers Homebrew (`brew install mariadb@11.8`) or distro packages (`apt`/`dnf`) on those platforms.*

## CLI Command Reference

| Command | Description |
| :--- | :--- |
| `dbbox up` | Create, start, or attach to a named local sandbox (optionally loading `--from <dump.sql[.gz]>`) |
| `dbbox down` | Gracefully stop one or all sandboxes via SQL `SHUTDOWN` (optionally `--rm`) |
| `dbbox ls` | List registered sandboxes and runtime states (`--json` supported) |
| `dbbox inspect <name>` | Show detailed metadata, ports, provenance, and snapshots |
| `dbbox dsn <name>` | Print connection string (redacted by default; pass `--with-password` to reveal) |
| `dbbox sql <name>` | Launch the bundled `mysql`/`mariadb` client connected to the sandbox |
| `dbbox exec <name> -- <cmd>` | Run a command with sandbox connection env vars injected |
| `dbbox run -- <cmd>` | Boot an ephemeral sandbox, run `<cmd>`, and tear down cleanly on exit |
| `dbbox logs <name>` | Tail or inspect server, supervisor, or dump-load logs |
| `dbbox snap <save\|restore\|ls\|rm>` | Manage quiesced Copy-on-Write snapshots with crash-safe restore recovery |
| `dbbox engine <install\|ls\|verify\|rm>` | Manage verified local engine binary caches |
| `dbbox rm` / `dbbox prune` | Remove stopped sandboxes or reconcile stale intents and orphaned state |
| `dbbox update` (`self-update`) | Check for or install the latest verified GitHub Release (`--check`, `--version`, `--json`) |
| `dbbox version` | Print CLI version (`--json` supported) |

## Embed in Go (`pkg/sandbox`)

`dbbox` is built as a reusable, zero-CGO Go library with no external runtime dependencies:

```go
package main

import (
	"context"
	"fmt"
	"log"

	"github.com/ProdMask/dbbox/pkg/sandbox"
	"github.com/ProdMask/dbbox/pkg/sandbox/manager"
)

func main() {
	mgr, err := manager.New(sandbox.Options{
		SelfCmd: []string{"sandbox", "__supervise"}, // host CLI subcommand for supervision
		// LoadGate: customDumpValidator,            // optional pre-load policy hook
	})
	if err != nil {
		log.Fatal(err)
	}

	opts := manager.DefaultUpOptions()
	opts.Name = "app-dev"
	opts.Engine = "mysql@8.4"

	res, err := mgr.Up(context.Background(), opts)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("Sandbox %s listening on %s:%d\n", res.Instance.Name, res.Runtime.Host, res.Runtime.Port)
}
```

## Security & Isolation

- **Loopback-only binding**: Servers bind strictly to `127.0.0.1` (and local Unix domain sockets on Unix).
- **SHA-256 verification everywhere**: Official engine archives and `dbbox update` binaries fail closed on missing checksums, hash mismatches, or archive traversal attempts.
- **SQL dump sanitizer**: Blocks client-escape directives (`system`, `\!`, `source`, `\.`, `tee`) while preserving `DELIMITER` routines and triggers.
- **Owner-only credentials**: Passwords, option files, and local control tokens use `0600`/`0700` on Unix and protected owner-only DACLs on Windows.
- **Zero-orphan supervision**: Native OS containment (Windows Job Objects, Linux `PR_SET_PDEATHSIG`, macOS watchdog) tears down child daemons cleanly.

See [SECURITY.md](./SECURITY.md) for the full security model and vulnerability reporting instructions.

## Development

```bash
go test -race -count=1 ./...   # on Windows: go test -count=1 ./...
go build -o dbbox ./cmd/dbbox
./dbbox version
```

See [CONTRIBUTING.md](./CONTRIBUTING.md) for cross-compile checks and manifest update guidelines.

## Built for & Powered by ProdMask

`dbbox` is the standalone, Apache-2.0 sandbox engine extracted from [ProdMask](https://github.com/ProdMask/ProdMask) so both `dbbox` and `prodmask up` share one battle-tested `pkg/sandbox` core. Working with production SQL dumps locally? Pair `dbbox` with [ProdMask](https://github.com/ProdMask/ProdMask) to mask PII before booting your sandbox.

## License

Apache License 2.0 — see [LICENSE](./LICENSE).
