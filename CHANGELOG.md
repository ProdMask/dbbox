# Changelog

All notable changes to `dbbox` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Standalone `dbbox` CLI (`cmd/dbbox`) and embeddable zero-CGO Go library (`pkg/sandbox`, `pkg/sandbox/manager`, `pkg/sandbox/cli`).
- Docker-less local MySQL (`8.4`, `8.0`) and MariaDB (`11.8`, `10.11`) lifecycle commands: `up`, `down`, `ls`, `inspect`, `dsn`, `sql`, `exec`, `run`, `logs`, `rm`, `prune`.
- Pinned SHA-256 engine manifest (`pkg/sandbox/engine/manifest.json`) for MySQL `8.4.13` (`8.4.11` on `darwin/amd64`), MySQL `8.0.46`, MariaDB `11.8.10`, and MariaDB `10.11.20`, with pure-Go archive extraction, Zip-Slip/symlink containment, offline mode (`DBBOX_OFFLINE=1`), and custom `--engine-dir` / mirror support.
- Pre-initialized golden `datadir` templates for sub-2s warm starts.
- Quiesced Copy-on-Write snapshots (`dbbox snap save|restore|ls|rm`) supporting macOS APFS `clonefile`, Linux `FICLONE`, Windows ReFS block cloning, parallel fallback copying, and crash-safe restore-intent reconciliation.
- Native OS process containment (Windows Job Objects, Linux `PR_SET_PDEATHSIG`, macOS watchdog), authenticated local supervisor IPC, TTL/idle-TTL expiry, and clean SQL `SHUTDOWN`.
- Two-scope stateful SQL dump sanitizer and hardened streaming dump loader (plain `.sql` and `.sql.gz`) with pluggable `LoadGate` hook for embedders.
- Verified GitHub Releases self-updater (`dbbox update` / `dbbox self-update`) with `--check`, `--version`, `--force`, `--json`, mandatory SHA-256 verification, and rollback-safe Windows/Unix executable replacement.
- Multi-OS CI workflow (`.github/workflows/ci.yml`), GoReleaser v2 release config (`.goreleaser.yaml`), and build-provenance release workflow (`.github/workflows/release.yml`).
