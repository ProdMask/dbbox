<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="./assets/dbbox-logo-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="./assets/dbbox-logo-light.svg">
    <img alt="dbbox by ProdMask" src="./assets/dbbox-logo-light.svg" width="320">
  </picture>
</p>

# dbbox

**Fast, Docker-less local MySQL & MariaDB sandboxes with instant snapshots** — by [ProdMask](https://github.com/ProdMask/ProdMask).

> **Status:** Early development (pre-v0.1).

## Why dbbox?

Spinning up a clean, version-pinned MySQL or MariaDB instance for local development, dump inspection, or integration testing shouldn't require Docker Desktop, multi-GB VMs, or messy manual OS installs.

`dbbox` is a single static, zero-CGO Go binary and reusable Go library (`pkg/sandbox`) built to provide:

* **Docker-less native sandboxes** for **MySQL 8.0 / 8.4 (LTS)** and **MariaDB 10.11 / 11.8 (LTS)** on Windows, macOS, and Linux.
* **Sub-2s warm starts** via SHA-256-verified official vendor binaries and pre-initialized golden `datadir` templates.
* **Quiesced Copy-on-Write snapshots** (`APFS clonefile`, Linux `FICLONE`, Windows ReFS block cloning, with safe parallel fallback on NTFS/`ext4`).
* **Zero-orphan process supervision** using native OS containment (Windows Job Objects, Linux `PR_SET_PDEATHSIG`, macOS watchdog) and clean SQL `SHUTDOWN`.
* **Safe dump loading** with a stateful SQL stream sanitizer that blocks client-escape directives while preserving `DELIMITER` routines and triggers.
* **Embeddable Go library (`pkg/sandbox`)** powering both the standalone `dbbox` CLI and `ProdMask` integration (`prodmask up`) via pluggable `LoadGate` and `SelfCmd` hooks.

## Planned CLI Workflow

```bash
# Start a named local MySQL 8.4 sandbox from a SQL dump
dbbox up --engine mysql@8.4 --from shop.sql.gz --name shop

# Save and restore instant checkpoints during migrations or tests
dbbox snap save shop seeded
dbbox snap restore shop seeded

# Run an ephemeral test database that shuts down and cleans up automatically
dbbox run --engine mariadb@11.8 --from schema.sql -- go test ./...

# Stop a named sandbox cleanly
dbbox down shop
```

## Development

```bash
go test ./...
go build -o dbbox ./cmd/dbbox
./dbbox version
```

## License

Apache License 2.0 — see [LICENSE](./LICENSE).
