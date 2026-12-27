# Contributing to dbbox

Thanks for your interest in contributing to `dbbox`!

## Development Prerequisites

- **Go**: version matching [`go.mod`](./go.mod) (currently Go 1.26+)
- **Zero-CGO policy**: `dbbox` must continue to compile with `CGO_ENABLED=0` across Linux, macOS, and Windows (`amd64` and `arm64`) with minimal direct dependencies.

## Running Tests & Verification

Run the full unit test suite:

```bash
go test -race -count=1 ./...
```

On Windows:

```powershell
go test -count=1 ./...
```

Verify static cross-compilation and `go vet` across all supported targets:

```bash
for target in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64; do
  os="${target%/*}"
  arch="${target#*/}"
  CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" go build ./...
  CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" go vet ./...
done
```

## Updating the Engine Manifest (`pkg/sandbox/engine/manifest.json`)

Every downloadable archive entry in `pkg/sandbox/engine/manifest.json` MUST be pinned to an official vendor release:

- **MariaDB**: use permanent `https://archive.mariadb.org/mariadb-<ver>/...` URLs and the official `sha256sums.txt` published by MariaDB Foundation.
- **MySQL**: use official Oracle URLs (`https://downloads.mysql.com/archives/get/p/23/file/...` or `https://cdn.mysql.com/Downloads/...`) and verify every downloaded stream against both Oracle's published MD5 and official detached PGP `.asc` signature before recording its SHA-256 and exact `size_bytes`.
- Never submit placeholder or unverified digests. `TestEmbeddedManifest_MatrixAndMariaDBSystemOnly` enforces strict pinning on every non-`system_only` entry.

## Architecture & Embedding Boundary

`github.com/ProdMask/dbbox` is both a standalone CLI (`cmd/dbbox`) and an embeddable Go library (`pkg/sandbox`). Keep `pkg/sandbox/...` completely free of host-specific dependencies so embedders can plug in `LoadGate` and `SelfCmd` hooks cleanly.

## Pull Request Checklist

- [ ] Tests added or updated for new behavior or bug fixes.
- [ ] `go test` and `go vet` pass locally (including cross-compilation with `CGO_ENABLED=0`).
- [ ] Security invariants preserved (loopback binding, owner-only permissions, fail-closed checksum verification, SQL dump sanitizer protections).
- [ ] User-facing CLI changes documented in `README.md` and `CHANGELOG.md`.

## License

By contributing to `dbbox`, you agree that your contributions will be licensed under the [Apache License 2.0](./LICENSE).
