# Contributing to dbbox

Thanks for your help.

You need the Go version in [`go.mod`](./go.mod) or a newer one. dbbox builds without a C compiler (`CGO_ENABLED=0`) for Linux, macOS and Windows; please keep it that way, and avoid new dependencies.

## Tests

```bash
go vet ./...
go test -count=1 ./...
```

These tests use a stand-in for the database server and need no download. `go test -race` needs a C compiler.

The tests with real servers download MySQL and MariaDB, up to 1 GB, on Linux arm64 1.7 GB:

```bash
go test -tags engines -count=1 -v ./test/engines
```

`DBBOX_TEST_ENGINES=mariadb@11.8` limits them to one engine, `DBBOX_TEST_CACHE=<folder>` keeps the downloads. On GitHub the "Real engines" workflow runs them on Linux, macOS and Windows: start it by hand, or push to a branch `engines/...`.

Check that every system still builds:

```bash
for target in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64; do
  CGO_ENABLED=0 GOOS="${target%/*}" GOARCH="${target#*/}" go vet ./...
done
```

## Database servers

The versions, addresses and SHA-256 values are in `manifest.json` in the `engine` package. For a new version:

- Take the archive from the maker: `archive.mariadb.org` for MariaDB, `cdn.mysql.com` or `downloads.mysql.com` for MySQL.
- MariaDB: compare with the maker's `sha256sums.txt`. MySQL: check the archive against its `.asc` signature and the MySQL release key, then write down the SHA-256 value and the exact size.
- Run the tests with real servers.

## Pull requests

- Add a test that fails without your change.
- Describe changes that users see in `README.md` and `CHANGELOG.md`.
- If you add or update a library, update `THIRD_PARTY_LICENSES`.

Your contribution is licensed under the [Apache License 2.0](./LICENSE).
