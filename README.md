<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="./assets/dbbox-logo-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="./assets/dbbox-logo-light.svg">
    <img alt="dbbox by ProdMask" src="./assets/dbbox-logo-light.svg" width="320">
  </picture>
</p>

<p align="center">
  <strong>Local MySQL and MariaDB sandboxes for development and tests, without Docker.</strong><br>
  One program for Windows, Linux and macOS, by <a href="https://github.com/ProdMask/ProdMask">ProdMask</a>.
</p>

<p align="center">
  <a href="https://github.com/ProdMask/dbbox/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/ProdMask/dbbox/actions/workflows/ci.yml/badge.svg"></a>
  <a href="https://github.com/ProdMask/dbbox/releases"><img alt="GitHub Release" src="https://img.shields.io/github/v/release/ProdMask/dbbox?sort=semver"></a>
  <a href="https://pkg.go.dev/github.com/ProdMask/dbbox"><img alt="Go Reference" src="https://pkg.go.dev/badge/github.com/ProdMask/dbbox.svg"></a>
  <a href="./LICENSE"><img alt="License" src="https://img.shields.io/badge/license-Apache--2.0-blue.svg"></a>
</p>

---

`dbbox up --from shop.sql.gz` gives you a real MySQL or MariaDB server with your dump in it. You can save the data, break it, go back to the saved copy, and throw everything away.

dbbox downloads the official server once, compares it with a SHA-256 value built into the program, and runs it as a normal process on `127.0.0.1`. On our test computer a new server was ready 3 to 9 seconds after it was downloaded and unpacked; later starts took 0.2 to 1.4 seconds.

**Version 0.1.** Tested with real servers on Windows 11 and Windows Server 2022, on Linux x64 (Debian 13 in WSL, Ubuntu 24.04) and arm64 (Ubuntu 24.04), and on macOS 15 (Intel). Which servers were tested where is said [below](#database-servers).

## Install

**Download a release.** Take the archive for your system from [Releases](https://github.com/ProdMask/dbbox/releases) and put `dbbox` in a folder on your `PATH`. There are builds for Windows x64, for Linux on x64 and arm64, and for Macs with an Intel processor.

There is no build for Macs with Apple silicon yet: our test suite has passed there with a stand-in server, but no real server was tested. To try it, build dbbox with Go, see below. On Windows on ARM, neither MySQL nor MariaDB offers a server, so there is no build for it.

`checksums.txt` shows that a download is complete. Who built it is shown by GitHub's own tool `gh`, after `gh auth login`:

```bash
gh attestation verify dbbox_0.1.0_linux_amd64.tar.gz --repo ProdMask/dbbox
```

The programs are not signed. If macOS refuses to open the file, run `xattr -d com.apple.quarantine ./dbbox`. If Windows shows a warning, choose "More info" and "Run anyway".

**Or build it with Go** 1.26 or newer:

```bash
go install github.com/ProdMask/dbbox/cmd/dbbox@latest
```

**Update** a downloaded release:

```bash
dbbox update --check
dbbox update
```

**Linux** needs glibc 2.28 or newer. If the server needs a library that is missing, dbbox names the packages to install. On Alpine the downloaded servers don't run; only an installed MariaDB can work (`--engine-dir /usr`, not tested).

**Windows:** MySQL needs the Microsoft Visual C++ runtime (x64). Many programs have installed it already; if it is missing, dbbox names the download. MariaDB brings it along.

## Quickstart

```bash
# Start MySQL 8.4 under the name shop and load a dump
dbbox up --engine mysql@8.4 --name shop --from shop.sql.gz

# Look around
dbbox sql shop
dbbox sql shop -e "SELECT COUNT(*) FROM orders"
dbbox dsn shop --with-password

# Save the data, change it, go back
dbbox snap save shop clean
dbbox sql shop -e "DELETE FROM orders"
dbbox snap restore shop clean

# Stop it; the data stays until you remove it
dbbox down shop
dbbox rm shop
```

The first `up` downloads the server. For MySQL 8.4 that is 281 MB on Windows, 80 MB on Linux x64, 824 MB on Linux arm64 and 172 MB on Intel Macs.

Run your tests against a server that is deleted at the end:

```bash
dbbox run --engine mariadb@11.8 --from schema.sql -- go test ./...
```

**Dumps in Windows PowerShell 5:** use neither `>` nor `|` for them. Both change the text, and with `|` letters such as ä or Ω become `?`. Make a file with `mysqldump --result-file=dump.sql` and give it to `--from`.

## Commands

| Command | What it does |
| :--- | :--- |
| `dbbox up [name]` | Create or start a sandbox, with `--from` load a dump into a new one |
| `dbbox down` | Stop one sandbox, or all with `--all`; `--rm` also deletes them |
| `dbbox ls`, `dbbox inspect <name>` | Show sandboxes |
| `dbbox dsn <name>` | Print the connection address, the password only with `--with-password` |
| `dbbox sql <name>` | Open the `mysql` or `mariadb` client, or run `-e "SQL"` or `--file` (`-` is standard input) |
| `dbbox exec <name> -- <cmd>` | Run a command that finds the sandbox in its environment |
| `dbbox run -- <cmd>` | Start a temporary sandbox, run the command, delete the sandbox |
| `dbbox logs <name>` | Show the logs of the server, of dbbox or of the last load |
| `dbbox snap save\|restore\|ls\|rm` | Save and restore copies of the data |
| `dbbox engine install\|ls\|verify\|rm` | Download, list, check and delete database servers |
| `dbbox rm <name>` | Delete a sandbox and its snapshots |
| `dbbox prune` | Delete left-overs of interrupted commands. Named sandboxes only with `--older-than` |
| `dbbox update` | Check for a newer release or install it |

`dbbox help <command>` lists the flags.

**Snapshots.** The server is stopped for `snap save` and `snap restore` and started again, so open connections drop. dbbox copies the files, which took 0.4 to 3 seconds for a small database on our test computer. On APFS, Btrfs, XFS and ReFS it asks the file system to share the blocks instead. Of these only APFS is tested.

**Dumps.** `.sql` and `.sql.gz` files of mysqldump, mariadb-dump and common tools.

- Best made with `mysqldump --databases shop`: such a dump names the character set and collation of the database. Without that, dbbox takes those of the tables if all tables have the same. For routines in front of the tables, as phpMyAdmin writes them, that comes too late.
- Lines that change the whole server, such as `SET GLOBAL`, replication commands and the `mysql` database, are left out with a warning. The `DEFINER` of views, triggers and routines is left out, too, because that account doesn't exist in the sandbox.
- `--from -` reads standard input, but not in Windows PowerShell 5 (see above). Run `dbbox engine install mysql@8.4` before `mysqldump ... | dbbox up shop --from -`, because mysqldump can give up when it has to wait for the download.
- If a load is interrupted, `dbbox ls` shows "load not finished"; use `up --recreate` then.
- `sql --file` and piped input know no client commands such as `source` or `\G`; `-- --skip-binary-mode` switches that off.

**Stopping.** `down` waits up to 60 seconds for a clean stop (`--timeout`). With `--force` it kills the server after that time. If the computer was switched off under a running server, the next `up` says so, and the server repairs its data.

**Settings.** A sandbox keeps its settings; `up` changes only those that you give. If the server runs already, they wait for its next start. If `up` can't start the server, it takes back the settings that it was given. `--port 0`, `--cpus 0`, `--min-free-ram 0`, `--ttl 0`, `--idle-ttl 0` and `--sql-mode default` go back to the default. `--buffer-pool` is the size of the InnoDB buffer pool, not a limit for the memory of the server.

**Ports.** A new sandbox gets a free port from 23100 to 23999 and keeps it, also while it is stopped. If another program has taken the port meanwhile, the sandbox moves to a new one, and `up` says so. With `--port` it never moves; `up` fails instead.

**`up --recreate`** deletes the old sandbox before it loads the new dump.

## What a command gets

`exec` and `run` set `DATABASE_URL`, `DBBOX_DSN`, `DBBOX_PASSWORD`, `MYSQL_HOST`, `MYSQL_TCP_PORT`, `MYSQL_USER`, `MYSQL_PWD` and `MYSQL_DB`. They replace a `DATABASE_URL` that is already set, and leave out all other `MYSQL_...` and `MARIADB_...` variables. **A program that takes its address from somewhere else, for example from `DB_HOST` or a `.env` file, does not use the sandbox.** Check that before you run tests that delete data. `dbbox dsn shop --with-password --format env` prints the same variables, for example for a `.env` file (in PowerShell 5 with `| Set-Content .env`, because `>` writes UTF-16).

There are three accounts; choose with `--role`:

| Role | Rights |
| :--- | :--- |
| `rw` (default) | Everything in the sandbox's database, and in databases named `<database>_...` or `test_...` |
| `ro` | Read only |
| `admin` | Everything on this server, for example more databases and users |

**Exit codes:** 0 fine, 1 failed, 2 wrong use, 3 refused for safety, 5 wrong checksum, 6 dbbox can't write its own files. `run`, `exec` and `sql` return the code of the command; 125 means that dbbox itself failed, 126 that the command can't be run, 127 that it wasn't found.

**Scripts:** write the engine (`--engine mysql@8.4`), because the default can change. Most commands have `--json`; errors are always plain text on stderr. In the JSON of a stopped sandbox `port` is 0 and `dsn_redacted` is empty. `down --all` goes on when a sandbox can't be stopped, and lists it under `failed`. `run --sandbox-status-file <file>` writes down separately how dbbox and the command ended.

## Database servers

| Engine | Version | Windows x64 | Linux x64 | Linux arm64 | macOS x64 |
| :--- | :--- | :---: | :---: | :---: | :---: |
| `mysql@8.4` | 8.4.13.1 (Intel Mac: 8.4.11) | download | download | download | download |
| `mysql@8.0` | 8.0.46 | download | download | download | download |
| `mariadb@11.8` | 11.8.10 | download | download | installed | installed |
| `mariadb@10.11` | 10.11.20 | download | download | installed | installed |

MySQL gives security updates a fourth number; the server itself still says 8.4.13. MySQL's programs for Mac need macOS 14 or later. MySQL publishes no newer 8.4 for Intel Macs, and no more updates for 8.0. MySQL 9 is not supported yet.

"Installed": MariaDB publishes no archives for these systems. dbbox can use the server from apt, dnf or Homebrew if it is the right version. For Intel Macs Homebrew has no ready-made package of it.

Tested are all servers that the table calls "download", and one installed server: MariaDB 10.11 from Ubuntu 24.04 on arm64.

A sandbox keeps the version of its downloaded server. To move all sandboxes to a newer one of the same series, run `dbbox engine install mysql@8.4`, then `dbbox engine rm mysql@8.4.13.1 --force` with the old version; the next `up` takes the new one. There is no way back.

`--engine-dir <folder>` uses a server you already have, of the same series as `--engine`. If an installed server gets a newer patch, existing sandboxes go on with it and there is no way back.

## Files and disk space

| System | Sandboxes | Downloaded servers |
| :--- | :--- | :--- |
| Windows | `%LOCALAPPDATA%\dbbox` | `%LOCALAPPDATA%\dbbox` |
| Linux | `~/.local/share/dbbox` | `~/.cache/dbbox` |
| macOS | `~/Library/Application Support/dbbox` | `~/Library/Caches/dbbox` |

`DBBOX_HOME` changes these folders, see below. Use a local disk, not a network folder. Run `dbbox down --all` before you copy or move them. If the path has letters such as é or Ω, MySQL on Windows needs the short file names of Windows; where they are switched off, set `DBBOX_HOME=C:\dbbox`.

On Windows a downloaded server takes 210 to 510 MB and a new sandbox 115 to 150 MB. A snapshot takes as much as its sandbox where files are copied.

To remove dbbox completely, run `dbbox down --all --rm` and delete these folders.

## Environment variables

| Variable | Meaning |
| :--- | :--- |
| `DBBOX_HOME` | One folder for everything |
| `DBBOX_CACHE` | The folder for the downloaded servers only |
| `DBBOX_ENGINE` | Engine of new sandboxes without `--engine`, for example `mariadb@11.8` |
| `DBBOX_ENGINE_DIR` | Like `--engine-dir`, for new sandboxes whose engine fits |
| `DBBOX_MIRROR_URL` | Your own download server |
| `DBBOX_OFFLINE=1` | Download nothing |

## Security

A sandbox is a separate server with its own folder, port and passwords. **It is not a security boundary:** it runs with the rights of your user account.

- The servers listen on `127.0.0.1` only, on Linux and macOS also on a Unix socket. Everybody who uses the same computer can reach the port; the generated passwords protect the data.
- Downloaded servers must match the SHA-256 values built into dbbox. Servers from Homebrew, apt, dnf or `--engine-dir` are used as they are.
- Loading a dump with `up --from`, `run --from` or `sql --file` runs no client commands such as `system` or `\!`, and the account that loads it can't read files and has rights only in the databases listed under `rw` above. With `sql --file --role admin` it has all rights.
- If dbbox is killed during `run`, the system stops the server too. A server started with `up` runs until `dbbox down`. Run `dbbox down --all` before you shut down Windows, otherwise the servers are stopped hard.

More in [SECURITY.md](./SECURITY.md).

## Use it from Go

```go
package main

import (
	"context"
	"fmt"
	"log"

	"github.com/ProdMask/dbbox"
)

func main() {
	dbbox.RunIfSupervisor() // always first
	box, err := dbbox.New(dbbox.Options{})
	if err != nil {
		log.Fatal(err)
	}
	if _, err := box.Up(context.Background(), dbbox.UpOptions{Name: "shop", Engine: "mysql@8.4"}); err != nil {
		log.Fatal(err)
	}
	dsn, err := box.DSN(context.Background(), "shop", dbbox.DSNOptions{Format: dbbox.FormatGo})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(dsn) // for sql.Open("mysql", dsn)
}
```

- `RunIfSupervisor` must be the first call in `main`, in tests in `TestMain`. A copy of your program watches the server in the background.
- The server keeps running when your program ends; `Down` stops it. `Run` starts one that is deleted at the end.
- Several programs, such as the test packages of `go test ./...`, can call `Up` for the same name at once. One creates the sandbox, the others wait and use the same data. Who gives a dump (`From`) for a sandbox that exists gets the reason `exists` and calls `Up` again without it; the example `Error` in the package documentation shows it.
- Errors are `*dbbox.Error`. Its `Reason` tells a program what happened, for example `not_found` or `port_in_use`.
- With `Options.LoadGate` your program decides which dumps may be loaded.
- `github.com/ProdMask/dbbox/cli` offers the commands inside your own program, for example as `myapp db up`.
- On Windows the file of your program can't be replaced while one of its sandboxes runs. `go run` and `go test` don't have this problem.
- Before version 1.0 the Go API can change between minor versions.

More in the [package documentation](https://pkg.go.dev/github.com/ProdMask/dbbox).

## When to use something else

Use Docker or Testcontainers if you need the same Linux image as on your servers, or other databases.

## Contributing

See [CONTRIBUTING.md](./CONTRIBUTING.md).

dbbox is made by [ProdMask](https://github.com/ProdMask/ProdMask), a tool that masks personal data in SQL dumps. If your dump contains real customer data, mask it before you load it.

## License

Copyright 2026 ProdMask. Apache License 2.0, see [LICENSE](./LICENSE). The licences of the libraries in the program are in [THIRD_PARTY_LICENSES](./THIRD_PARTY_LICENSES).

MySQL and MariaDB are downloaded from their makers and have their own licence (GPL version 2). The names are trademarks of their owners; dbbox is not connected with them.
