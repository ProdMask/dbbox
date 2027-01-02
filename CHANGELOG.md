# Changelog

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), the versions follow [Semantic Versioning](https://semver.org/). Before version 1.0 commands, flags and the Go API can change between minor versions.

## [0.1.0] - 2027-01-02

First release.

- Local MySQL and MariaDB servers without Docker: `up`, `down`, `ls`, `inspect`, `dsn`, `sql`, `exec`, `run`, `logs`, `rm`, `prune`.
- Downloads MySQL 8.4.13.1 (8.4.11 on Intel Macs), MySQL 8.0.46, MariaDB 11.8.10 and 10.11.20 from their makers and checks the SHA-256 value. Offline mode, own server folder, own mirror.
- Loads `.sql` and `.sql.gz` dumps of MySQL, MariaDB and common tools. Client commands in a dump are not run, and the `DEFINER` of views, triggers and routines is left out.
- Snapshots: `snap save`, `restore`, `ls`, `rm`.
- `--ttl` and `--idle-ttl` stop a sandbox by themselves.
- `dbbox update` installs a newer release after comparing it with `checksums.txt`.
- Go packages `github.com/ProdMask/dbbox` (start, stop, save and remove sandboxes) and `github.com/ProdMask/dbbox/cli` (the commands inside another program).

Known limits:

- `up --recreate` deletes the old sandbox before the new dump is loaded.
- A dump that doesn't name the collation of its database: a routine that compares text can fail with error 1267 when the tables have different collations, or when the routines stand in front of the tables (phpMyAdmin).
- Servers are stopped hard when Windows shuts down.
- `--ttl` doesn't count the time the computer sleeps.
- Macs with Apple silicon: only the test suite with a stand-in server has run there, no real MySQL or MariaDB yet. Also not tested yet: MariaDB on Intel Macs, and a MariaDB that was installed with dnf.
