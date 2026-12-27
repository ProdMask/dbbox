# Security Policy

## Reporting a Vulnerability

Please report security vulnerabilities privately through [GitHub Security Advisories](https://github.com/ProdMask/dbbox/security/advisories/new).

Do **not** open public GitHub issues for suspected security vulnerabilities. Include reproduction steps, affected version (`dbbox version`), OS/architecture, and any relevant details (with sensitive credentials or customer data redacted).

We aim to acknowledge reports within 48 hours and provide a remediation plan or fix as quickly as possible.

## Security Model

`dbbox` is engineered for safe local development and CI execution:

- **Verified vendor binaries**: Official MySQL and MariaDB archives in `pkg/sandbox/engine/manifest.json` are strictly SHA-256-pinned. Downloads fail closed on checksum mismatch, unpinned placeholders, or archive path traversal / escaping symlinks / hardlinks.
- **Verified self-updates**: `dbbox update` requires a matching SHA-256 checksums asset (`checksums.txt` or per-asset `.sha256`), checks OS executable magic bytes (`MZ`, `ELF`, `Mach-O`), strips auth tokens on cross-host redirects, and fails closed (`exit 5`) on any integrity error.
- **Loopback-only binding**: Sandboxed MySQL/MariaDB daemons bind strictly to `127.0.0.1` (and local Unix domain sockets on Unix) — never `0.0.0.0`.
- **Owner-only credentials & IPC**: Generated database passwords, option files, and local supervisor control tokens are written atomically with owner-only permissions (`0600`/`0700` on Unix; protected owner-only DACLs on Windows). `dbbox dsn` redacts passwords by default unless `--with-password` is passed.
- **Safe SQL dump loading**: The streaming SQL dump sanitizer blocks client-escape directives (`system`, `\!`, `source`, `\.`, `tee`, `\T`, etc.) while preserving legitimate `DELIMITER` routines, triggers, comments, and string literals.
- **Offline mode**: Setting `DBBOX_OFFLINE=1` guarantees zero outbound HTTP requests across engine resolution and self-update commands.
- **Zero-orphan process containment**: Native OS containment (Windows Job Objects, Linux `PR_SET_PDEATHSIG`, macOS watchdog) and two-tier process ownership checks prevent terminating unrelated processes or leaking orphan daemons.
