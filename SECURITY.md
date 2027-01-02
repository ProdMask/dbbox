# Security

## Report a problem

Please report security problems privately through [GitHub Security Advisories](https://github.com/ProdMask/dbbox/security/advisories/new), not as a public issue. Tell us the version (`dbbox version`), your system, and how to see the problem. Leave out real passwords and customer data.

We answer as soon as we can. Only the newest release gets fixes.

## What dbbox protects, and what it doesn't

dbbox is for local development and CI. A sandbox is a separate server with its own folder, port and passwords. It is not a security boundary: it runs with the rights of your user account.

- **Downloaded servers** must match the SHA-256 value built into dbbox. Servers from Homebrew, apt, dnf or `--engine-dir` are not checked.
- **Updates.** `dbbox update` compares the download with `checksums.txt` of the same release and stops with exit code 5 if it differs. That finds damaged downloads. It doesn't help if somebody else can publish releases here; `gh attestation verify <file> --repo ProdMask/dbbox` shows who built a file.
- **Network.** The servers listen on `127.0.0.1` only, on Linux and macOS also on a Unix socket. On Windows dbbox opens one more port on `127.0.0.1` for its own control messages, protected by a token. Everybody who uses the same computer can reach these ports.
- **Passwords** are generated for each sandbox. The files that hold them can be read only by your user account. `exec` and `run` hand the password to the command in its environment, and `dsn --with-password` prints it.
- **Dumps.** `up --from`, `run --from` and `sql --file` start the client so that it runs no commands from the file, such as `system` or `\!`. The account that loads a dump has rights only inside the sandbox. What is in the dump still runs as SQL on the sandbox's server.
- **Programs with a `LoadGate`**, a check of their own for dumps: it is asked for `--from` of `up` and `run`, and for `Up` and `Run` of the Go package. Nothing asks it for `sql`, `exec` or a connection string with password. They can write anything, and after them `provenance` is `modified`.
- **Offline.** With `DBBOX_OFFLINE=1` dbbox downloads nothing and doesn't look for updates.
- **Processes.** If dbbox is killed during `run`, the server is stopped as well, hard and without a clean shutdown: by a Job Object on Windows, by `PR_SET_PDEATHSIG` on Linux, by a helper process on macOS (tested only with a stand-in server). For `up` this is so on Windows and Linux when the background process of dbbox is killed; on macOS the server stays and `dbbox down` stops it. Before dbbox stops or deletes something, it checks that the process and the folder are its own.
