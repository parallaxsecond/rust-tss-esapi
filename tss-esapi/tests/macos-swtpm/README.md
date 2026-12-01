# macOS swtpm launcher

A standalone test helper that launches the installed `swtpm` with larger
Unix-socket listener queues on macOS. It is not part of the library workspace
or shipped as a library dependency.

## Why it is needed

[swtpm 0.10.2](https://github.com/stefanberger/swtpm/blob/v0.10.2/src/swtpm/common.c)
creates Unix listeners with `listen(fd, 1)`. On macOS, a full pending connection
queue can cause `connect()` to return `ECONNREFUSED` even while the simulator is
running. Rapid reconnects in the test suite can encounter this limit. Linux can
instead wait for queue space on a blocking connection.

This helper increases the requested backlog to 128 while keeping the installed
swtpm, tpm2-tss libraries, and shared tests unchanged. Tests retain their separate
simulator processes and socket directories; parallel execution stays enabled.

## How it works

For `swtpm socket` invocations on macOS, the helper creates path-based Unix
listeners supplied through `--server` and `--ctrl`, then passes their inheritable
file descriptors to stock swtpm using `type=unixio,fd=...`. It supports the optional
`mode` setting and passes other configurations and invocations through unchanged.

The helper uses `exec` to preserve the PID, so existing process cleanup still
works. The tests own the socket directories. If listener preparation or `exec`
fails, the helper removes the socket paths it created.

## Usage

Requires Rust 1.88 or later and an installed `swtpm`. From the repository root:

```bash
cd tss-esapi
bash tests/all-macos.sh
```

The script builds this crate, records the installed executable in
`TSS_ESAPI_SWTPM_REAL`, and prepends the helper's build directory to `PATH`.
Both bundled and dynamic macOS test jobs use it. The existing macOS build
dependencies and environment setup are still required.

To check the helper independently:

```bash
cargo clippy --manifest-path tss-esapi/tests/macos-swtpm/Cargo.toml -- -D warnings
```
