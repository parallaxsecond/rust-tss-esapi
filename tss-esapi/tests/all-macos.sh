#!/usr/bin/env bash

# Copyright 2026 Contributors to the Parsec project.
# SPDX-License-Identifier: Apache-2.0

# This script executes tests for the tss-esapi crate.
# Run from the tss-esapi directory on macOS.
# Uses the Rust launcher to increase swtpm's Unix-socket backlog and avoid
# reconnect refusals on macOS; see tests/macos-swtpm/README.md.
#
# Usage: bash tests/all-macos.sh

set -euf -o pipefail

FEATURES="${FEATURES:-bundled integration-tests serde}"

# Use stock swtpm with larger inherited Unix-socket listener queues on macOS.
if [ "$(uname -s)" != "Darwin" ]; then
    echo "This script requires macOS." >&2
    exit 1
fi
export TSS_ESAPI_SWTPM_REAL
TSS_ESAPI_SWTPM_REAL="$(command -v swtpm)"
launcher_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/macos-swtpm" && pwd)"
cargo build --manifest-path "$launcher_dir/Cargo.toml" --target-dir "$launcher_dir/target"
export PATH="$launcher_dir/target/debug:$PATH"

########################################
# Run the TPM SWTPM server for doctest #
########################################
tpmdir="$(mktemp -d /tmp/tss-esapi-macos.XXXXXX)"
swtpm_pid=""
cleanup() {
    if [ -n "$swtpm_pid" ]; then
        kill "$swtpm_pid" 2>/dev/null || true
        wait "$swtpm_pid" 2>/dev/null || true
    fi
    rm -rf "$tpmdir"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

swtpm_setup --tpm2 \
    --tpmstate "$tpmdir" \
    --pcr-banks sha1,sha256 \
    --display
swtpm socket --tpm2 \
    --tpmstate "dir=$tpmdir" \
    --flags startup-clear \
    --ctrl "type=unixio,path=$tpmdir/swtpm.sock.ctrl" \
    --server "type=unixio,path=$tpmdir/swtpm.sock" &
swtpm_pid=$!

# Wait for both listeners without opening a throwaway TPM connection.
for ((attempt = 0; attempt < 100; attempt++)); do
    if ! kill -0 "$swtpm_pid" 2>/dev/null; then
        echo "swtpm exited during startup." >&2
        exit 1
    fi
    if [ -S "$tpmdir/swtpm.sock" ] && [ -S "$tpmdir/swtpm.sock.ctrl" ]; then
        break
    fi
    sleep 0.05
done
if [ ! -S "$tpmdir/swtpm.sock" ] || [ ! -S "$tpmdir/swtpm.sock.ctrl" ]; then
    echo "Timed out waiting for swtpm sockets." >&2
    exit 1
fi

###################
# Build the crate #
###################
if [ -n "${CARGO_BUILD_MESSAGES:-}" ]; then
    RUST_BACKTRACE=1 cargo build --features "$FEATURES" \
        --message-format=json-render-diagnostics > "$CARGO_BUILD_MESSAGES"
else
    RUST_BACKTRACE=1 cargo build --features "$FEATURES"
fi

#################
# Run the tests #
#################
test_args=(--nocapture)
if [[ " ${FEATURES//,/ } " == *" bundled "* ]]; then
    # Bundled tpm2-tss uses --enable-nodl, whose TCTI metadata lookup returns
    # NotSupported. Keep testing metadata lookup in the dynamic CI job.
    test_args+=(--skip tcti_ldr_tests::tcti_info_tests::new_info)
fi
RUST_BACKTRACE=1 RUST_LOG=info \
    cargo test --all-targets --features "$FEATURES" -- "${test_args[@]}"

TEST_TCTI="swtpm:path=$tpmdir/swtpm.sock" RUST_BACKTRACE=1 RUST_LOG=info \
    cargo test --doc --features "$FEATURES" -- --test-threads=1 --nocapture
