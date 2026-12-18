#!/usr/bin/env bash

# Copyright 2021, 2026 Contributors to the Parsec project.
# SPDX-License-Identifier: Apache-2.0

# Generate bindings for the native macOS architecture.
# Paths are resolved relative to this script.

set -euf -o pipefail

cd "$(dirname "${BASH_SOURCE[0]}")"
darwin_patch="$PWD/patches/tpm2-tss-darwin.patch"
darwin_dlopen_patch="$PWD/patches/tpm2-tss-darwin-dlopen.patch"

# Use the native dependencies built by this script.
unset TPM2_TSS_PATH PKG_CONFIG_SYSROOT_DIR

# Reject other platforms and execution under Rosetta.
if [ "$(uname -s)" != "Darwin" ]; then
    echo "This script requires macOS." >&2
    exit 1
fi

if [ "$(sysctl -in sysctl.proc_translated 2>/dev/null || true)" = "1" ]; then
    echo "Run this script from a native ARM64 shell, not under Rosetta." >&2
    exit 1
fi

case "$(uname -m)" in
    arm64)
        openssl_target="darwin64-arm64-cc"
        rust_target="aarch64-apple-darwin"
        ;;
    x86_64)
        openssl_target="darwin64-x86_64-cc"
        rust_target="x86_64-apple-darwin"
        ;;
    *)
        echo "Unsupported macOS architecture: $(uname -m)" >&2
        exit 1
        ;;
esac

OPENSSL_GIT="https://github.com/openssl/openssl.git"
OPENSSL_VERSION="openssl-3.5.9"
TPM2_TSS_GIT="https://github.com/tpm2-software/tpm2-tss.git"
TPM2_TSS_VERSION="4.1.3"

# Keep all dependency sources and installed files private to this run.
build_dir="$(mktemp -d /tmp/rust-tss-esapi-bindings-macos.XXXXXX)"
trap 'rm -rf "$build_dir"' EXIT
export SYSROOT="$build_dir/sysroot"

prepare_sysroot() {
    # Prepare the SYSROOT.
    mkdir -p "$SYSROOT"

    # Native build, use the installed paths directly.
    export PKG_CONFIG_PATH="$SYSROOT"/lib/pkgconfig:"$SYSROOT"/share/pkgconfig
}

compile-openssl() {
    pushd "$build_dir/openssl-rust-tss-esapi"
    ./Configure "$openssl_target" shared --prefix="$SYSROOT" --libdir=lib --openssldir="$SYSROOT"/openssl
    make depend
    make -j"$(sysctl -n hw.ncpu)"
    make install_sw
    popd
}

compile-tpm2-tss() (
    cd "$build_dir/tpm2-tss-rust-tss-esapi"
    # Bootstrap before patching to retain the pinned release VERSION.
    ./bootstrap
    patch -p1 < "$darwin_patch"
    patch -p1 < "$darwin_dlopen_patch"
    # Regenerate configure and install conditionals with Darwin recognized - as per patch.
    autoreconf -fi
    # The command TCTI uses Linux prctl(), which is unavailable on macOS.
    ./configure --disable-fapi --disable-policy --disable-tcti-cmd --disable-tcti-spidev --disable-tcti-spi-ltt2go --disable-tcti-spi-ftdi --disable-tcti-i2c-ftdi --disable-tcti-i2c-helper --prefix="$SYSROOT" CC=clang
    make -j"$(sysctl -n hw.ncpu)"
    make install
)

# Download native build dependencies.
brew install autoconf autoconf-archive automake llvm libtool m4 pkgconf

# Use Homebrew's GNU build tools and libclang on macOS.
m4_prefix="$(brew --prefix m4)"
libtool_prefix="$(brew --prefix libtool)"
llvm_prefix="$(brew --prefix llvm)"
export PATH="$m4_prefix/bin:$libtool_prefix/libexec/gnubin:$PATH"
export LIBCLANG_PATH="$llvm_prefix/lib"
SDKROOT="$(xcrun --sdk macosx --show-sdk-path)"
export SDKROOT

# Download OpenSSL and tpm2-tss source code.
git clone --depth 1 --branch "$OPENSSL_VERSION" "$OPENSSL_GIT" "$build_dir/openssl-rust-tss-esapi"
git clone --depth 1 --branch "$TPM2_TSS_VERSION" "$TPM2_TSS_GIT" "$build_dir/tpm2-tss-rust-tss-esapi"

# Prepare SYSROOT.
prepare_sysroot

# Regenerate bindings for the native target.
compile-openssl
compile-tpm2-tss


rustup target add "$rust_target"
bindings_target_dir="$PWD/../target/bindings-macos"
cargo clean --target-dir "$bindings_target_dir"
cargo build -p tss-esapi-sys \
    --features generate-bindings \
    --target "$rust_target" \
    --target-dir "$bindings_target_dir"

# Require exactly one generated file before replacing the committed bindings.
bindings_build_dir="$bindings_target_dir/$rust_target/debug/build"
bindings=$(find "$bindings_build_dir" -type f -name tss_esapi_bindings.rs -print)
if [ -z "$bindings" ]; then
    echo "No generated tss_esapi_bindings.rs found under $bindings_build_dir." >&2
    exit 1
fi
if [[ "$bindings" == *$'\n'* ]]; then
    echo "Multiple generated tss_esapi_bindings.rs files found under $bindings_build_dir:" >&2
    printf '%s\n' "$bindings" >&2
    exit 1
fi

cp "$bindings" "./src/bindings/$rust_target.rs"
