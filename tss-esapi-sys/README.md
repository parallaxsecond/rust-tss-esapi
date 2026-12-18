# TPM2 Software Stack Rust Wrapper

<p align="center">
  <a href="https://crates.io/crates/tss-esapi-sys"><img alt="Crates.io" src="https://img.shields.io/crates/v/tss-esapi-sys"></a>
  <a href="https://docs.rs/tss-esapi-sys"><img src="https://docs.rs/tss-esapi-sys/badge.svg" alt="Code documentation"/></a>
  <a href="https://codecov.io/gh/parallaxsecond/rust-tss-esapi"><img src="https://codecov.io/gh/parallaxsecond/rust-tss-esapi/branch/main/graph/badge.svg?token=5T7SVCHWFE"/></a>
</p>

This is the lower-level wrapper that exposes a minimal, low-level C
interface to Rust to [TSS](https://github.com/tpm2-software/tpm2-tss).

## Dependencies

This crate exposes an interface for the TSS Enhanced System API and thus
links to libraries that expose this interface. In order to allow proper use
of the ESAPI, this FFI layer includes bindings to TCTI and MU headers, and
must therefore link to all of them at build time.

The paths to the libraries are discovered using `pkg-config` - make sure they
are discoverable in this way on your system. Our build script looks for
`tss2-sys`, `tss2-esys`, `tss2-tctildr` and `tss2-mu`. A minimum version of `4.1.3` is
required for all of them. On windows `tss2-tcti-tbs` is also required.

On macOS, non-bundled builds require a tpm2-tss installation with the Darwin
configuration and dynamic TCTI loader fixes. See the [macOS section](#macos)
for the patches and an example of building the dependency.

Having installed the open-source implementation libraries at `/usr/local/lib` (by default), it
might happen that `pkg-config` can not find them. Run the following command if that is the
case:
```bash
$ export PKG_CONFIG_PATH=/usr/local/lib/pkgconfig
```

The FFI bindings presented by this crate can be either those committed in the
crate under `src/bindings` or generated on the fly from the library headers
found on the system, at build time. For generating the bindings at build time
please enable the `generate-bindings` feature, as it is not enabled by default.
The build script will then identify the header files using `pkg-config` and
generate fresh bindings from them.

NOTE: Only a limited set of bindings are committed and their target triplet
is included in the name of the file - if the triplet you require is not
available, feel free to raise a Pull Request to add it or to use build-time
generation of bindings. All the committed bindings **MUST** be generated from
the previously mentioned minimum version.

The Windows bindings (`x86_64-pc-windows-msvc`, `aarch64-pc-windows-msvc`) are
generated with the standalone `bindgen-windows` crate, which works from any
host given a tpm2-tss source tree and a Windows SDK from
[`cargo xwin`](https://github.com/rust-cross/cargo-xwin). Because
`tss2_tcti.h` includes `<windows.h>`, they are limited to the TSS API with an
allowlist. For example:

```bash
cd bindgen-windows
cargo run -- <tpm2-tss>/include/tss2 ~/.cache/cargo-xwin/xwin \
    x86_64-pc-windows-msvc ../src/bindings/x86_64-pc-windows-msvc.rs 4.1.3
```

### macOS bindings

The standalone `bindgen-macos` crate generates Apple Silicon and Intel bindings
from tpm2-tss source headers and the macOS SDK. It requires Rust, libclang, and
Xcode Command Line Tools, but does not build or link TPM2-TSS or OpenSSL.
Both targets can be generated on either Mac architecture. From this directory:

```bash
cd bindgen-macos
export LIBCLANG_PATH="$(brew --prefix llvm)/lib" # When using Homebrew LLVM
# macOS Apple Silicon bindings
cargo run -- <tpm2-tss>/include/tss2 "$(xcrun --sdk macosx --show-sdk-path)" \
    aarch64-apple-darwin ../src/bindings/aarch64-apple-darwin.rs
# macOS Intel bindings
cargo run -- <tpm2-tss>/include/tss2 "$(xcrun --sdk macosx --show-sdk-path)" \
    x86_64-apple-darwin ../src/bindings/x86_64-apple-darwin.rs
```

Use TPM2-TSS 4.1.3 headers when regenerating the committed bindings.

The standalone `bindgen-macos` tool reads `../../VERSION` relative to its supplied
header directory (`<source>/include/tss2`) and adds an informational
`TPM2_TSS_VERSION` comment when a valid version is available. Otherwise, it omits
the comment. On macOS, the build script uses the resolved library version from
`TPM2_TSS_PATH/VERSION` or `pkg-config`. For bundled builds, the package metadata
comes from the prepared source's `VERSION` file. There is no environment-variable
override for the comment.

To regenerate bindings through the native macOS build workflow, run the following
from the repository root in a native Apple Silicon or Intel environment, with Homebrew, Xcode Command Line Tools, and Rust (including rustup) installed:

```bash
bash tss-esapi-sys/regenerate-bindings-macos.sh
```

The script builds the pinned dependencies and writes
`tss-esapi-sys/src/bindings/aarch64-apple-darwin.rs` on macOS Apple Silicon or
`tss-esapi-sys/src/bindings/x86_64-apple-darwin.rs` on macOS Intel. Execution under
Rosetta is rejected.

## Bundling TPM-TSS

[`tpm-tss`](https://github.com/tpm2-software/tpm2-tss) is used by this 
library to communicate with TPMs. If this library is not available on 
your system you may optionally bundle (vendor) tpm-tss during builds. 
tpm-tss can be provided from a local source path with the
environment variable `TPM2_TSS_SOURCE_PATH` or it will be retrieved from
Github during the build. The version to retrieve can be controlled by setting
the `TPM2_TSS_SOURCE_VERSION` environment variable.
[!IMPORTANT]
* The `bundled` feature will make it possible to build the crate without
   having to worry about the `tpm2-tss` library dependencies. 
* The dependencies of `tpm2-tss` need to be installed and discoverable via
  `pkg-config` on all platforms except Windows, on Windows this is handled
  differently. See the [Windows section](#windows).
* On Windows it might be necessary to manually create the `VERSION` file
   when a local source is being used.
* On macOS, it might be necessary to fix Darwin detection to avoid Linux-specific
  configuration checks (see the [Darwin configuration patch](patches/tpm2-tss-darwin.patch)).
  Static linking may also require guarding duplicate TCTI entry points; see the
  [static TCTI patch](patches/tpm2-tss-nodl.patch).
  Bundled builds apply these fixes automatically.

To enable this feature:

```bash
cargo build --features=bundled
```

```bash
TPM2_TSS_SOURCE_VERSION="4.1.3" cargo build --features=bundled
```

```bash
TPM2_TSS_SOURCE_PATH=/path/to/tpm-tss cargo build --features=bundled
```

If using this feature from an external project

```
tss-esapi-sys = { version = "...", features = ["bundled"] }
```

### Windows

Compiling for windows requires a bit of setup to work with the bundled feature.

* OpenSSL must be installed to a non-standard location at `C:\OpenSSL-v11-Win64`
* Visual Studio 2019 must be installed with the Clang/C2 experimental component,
  and windows sdk 10.0 (Other versions of Visual Studio may work but are untested 
  at this point).

NOTE: On Windows it is also necessary to ensure the runtime dependencies of `tpm2-tss`
(e.g. the OpenSSL DLLs) are discoverable. See the Windows DLL
[search order](https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order).

### macOS

On macOS, use the `bundled` feature to apply the required tpm2-tss build fixes
automatically. With Xcode Command Line Tools and Homebrew installed, prepare
the dependencies and environment:

```bash
brew install autoconf autoconf-archive automake libtool m4 pkgconf openssl@3
PATH="$(brew --prefix m4)/bin:$(brew --prefix libtool)/libexec/gnubin:$PATH" \
PKG_CONFIG_PATH="$(brew --prefix openssl@3)/lib/pkgconfig${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}" \
cargo build --features bundled
```

When also using `generate-bindings`, install LLVM and configure libclang and
the macOS SDK:

```bash
brew install llvm
PATH="$(brew --prefix m4)/bin:$(brew --prefix libtool)/libexec/gnubin:$PATH" \
PKG_CONFIG_PATH="$(brew --prefix openssl@3)/lib/pkgconfig${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}" \
LIBCLANG_PATH="$(brew --prefix llvm)/lib" \
SDKROOT="$(xcrun --sdk macosx --show-sdk-path)" \
cargo build --features "bundled generate-bindings"
```

Bundled macOS builds disable FTDI transports, so `libftdi` is not required.

Note: On macOS, tpm2-tss 4.1.3 may require changes to build and run, including:

1. Adding Darwin detection to avoid Linux account-management tool checks
   (see the [Darwin configuration patch](patches/tpm2-tss-darwin.patch)).
2. Adjusting dynamic TCTI loading to use `.dylib` filenames instead of `.so`
   (see the [loader patch](patches/tpm2-tss-darwin-dlopen.patch)).

For non-bundled builds, these fixes may need to be applied to the dependency
source before building and installing it, unless already present.
The `tests-macos` job in [CI](../.github/workflows/ci.yml) demonstrates this setup.

Non-bundled Cargo builds do not patch the supplied installation.

### OpenSUSE / SUSE

```
sudo zypper in \
   autoconf \
   autoconf-archive \
   automake \
   gcc-c++ \
   libusb-devel \
   libjson-c-devel \
   libuuid-devel \
   libopenssl-3-devel \
   libtool \
   libtpms-devel \
   gawk \
   make
```

## Bundling and Static Linking

When building with the `bundled` feature, the tss-esapi-sys crate makes use of the
[`--enable-nodl`](https://github.com/tpm2-software/tpm2-tss/blob/be602a5/configure.ac#L396) option
in `autoconf`. This configures the library such that TCTIs are directly linked via the bundled
library statically, without any use of `dlopen` to call into these libraries at runtime. As such,
all TCTIs (swtpm, device, mssim) will be linked statically to the resulting tss-esapi-sys crate, as
the symbols will be present in the compiled artefacts and `cargo` will need to see them to
successfully link any TCTI libraries.

This is likely what you want if you want a fully-static bundled installation of the libtss2 library.
If you want to link to TCTIs dynamically, you should first install a compatible version of libtss2
and either set up pkg-config to find it, or configure your `TPM2_TSS_PATH` manually.

**NOTE**: On Windows builds, `msbuild` is used instead of `autotools`, and so these assumptions
should be checked and verified. The `nodl` configuration option should be set to ensure your bundled
library links fully statically, or you should expect that you will need to have the dynamic TCTI
libraries present at runtime as they may be called via `dlopen`.

## Cross compiling

Cross-compilation can be done as long as you have on your build system the TSS
libraries compiled for your target system of choice. We rely on `pkg-config` to
identify the libraries which we link against. Installing `tpm2-tss` does yield
`.pc` files which can be used for this purpose, but depending on the exact build
environment setup, the configuration and compilation of `tpm2-tss` could require
some special tailoring.

We include cross-compilation builds as a nightly check in Github Actions - you
can find them
[here](https://github.com/parallaxsecond/rust-tss-esapi/blob/main/tss-esapi/tests/cross-compile.sh)
as an example of the steps needed. You can find more information on using
`pkg-config` when cross-compiling
[here](https://github.com/parallaxsecond/rust-tss-esapi/issues/204). Our
wrapper script around `pkg-config` can be seen
[here](https://github.com/parallaxsecond/rust-tss-esapi/blob/main/tss-esapi/tests/pkg-config).

Be advised that in some cases the linker used might need to be set manually in
`.cargo/config`.

## Locally built tpm2-tss
It is now possible to specify an installation path when building the crate. This will
make the build process trying to find all the libraries and header files it needs from
installation path instead of using `pkg-config`.

The `TPM2_TSS_PATH` environment variable name is used to specify the path to the installation.
The installation is required to have a specific layout.

```md
Installation folder
├── bin (Optional)
│   ├── tss2-*.dll (Windows)
├── include (Required)
│   ├── tss2
│   │   ├── tss2_*.h
├── lib (Required)
│   ├── tss2-*.lib (Windows)
│   ├── tss2-*.so  (Nix)
│   ├── tss2-*.pdb (Windows)
└── VERSION (Required)
```

*Copyright 2021, 2026 Contributors to the Parsec project.*
