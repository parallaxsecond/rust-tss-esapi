// Copyright 2026 Contributors to the Parsec project.
// SPDX-License-Identifier: Apache-2.0

#[cfg(all(feature = "bundled", target_os = "macos"))]
use std::{
    env, fs,
    path::{Path, PathBuf},
    process::Command,
};

#[cfg(all(feature = "bundled", target_os = "macos"))]
pub(super) fn compile(source: &Path) -> PathBuf {
    let source = prepare_source(source);

    autotools::Config::new(&source)
        .reconf("-fiv")
        // Source preparation refreshes the build-owned copy.
        .fast_build(false)
        .enable("nodl", Some("yes"))
        .enable("esys", None)
        .disable("fapi", None)
        .disable("fapi-async-tests", None)
        .disable("integration", None)
        .disable("weakcrypto", None)
        .disable("policy", None)
        .disable("tcti-cmd", None)
        .disable("tcti-spidev", None)
        .disable("tcti-spi-ltt2go", None)
        .disable("tcti-spi-ftdi", None)
        .disable("tcti-i2c-ftdi", None)
        .disable("tcti-i2c-helper", None)
        .build()
}

#[cfg(all(feature = "bundled", target_os = "macos"))]
fn prepare_source(source: &Path) -> PathBuf {
    let source = source
        .canonicalize()
        .expect("Cannot resolve tpm2-tss source");
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("Missing OUT_DIR"))
        .canonicalize()
        .expect("Cannot resolve OUT_DIR");
    let prepared = out.join("tpm2-tss-macos");

    // Never remove the input or recursively copy our output into itself.
    assert!(
        !prepared.starts_with(&source) && !source.starts_with(&prepared),
        "tpm2-tss source overlaps its prepared build directory"
    );

    if prepared.exists() {
        fs::remove_dir_all(&prepared).expect("Cannot remove previous prepared source");
    }
    fs::create_dir_all(&prepared).expect("Cannot create prepared source directory");

    // Dereference symlinks so patching cannot write through to the input.
    run(Command::new("cp")
        .arg("-RL")
        .arg(source.join("."))
        .arg(&prepared));

    // Generate VERSION before introducing our dependency changes.
    run(Command::new("./bootstrap").current_dir(&prepared));

    // Share Darwin detection with dynamic builds; only bundled builds need NO_DL guards.
    for name in ["tpm2-tss-darwin.patch", "tpm2-tss-nodl.patch"] {
        apply_patch(&prepared, name);
    }

    prepared
}

#[cfg(all(feature = "bundled", target_os = "macos"))]
fn apply_patch(source: &Path, name: &str) {
    let patch = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("patches")
        .join(name);

    // Check each patch independently: supplied sources may already contain either fix.
    let check = Command::new("patch")
        .args(["--batch", "--force", "--dry-run", "-R", "-p1", "-i"])
        .arg(&patch)
        .current_dir(source)
        .output()
        .expect("Cannot check tpm2-tss macOS patch");

    if !check.status.success() {
        run(Command::new("patch")
            .args(["--batch", "--forward", "-p1", "-i"])
            .arg(&patch)
            .current_dir(source));
    }
}

#[cfg(all(feature = "bundled", target_os = "macos"))]
fn run(command: &mut Command) {
    let output = command
        .output()
        .unwrap_or_else(|error| panic!("Cannot execute {command:?}: {error}"));

    assert!(
        output.status.success(),
        "{command:?} failed:\n{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
}

#[cfg(feature = "generate-bindings")]
pub(super) fn version_comment(installed_version: &str) -> Option<String> {
    let version = installed_version.trim();
    if version.is_empty()
        || !version
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b".-+_".contains(&c))
    {
        return None;
    }
    Some(format!("/* TPM2_TSS_VERSION=\"{version}\" */"))
}
