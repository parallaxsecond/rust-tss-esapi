// Copyright 2026 Contributors to the Parsec project.
// SPDX-License-Identifier: Apache-2.0

//! Generate macOS bindings from tpm2-tss headers and a macOS SDK without
//! compiling the dependencies. Either target can be generated on Apple Silicon
//! or Intel using the same bindgen settings as the build script on macOS.
//!
//! Usage: bindgen-macos <tpm2-tss>/include/tss2 <macOS SDK> <target triple> <out.rs>
use std::env::args;

fn main() {
    let a: Vec<String> = args().collect();
    assert_eq!(
        a.len(),
        5,
        "Usage: bindgen-macos <tpm2-tss>/include/tss2 <macOS SDK> <target triple> <out.rs>"
    );
    let (tss2, sdk, target, out) = (&a[1], &a[2], &a[3], &a[4]);
    assert!(
        matches!(
            target.as_str(),
            "aarch64-apple-darwin" | "x86_64-apple-darwin"
        ),
        "Expected aarch64-apple-darwin or x86_64-apple-darwin"
    );
    let mut b = bindgen::Builder::default()
        .size_t_is_usize(false)
        .rust_target(bindgen::RustTarget::stable(88, 0).unwrap())
        .clang_arg(format!("--target={target}"))
        .clang_arg("-isysroot")
        .clang_arg(sdk)
        .clang_arg(format!("-I{tss2}"))
        .formatter(bindgen::Formatter::Rustfmt)
        .generate_comments(false)
        .blocklist_type("max_align_t")
        .derive_default(true)
        .allowlist_file(r".*/tss2/tss2_[^/]+\.h");
    if let Some(comment) = version_comment(std::path::Path::new(tss2)) {
        b = b.raw_line(comment);
    }
    for h in ["tss2_esys.h", "tss2_tctildr.h", "tss2_mu.h"] {
        b = b.header(format!("{tss2}/{h}"));
    }
    b.generate()
        .expect("generate")
        .write_to_file(out)
        .expect("write");
}

fn version_comment(headers: &std::path::Path) -> Option<String> {
    let version = std::fs::read_to_string(headers.join("../../VERSION")).ok()?;
    let version = version.trim();
    if version.is_empty()
        || !version
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b".-+_".contains(&c))
    {
        return None;
    }
    Some(format!("/* TPM2_TSS_VERSION=\"{version}\" */"))
}
