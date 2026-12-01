// Copyright 2026 Contributors to the Parsec project.
// SPDX-License-Identifier: Apache-2.0

//! Launch stock swtpm with larger Unix-socket queues for macOS tests.

use std::{
    env,
    ffi::OsStr,
    fs, io,
    os::{
        fd::AsRawFd,
        unix::{fs::PermissionsExt, net::UnixListener, process::CommandExt},
    },
    path::PathBuf,
    process::Command,
};

struct Listener {
    socket: UnixListener,
    path: PathBuf,
}

impl Drop for Listener {
    fn drop(&mut self) {
        // Successful exec never runs this: the test owns the socket directory.
        // On preparation/exec failure, remove only sockets we created.
        let _ = fs::remove_file(&self.path);
    }
}

fn prepare_listener(value: &OsStr) -> io::Result<Option<Listener>> {
    let Some(value) = value.to_str() else {
        return Ok(None);
    };
    let (mut kind, mut path, mut mode) = ("", None, "0770");
    for part in value.split(',') {
        let Some((key, value)) = part.split_once('=') else {
            return Ok(None);
        };
        match key {
            "type" => kind = value,
            "path" => path = Some(value),
            "mode" => mode = value,
            // Pass inherited descriptors, ownership options and other modes through.
            _ => return Ok(None),
        }
    }
    let Some(path) = path.filter(|_| kind == "unixio") else {
        return Ok(None);
    };
    let mode = u32::from_str_radix(mode, 8)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
    let listener = Listener {
        socket: UnixListener::bind(path)?,
        path: path.into(),
    };
    fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    let fd = listener.socket.as_raw_fd();
    // Stock swtpm uses listen(fd, 1). Darwin can refuse rapid reconnects
    // while that queue is full instead of waiting for space.
    // SAFETY: fd belongs to the live UnixListener and all arguments are valid.
    if unsafe { libc::listen(fd, 128) } == -1 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fcntl operates on our live descriptor. This single-threaded helper
    // immediately execs swtpm, which must inherit the listener.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    if flags == -1 || unsafe { libc::fcntl(fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) } == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(Some(listener))
}

fn main() -> io::Result<()> {
    let real_swtpm = env::var_os("TSS_ESAPI_SWTPM_REAL")
        .ok_or_else(|| io::Error::other("TSS_ESAPI_SWTPM_REAL is not set"))?;
    let mut args: Vec<_> = env::args_os().skip(1).collect();
    let mut listeners = Vec::new();
    if cfg!(target_os = "macos") && args.first().is_some_and(|arg| arg == "socket") {
        let mut i = 1;
        while i + 1 < args.len() {
            if args[i] == "--server" || args[i] == "--ctrl" {
                if let Some(listener) = prepare_listener(&args[i + 1])? {
                    args[i + 1] = format!("type=unixio,fd={}", listener.socket.as_raw_fd()).into();
                    listeners.push(listener);
                }
                i += 2;
            } else {
                i += 1;
            }
        }
    }
    // Keep the same PID so the shared test helper still controls cleanup.
    Err(Command::new(real_swtpm).args(args).exec())
}
