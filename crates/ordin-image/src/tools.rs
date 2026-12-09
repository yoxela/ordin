// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! The programs an image is made with: `mkfs.fat` (dosfstools), `mke2fs`
//! (e2fsprogs) and `losetup` (util-linux).
//!
//! Each is looked for only in the system's own directories ([`DIRS`]),
//! never on `PATH`, and taken only if nobody but root or this user could
//! have changed it or any directory above it. Each runs with an empty
//! environment, so in the C locale and with no configuration from it, no
//! standard input, and its output captured.

use std::ffi::OsStr;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use crate::Error;

/// Where the programs are looked for, in order.
pub const DIRS: [&str; 4] = ["/usr/sbin", "/usr/bin", "/sbin", "/bin"];

/// Where the kernel shows block devices.
pub(crate) const SYS_BLOCK: &str = "/sys/block";

/// How long a detach waits for the kernel to let the loop device go.
pub(crate) const RELEASE_WAIT: Duration = Duration::from_secs(5);

/// The most of a failed program's standard error an error repeats.
const MAX_STDERR: usize = 2048;

/// A program, found and checked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tool {
    /// Its name.
    pub name: &'static str,
    /// Where it is, every symbolic link resolved.
    pub path: PathBuf,
}

/// The programs an image needs.
#[derive(Clone, Debug)]
pub struct Tools {
    /// `mkfs.fat`, for the EFI system partition.
    pub mkfs_fat: Tool,
    /// `mke2fs`, for the root file system.
    pub mke2fs: Tool,
    /// `losetup`, to attach the root partition to a loop device.
    pub losetup: Tool,
    /// Where the kernel shows block devices, [`SYS_BLOCK`]: a detach waits
    /// there for the loop device to be let go,
    pub(crate) sys_block: PathBuf,
    /// for up to this long, [`RELEASE_WAIT`].
    pub(crate) release_wait: Duration,
}

impl Tools {
    /// Finds every program in `dirs`.
    ///
    /// # Errors
    ///
    /// A program isn't there, or isn't one to trust.
    pub fn find(dirs: &[&Path]) -> Result<Self, Error> {
        Ok(Self {
            mkfs_fat: find("mkfs.fat", "dosfstools", dirs)?,
            mke2fs: find("mke2fs", "e2fsprogs", dirs)?,
            losetup: find("losetup", "util-linux", dirs)?,
            sys_block: PathBuf::from(SYS_BLOCK),
            release_wait: RELEASE_WAIT,
        })
    }
}

/// Whether a file or directory with these owner and mode bits could be
/// changed only by root or by `me`. A directory anyone may write to is
/// trusted if it is root's and sticky, as `/tmp` is: nobody can replace
/// what is in it but its owner.
fn trusted(uid: u32, mode: u32, dir: bool, me: u32) -> bool {
    let owner = uid == 0 || uid == me;
    let sticky_root = dir && uid == 0 && mode & 0o1000 != 0;
    owner && (mode & 0o022 == 0 || sticky_root)
}

/// Checks the program at `path`, every symbolic link resolved: an
/// executable file in directories none but root or this user could
/// change.
fn check(path: &Path) -> Result<(), String> {
    let me = rustix::process::geteuid().as_raw();
    let meta = fs::metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if !meta.is_file() || meta.mode() & 0o111 == 0 {
        return Err(format!("{} isn't an executable file", path.display()));
    }
    if !trusted(meta.uid(), meta.mode(), false, me) {
        return Err(format!(
            "{} could be changed by others (user {}, mode {:o})",
            path.display(),
            meta.uid(),
            meta.mode() & 0o7777
        ));
    }
    for dir in path.ancestors().skip(1) {
        let meta = fs::metadata(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        if !trusted(meta.uid(), meta.mode(), true, me) {
            return Err(format!(
                "{} could be changed by others (user {}, mode {:o})",
                dir.display(),
                meta.uid(),
                meta.mode() & 0o7777
            ));
        }
    }
    Ok(())
}

/// Finds the program `name`, from the package `package`, in the first of
/// `dirs` that has it.
///
/// # Errors
///
/// It is in none of them, or the first one found isn't to be trusted.
pub fn find(name: &'static str, package: &str, dirs: &[&Path]) -> Result<Tool, Error> {
    let tool = |why: String| Error::Tool { tool: name, why };
    for dir in dirs {
        let candidate = dir.join(name);
        let path = match fs::canonicalize(&candidate) {
            Ok(path) => path,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(tool(format!("{}: {e}", candidate.display()))),
        };
        check(&path).map_err(|why| tool(format!("isn't to be trusted: {why}")))?;
        return Ok(Tool { name, path });
    }
    let shown: Vec<String> = dirs.iter().map(|d| d.display().to_string()).collect();
    Err(tool(format!(
        "isn't in {}: install {package}",
        shown.join(", ")
    )))
}

impl Tool {
    /// Runs it with `args`, and returns what it printed.
    ///
    /// # Errors
    ///
    /// It can't be started, or fails: the error has its exit status and
    /// the end of its standard error.
    pub fn run<S: AsRef<OsStr>>(&self, args: &[S]) -> Result<String, Error> {
        let out = Command::new(&self.path)
            .args(args)
            .env_clear()
            .stdin(Stdio::null())
            .output()
            .map_err(|e| Error::Tool {
                tool: self.name,
                why: format!("couldn't be run: {e}"),
            })?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            let stderr = stderr.trim();
            let start = stderr
                .char_indices()
                .map(|(i, _)| i)
                .find(|i| stderr.len() - i <= MAX_STDERR)
                .unwrap_or(stderr.len());
            return Err(Error::Tool {
                tool: self.name,
                why: format!("failed ({}): {}", out.status, &stderr[start..]),
            });
        }
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    }
}

#[cfg(test)]
mod tests;
