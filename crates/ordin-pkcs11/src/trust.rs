// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! Whether a PKCS#11 module may be loaded. Loading one runs its code, so
//! the file, and every directory on the way to it, must be such that only
//! root and the user this runs as could have put it there.

use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use crate::Error;

/// Whether a file or directory of `owner` with `mode` is out of everyone
/// else's reach: it belongs to root or to `me`, and neither its group nor
/// others may write to it.
pub(crate) fn private(owner: u32, mode: u32, me: u32) -> Result<(), String> {
    if owner != 0 && owner != me {
        return Err(format!(
            "belongs to user {owner}, not to root or the user who runs this"
        ));
    }
    if mode & 0o022 != 0 {
        return Err(format!(
            "may be written by others (mode {:04o})",
            mode & 0o7777
        ));
    }
    Ok(())
}

/// The real path of the module `path`, once it and every directory above
/// it are found to be out of everyone else's reach. The path given must be
/// absolute; links in it are followed, and the file they lead to is what
/// is checked and loaded.
pub(crate) fn trusted(path: &Path, me: u32) -> Result<PathBuf, Error> {
    let fail = |reason: String| Error::Module {
        path: path.display().to_string(),
        reason,
    };
    if !path.is_absolute() {
        return Err(fail("must be an absolute path".into()));
    }
    let real = fs::canonicalize(path).map_err(|e| fail(e.to_string()))?;
    let about = fs::metadata(&real).map_err(|e| fail(e.to_string()))?;
    if !about.is_file() {
        return Err(fail("isn't a regular file".into()));
    }
    private(about.uid(), about.mode(), me)
        .map_err(|why| fail(format!("{} {why}", real.display())))?;
    for dir in real.ancestors().skip(1) {
        let about = fs::metadata(dir).map_err(|e| fail(e.to_string()))?;
        private(about.uid(), about.mode(), me)
            .map_err(|why| fail(format!("its directory {} {why}", dir.display())))?;
    }
    Ok(real)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    fn me() -> u32 {
        rustix::process::geteuid().as_raw()
    }

    #[test]
    fn only_root_or_me_and_nobody_else_writing() {
        assert_eq!(private(0, 0o100_644, 1000), Ok(()));
        assert_eq!(private(1000, 0o100_755, 1000), Ok(()));
        assert_eq!(private(1000, 0o040_700, 1000), Ok(()));
        assert_eq!(
            private(1001, 0o100_644, 1000),
            Err("belongs to user 1001, not to root or the user who runs this".into())
        );
        assert_eq!(
            private(0, 0o100_664, 1000),
            Err("may be written by others (mode 0664)".into())
        );
        assert_eq!(
            private(0, 0o041_777, 1000),
            Err("may be written by others (mode 1777)".into())
        );
        assert_eq!(
            private(1000, 0o100_646, 1000),
            Err("may be written by others (mode 0646)".into())
        );
    }

    #[test]
    fn what_isnt_an_absolute_path_to_a_file_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        for (path, reason) in [
            (
                PathBuf::from("module.so"),
                "must be an absolute path".to_owned(),
            ),
            (dir.path().to_path_buf(), "isn't a regular file".to_owned()),
            (
                dir.path().join("missing.so"),
                "No such file or directory (os error 2)".to_owned(),
            ),
        ] {
            assert_eq!(
                trusted(&path, me()),
                Err(Error::Module {
                    path: path.display().to_string(),
                    reason
                })
            );
        }
    }

    #[test]
    fn a_module_under_tmp_is_refused() {
        let dir = tempfile::tempdir_in("/tmp").unwrap();
        let file = dir.path().join("module.so");
        fs::write(&file, b"").unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let e = trusted(&file, me()).unwrap_err().to_string();
        assert!(
            e.ends_with("its directory /tmp may be written by others (mode 1777)"),
            "{e}"
        );
    }
}
