// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! Which modules are loaded: only from a path only root and this user
//! could have put there.

#[cfg(test)]
mod loading {
    use std::fs;
    use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
    use std::path::Path;

    use ordin_pkcs11::{Error, Module};

    fn me() -> u32 {
        rustix::process::geteuid().as_raw()
    }

    /// A directory that only this user can write, under the build's own
    /// target directory, not under `/tmp`, which anyone may write to.
    fn mine() -> tempfile::TempDir {
        let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        // Every directory above it must be out of others' reach too, or no
        // module under it could be loaded; say so rather than pass by luck.
        for d in dir.path().ancestors().skip(1) {
            let m = fs::metadata(d).unwrap();
            assert!(
                (m.uid() == 0 || m.uid() == me()) && m.mode() & 0o022 == 0,
                "{} must be out of others' reach for these tests; cargo-mutants \
                 copies the tree into $TMPDIR, so point TMPDIR at a directory \
                 only you can write",
                d.display()
            );
        }
        dir
    }

    fn reason(path: &Path) -> String {
        match Module::load(path) {
            Err(Error::Module { path: p, reason }) => {
                assert_eq!(p, path.display().to_string());
                reason
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_module_kept_safely_is_loaded_through_its_links() {
        let dir = mine();
        let file = dir.path().join("module.so");
        fs::write(&file, b"not a library").unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
        let link = dir.path().join("link.so");
        symlink("module.so", &link).unwrap();
        // It passes the checks, so what fails is loading it.
        for path in [&file, &link] {
            let why = reason(path);
            assert!(why.contains("module.so"), "{why}");
            assert!(!why.contains("others"), "{why}");
            assert!(!why.contains("belongs"), "{why}");
        }
    }

    #[test]
    fn a_module_others_may_write_is_refused_where_its_link_leads() {
        let dir = mine();
        let file = dir.path().join("module.so");
        fs::write(&file, b"").unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o666)).unwrap();
        let link = dir.path().join("link.so");
        symlink("module.so", &link).unwrap();
        let real = fs::canonicalize(&file).unwrap();
        assert_eq!(
            reason(&link),
            format!("{} may be written by others (mode 0666)", real.display())
        );
    }

    #[test]
    fn a_directory_others_may_write_is_refused() {
        let dir = mine();
        let sub = dir.path().join("open");
        fs::create_dir(&sub).unwrap();
        let file = sub.join("module.so");
        fs::write(&file, b"").unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
        fs::set_permissions(&sub, fs::Permissions::from_mode(0o777)).unwrap();
        let real = fs::canonicalize(&sub).unwrap();
        assert_eq!(
            reason(&file),
            format!(
                "its directory {} may be written by others (mode 0777)",
                real.display()
            )
        );
    }
}
