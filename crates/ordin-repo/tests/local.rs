// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! A repository in a local directory: its lock, its checks, and how it
//! reads, writes, lists and removes files.

#[cfg(test)]
mod local {
    use std::ffi::OsStr;
    use std::fs;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::path::{Path, PathBuf};
    use std::time::{Duration, SystemTime};

    use jiff::{SignedDuration, Timestamp};
    use ordin_repo::{Created, Error, Kind, LocalDir, Output, RepoPath};

    fn dir() -> (tempfile::TempDir, PathBuf) {
        let t = tempfile::tempdir().unwrap();
        let path = t.path().join("repo");
        fs::create_dir(&path).unwrap();
        (t, path)
    }

    fn path(dir: &str, name: &str) -> RepoPath {
        RepoPath::new(dir, name).unwrap()
    }

    fn repo_error(e: Error) -> String {
        match e {
            Error::Repo(why) => why,
            e => panic!("{e}"),
        }
    }

    #[test]
    fn files_are_made_once_replaced_only_when_asked_and_read_back() {
        let (_t, root) = dir();
        let mut out = LocalDir::create(&root).unwrap();
        assert_eq!(out.root(), fs::canonicalize(&root).unwrap());
        let p = path("objects/blake3/ab", "abc");
        assert!(!out.exists(&p).unwrap());
        assert_eq!(out.read(&p, 10).unwrap(), None);
        assert_eq!(out.create(&p, b"one").unwrap(), Created::Written);
        assert_eq!(out.create(&p, b"two").unwrap(), Created::Existed);
        assert!(out.exists(&p).unwrap());
        assert_eq!(out.read(&p, 3).unwrap().as_deref(), Some(&b"one"[..]));
        out.replace(&p, b"three").unwrap();
        assert_eq!(out.read(&p, 5).unwrap().as_deref(), Some(&b"three"[..]));
        // A new file in a directory that isn't there yet.
        out.replace(&path("metadata", "timestamp.json"), b"t")
            .unwrap();
        let on_disk = root.join("objects/blake3/ab/abc");
        assert_eq!(fs::read(&on_disk).unwrap(), b"three");
        assert_eq!(
            fs::metadata(&on_disk).unwrap().permissions().mode() & 0o777,
            0o644
        );
        // Nothing but the files, their directories and the lock.
        let mut names: Vec<String> = fs::read_dir(root.join("objects/blake3/ab"))
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        assert_eq!(names, ["abc"]);
        assert!(root.join(".ordin-repo.lock").is_file());
    }

    #[test]
    fn reading_refuses_what_isnt_a_small_regular_file() {
        let (_t, root) = dir();
        let mut out = LocalDir::create(&root).unwrap();
        out.create(&path("metadata", "big"), b"12345").unwrap();
        let e = out.read(&path("metadata", "big"), 4).unwrap_err();
        assert_eq!(e.to_string(), "metadata/big: is larger than 4 bytes");
        fs::create_dir(root.join("metadata/sub")).unwrap();
        let e = out.read(&path("metadata", "sub"), 4).unwrap_err();
        assert_eq!(e.to_string(), "metadata/sub: isn't a regular file");
        symlink(root.join("metadata/big"), root.join("metadata/link")).unwrap();
        let e = out.read(&path("metadata", "link"), 10).unwrap_err();
        assert_eq!(e.to_string(), "metadata/link: is a symbolic link");
        // A link is there, though not followed.
        assert!(out.exists(&path("metadata", "link")).unwrap());
    }

    #[test]
    fn a_symbolic_link_is_never_followed_below_the_repository() {
        let (t, root) = dir();
        let elsewhere = t.path().join("elsewhere");
        fs::create_dir(&elsewhere).unwrap();
        fs::write(elsewhere.join("x"), b"outside").unwrap();
        symlink(&elsewhere, root.join("metadata")).unwrap();
        fs::create_dir(root.join("objects")).unwrap();
        fs::write(root.join("objects/blake3"), b"a file").unwrap();
        // Opening sweeps `metadata/` and `objects/blake3/`.
        let e = LocalDir::open(&root).unwrap_err();
        assert_eq!(e.to_string(), "metadata: isn't a directory");
        fs::remove_file(root.join("metadata")).unwrap();
        let e = LocalDir::open(&root).unwrap_err();
        assert_eq!(e.to_string(), "objects/blake3: isn't a directory");
        fs::remove_file(root.join("objects/blake3")).unwrap();
        let mut out = LocalDir::open(&root).unwrap();
        symlink(&elsewhere, root.join("metadata")).unwrap();
        for e in [
            out.create(&path("metadata", "x"), b"in").unwrap_err(),
            out.read(&path("metadata", "x"), 10).unwrap_err(),
            out.exists(&path("metadata", "x")).unwrap_err(),
            out.replace(&path("metadata", "x"), b"in").unwrap_err(),
        ] {
            assert_eq!(e.to_string(), "metadata: isn't a directory");
        }
        assert_eq!(fs::read(elsewhere.join("x")).unwrap(), b"outside");
    }

    #[test]
    fn opening_removes_only_temporary_files() {
        let (_t, root) = dir();
        drop(LocalDir::create(&root).unwrap());
        let temps = [
            ".tmp-root",
            "metadata/.tmp-a",
            "snapshots/.tmp-b",
            "objects/blake3/ab/.tmp-c",
            "chunks/blake3/ab/cd/.tmp-d",
        ];
        let kept = [
            "metadata/1.root.json",
            "snapshots/x.index.json",
            "objects/blake3/ab/abcd",
            "chunks/blake3/ab/cd/abcd",
            ".tmp-dir/.tmp-inside",
        ];
        for f in temps.iter().chain(&kept) {
            let p = root.join(f);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(&p, f).unwrap();
        }
        drop(LocalDir::open(&root).unwrap());
        for f in temps {
            assert!(!root.join(f).exists(), "{f}");
        }
        for f in kept {
            assert_eq!(fs::read(root.join(f)).unwrap(), f.as_bytes(), "{f}");
        }
    }

    #[test]
    fn only_one_publisher_holds_a_repository() {
        let (_t, root) = dir();
        let held = LocalDir::create(&root).unwrap();
        for e in [
            LocalDir::open(&root).unwrap_err(),
            LocalDir::create(&root).unwrap_err(),
        ] {
            assert_eq!(
                repo_error(e),
                format!(
                    "{}: another publish holds the repository's lock",
                    root.display()
                )
            );
        }
        drop(held);
        drop(LocalDir::open(&root).unwrap());
    }

    #[test]
    fn a_repository_is_made_only_in_an_empty_directory() {
        let (_t, root) = dir();
        fs::write(root.join("stray"), b"").unwrap();
        assert_eq!(
            repo_error(LocalDir::create(&root).unwrap_err()),
            format!(
                "{}: isn't empty (it holds stray); a repository is made in an empty directory",
                root.display()
            )
        );
    }

    #[test]
    fn the_directory_must_be_a_safe_one() {
        let (t, root) = dir();
        let link = t.path().join("link");
        symlink(&root, &link).unwrap();
        let file = t.path().join("file");
        fs::write(&file, b"").unwrap();
        for p in [&link, &file] {
            assert_eq!(
                repo_error(LocalDir::open(p).unwrap_err()),
                format!(
                    "{}: isn't a directory (a symbolic link isn't followed)",
                    p.display()
                )
            );
        }
        let missing = t.path().join("missing");
        assert!(matches!(
            LocalDir::open(&missing).unwrap_err(),
            Error::Io { .. }
        ));
        for mode in [0o775, 0o757] {
            fs::set_permissions(&root, fs::Permissions::from_mode(mode)).unwrap();
            assert_eq!(
                repo_error(LocalDir::open(&root).unwrap_err()),
                format!(
                    "{}: can be written by its group or others (mode {mode:o}), so it can't be published from safely",
                    root.display()
                )
            );
        }
        fs::set_permissions(&root, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(LocalDir::open(Path::new(&root)).is_ok());
    }

    #[test]
    fn a_directory_root_owns_passes_the_owner_check() {
        // `/proc` belongs to root and nobody can make a file in it, so
        // opening it gets past the checks and fails at the lock, writing
        // nothing. Root is skipped all the same: it would be refused for
        // no reason this test is about.
        if rustix::process::geteuid().is_root() {
            eprintln!("skipped: only a user other than root shows the difference");
            return;
        }
        let proc = fs::metadata("/proc").unwrap();
        assert_eq!(std::os::unix::fs::MetadataExt::uid(&proc), 0);
        match LocalDir::open(Path::new("/proc")).unwrap_err() {
            Error::Io { path, .. } => assert_eq!(path, "/proc/.ordin-repo.lock"),
            e => panic!("{e}"),
        }
    }

    #[test]
    fn errors_name_the_file() {
        let (_t, root) = dir();
        let mut out = LocalDir::create(&root).unwrap();
        // Missing in a directory that is there.
        out.create(&path("metadata", "a"), b"").unwrap();
        assert_eq!(out.read(&path("metadata", "b"), 1).unwrap(), None);
        // A name longer than a file system allows.
        let long = path("metadata", &"n".repeat(300));
        let too_long = format!(
            "metadata/{}: File name too long (os error 36)",
            "n".repeat(300)
        );
        assert_eq!(out.read(&long, 1).unwrap_err().to_string(), too_long);
        assert_eq!(out.exists(&long).unwrap_err().to_string(), too_long);
        assert_eq!(out.create(&long, b"x").unwrap_err().to_string(), too_long);
        assert_eq!(out.replace(&long, b"x").unwrap_err().to_string(), too_long);
        // The temporary file is gone.
        let names: Vec<_> = fs::read_dir(root.join("metadata")).unwrap().collect();
        assert_eq!(names.len(), 1);
    }

    #[test]
    fn a_directory_that_cant_be_entered_or_written_is_an_error() {
        if rustix::process::geteuid().is_root() {
            eprintln!("skipped: root ignores directory permissions");
            return;
        }
        let (_t, root) = dir();
        let mut out = LocalDir::create(&root).unwrap();
        out.create(&path("objects/blake3/ab", "x"), b"").unwrap();
        let blake3 = root.join("objects/blake3");
        fs::set_permissions(&blake3, fs::Permissions::from_mode(0o555)).unwrap();
        let e = out
            .create(&path("objects/blake3/cd", "y"), b"")
            .unwrap_err();
        assert_eq!(
            e.to_string(),
            "objects/blake3/cd: Permission denied (os error 13)"
        );
        fs::set_permissions(&blake3, fs::Permissions::from_mode(0o000)).unwrap();
        let e = out.read(&path("objects/blake3/ab", "x"), 1).unwrap_err();
        assert_eq!(
            e.to_string(),
            "objects/blake3: Permission denied (os error 13)"
        );
        fs::set_permissions(&blake3, fs::Permissions::from_mode(0o755)).unwrap();
    }

    fn io_error(e: Error) -> (String, String) {
        match e {
            Error::Io { path, why } => (path, why),
            e => panic!("{e}"),
        }
    }

    #[test]
    fn a_directory_is_listed_by_name_and_a_file_removed() {
        let (_t, root) = dir();
        let mut out = LocalDir::create(&root).unwrap();
        // A directory that isn't there holds nothing.
        assert_eq!(out.list("objects/blake3").unwrap(), []);
        let started = Timestamp::now()
            .checked_sub(SignedDuration::from_secs(2))
            .unwrap();
        let ab = "objects/blake3/ab";
        out.create(&path(ab, "b"), b"two").unwrap();
        out.create(&path(ab, "a"), b"one!").unwrap();
        let on_disk = root.join(ab);
        fs::create_dir(on_disk.join("d")).unwrap();
        symlink("a", on_disk.join("c")).unwrap();
        // A name that isn't UTF-8 is left out.
        fs::write(on_disk.join(OsStr::from_bytes(b"e\xff")), b"x").unwrap();
        let listed = out.list(ab).unwrap();
        let ended = Timestamp::now()
            .checked_add(SignedDuration::from_secs(2))
            .unwrap();
        let seen: Vec<(&str, Kind)> = listed.iter().map(|l| (l.name.as_str(), l.kind)).collect();
        assert_eq!(
            seen,
            [
                ("a", Kind::File),
                ("b", Kind::File),
                ("c", Kind::Other),
                ("d", Kind::Dir)
            ]
        );
        assert_eq!((listed[0].size, listed[1].size), (4, 3));
        for l in &listed {
            assert!(l.modified > started && l.modified < ended, "{l:?}");
        }
        assert_eq!(
            out.list("objects/blake3").unwrap()[0].name,
            "ab",
            "a directory's own directory"
        );

        // A time the clock can't give never seems old.
        let far = SystemTime::UNIX_EPOCH + Duration::from_secs(400_000_000_000);
        fs::File::options()
            .write(true)
            .open(on_disk.join("b"))
            .unwrap()
            .set_modified(far)
            .unwrap();
        let stored = fs::metadata(on_disk.join("b")).unwrap().modified().unwrap();
        let expected = Timestamp::try_from(stored).unwrap_or(Timestamp::MAX);
        assert_eq!(out.list(ab).unwrap()[1].modified, expected);

        // A name the repository can't have, or that isn't a directory.
        for bad in ["", "../x", "objects/.hidden", "objects//ab", "/objects"] {
            assert_eq!(
                repo_error(out.list(bad).unwrap_err()),
                format!("{bad} can't name a directory in a repository")
            );
        }
        assert_eq!(
            io_error(out.list("objects/blake3/ab/a").unwrap_err()),
            (
                "objects/blake3/ab/a".to_owned(),
                "isn't a directory".to_owned()
            )
        );

        out.remove(&path(ab, "a")).unwrap();
        assert!(!on_disk.join("a").exists());
        // The link is removed, not what it points at.
        out.remove(&path(ab, "c")).unwrap();
        assert!(on_disk.join("b").exists());
        let (p, _) = io_error(out.remove(&path(ab, "a")).unwrap_err());
        assert_eq!(p, "objects/blake3/ab/a");
        let (p, _) = io_error(out.remove(&path(ab, "d")).unwrap_err());
        assert_eq!(p, "objects/blake3/ab/d");
        assert!(on_disk.join("d").is_dir());
        assert_eq!(
            io_error(out.remove(&path("objects/blake3/cd", "a")).unwrap_err()),
            ("objects/blake3/cd/a".to_owned(), "isn't there".to_owned())
        );
    }

    #[test]
    fn inspecting_takes_the_lock_and_leaves_temporary_files() {
        let (_t, root) = dir();
        drop(LocalDir::create(&root).unwrap());
        let temp = root.join("objects/blake3/ab/.tmp-c");
        fs::create_dir_all(temp.parent().unwrap()).unwrap();
        fs::write(&temp, b"half").unwrap();
        let held = LocalDir::inspect(&root).unwrap();
        assert!(temp.exists());
        assert_eq!(
            repo_error(LocalDir::open(&root).unwrap_err()),
            format!(
                "{}: another publish holds the repository's lock",
                root.display()
            )
        );
        drop(held);
        drop(LocalDir::open(&root).unwrap());
        assert!(!temp.exists());
    }
}
