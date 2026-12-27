// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

use std::fs;
use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use super::*;

const PIN: &str = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn me() -> u32 {
    rustix::process::geteuid().as_raw()
}

fn pin() -> Digest {
    PIN.parse().unwrap()
}

fn mode(path: &Path) -> u32 {
    fs::metadata(path).unwrap().permissions().mode() & 0o7777
}

fn versions(root: u64, targets: u64, snapshot: u64, timestamp: u64) -> Versions {
    Versions {
        root,
        targets,
        snapshot,
        timestamp,
    }
}

/// A root with a store, and its states.
fn store() -> (tempfile::TempDir, Trusted) {
    let t = tempfile::tempdir().unwrap();
    fs::set_permissions(t.path(), fs::Permissions::from_mode(0o755)).unwrap();
    fs::create_dir_all(t.path().join("var/lib/ordin")).unwrap();
    let root = Dir::root(t.path(), me()).unwrap();
    let trusted = Trusted::open(&root, me()).unwrap();
    (t, trusted)
}

/// A file holding `text`, read to its end, as a helper leaves a memfd.
fn holding(text: &str) -> File {
    let mut f = tempfile::tempfile().unwrap();
    f.write_all(text.as_bytes()).unwrap();
    f
}

fn state(files: &[(&str, &str)]) -> Vec<(String, File)> {
    files
        .iter()
        .map(|(n, t)| ((*n).to_owned(), holding(t)))
        .collect()
}

/// The names and contents of a kept state.
fn contents(state: State) -> (Vec<(String, String)>, Versions) {
    let files = state
        .files
        .into_iter()
        .map(|(n, mut f)| {
            let mut text = String::new();
            f.read_to_string(&mut text).unwrap();
            (n, text)
        })
        .collect();
    (files, state.versions)
}

/// Writes `bytes` at `path`, as the daemon would, kept from everyone else.
fn put(path: &Path, bytes: &[u8]) {
    fs::write(path, bytes).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
}

fn dir_of(t: &tempfile::TempDir) -> PathBuf {
    t.path()
        .join("var/lib/ordin/repos")
        .join(format!("sha256-{}", &PIN[7..]))
}

#[test]
fn the_states_are_kept_from_everyone_else_beside_the_store() {
    let (t, _) = store();
    let repos = t.path().join("var/lib/ordin/repos");
    assert_eq!(mode(&repos), 0o700);
    // Opened again, it is the same.
    let root = Dir::root(t.path(), me()).unwrap();
    Trusted::open(&root, me()).unwrap();
    fs::set_permissions(&repos, fs::Permissions::from_mode(0o750)).unwrap();
    let e = Trusted::open(&root, me()).unwrap_err();
    assert!(matches!(e, InputError::Unsafe { .. }), "{e:?}");
    // The states can't be made in a store no one may write. Root may
    // write there all the same.
    let t = tempfile::tempdir().unwrap();
    fs::create_dir_all(t.path().join("var/lib/ordin")).unwrap();
    fs::set_permissions(t.path(), fs::Permissions::from_mode(0o755)).unwrap();
    let store = t.path().join("var/lib/ordin");
    fs::set_permissions(&store, fs::Permissions::from_mode(0o555)).unwrap();
    let root = Dir::root(t.path(), me()).unwrap();
    let opened = Trusted::open(&root, me());
    fs::set_permissions(&store, fs::Permissions::from_mode(0o755)).unwrap();
    if me() != 0 {
        let e = opened.unwrap_err();
        assert!(e.to_string().contains("repos: making it: "), "{e}");
    }
    // There is no store.
    let t = tempfile::tempdir().unwrap();
    let root = Dir::root(t.path(), me()).unwrap();
    let e = Trusted::open(&root, me()).unwrap_err();
    assert_eq!(
        e.to_string(),
        format!("{} is missing", t.path().join("var").display())
    );
}

#[test]
fn a_state_is_kept_whole_with_its_record_and_read_back() {
    let (t, trusted) = store();
    assert!(trusted.load(&pin()).unwrap().is_none());
    let first = state(&[
        ("pin", "p\n"),
        ("root.json", "{}"),
        ("timestamp.json", "{\"t\":1}"),
    ]);
    trusted
        .replace(&pin(), &first, &versions(1, 2, 3, 4))
        .unwrap();
    let (files, kept) = contents(trusted.load(&pin()).unwrap().unwrap());
    assert_eq!(
        files,
        [
            ("pin".to_owned(), "p\n".to_owned()),
            ("root.json".to_owned(), "{}".to_owned()),
            ("timestamp.json".to_owned(), "{\"t\":1}".to_owned()),
        ]
    );
    assert_eq!(kept, versions(1, 2, 3, 4));
    let dir = dir_of(&t);
    assert_eq!(mode(&dir), 0o700);
    for name in ["pin", "root.json", "timestamp.json", "versions"] {
        assert_eq!(mode(&dir.join(name)), 0o600, "{name}");
    }
    assert_eq!(
        fs::read_to_string(dir.join("versions")).unwrap(),
        "{\"root\":1,\"targets\":2,\"snapshot\":3,\"timestamp\":4}\n"
    );
    // The next state takes its place whole: a file it lacks is gone.
    let second = state(&[("pin", "p\n"), ("root.json", "{\"v\":2}")]);
    trusted
        .replace(&pin(), &second, &versions(1, 2, 3, 5))
        .unwrap();
    let (files, kept) = contents(trusted.load(&pin()).unwrap().unwrap());
    assert_eq!(
        files,
        [
            ("pin".to_owned(), "p\n".to_owned()),
            ("root.json".to_owned(), "{\"v\":2}".to_owned()),
        ]
    );
    assert_eq!(kept, versions(1, 2, 3, 5));
    let left: Vec<String> = fs::read_dir(dir.parent().unwrap())
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    assert_eq!(left, [format!("sha256-{}", &PIN[7..])]);
}

#[test]
fn no_role_goes_back_and_a_refused_state_changes_nothing() {
    let (_t, trusted) = store();
    let files = state(&[("root.json", "{}")]);
    trusted
        .replace(&pin(), &files, &versions(2, 2, 2, 2))
        .unwrap();
    for (lower, role) in [
        (versions(1, 2, 2, 2), "root"),
        (versions(2, 1, 2, 2), "targets"),
        (versions(2, 2, 1, 2), "snapshot"),
        (versions(2, 2, 2, 1), "timestamp"),
    ] {
        let other = state(&[("root.json", "{\"old\":1}")]);
        let e = trusted.replace(&pin(), &other, &lower).unwrap_err();
        let ReplaceError::RolledBack(back) = &e else {
            panic!("{e:?}");
        };
        assert_eq!(
            *back,
            RolledBack {
                role,
                kept: 2,
                found: 1
            }
        );
        assert_eq!(
            e.to_string(),
            format!(
                "the repository's {role} metadata went back from version 2 to 1; \
                 a host never goes back to metadata it has gone past"
            )
        );
        let (files, kept) = contents(trusted.load(&pin()).unwrap().unwrap());
        assert_eq!(files, [("root.json".to_owned(), "{}".to_owned())]);
        assert_eq!(kept, versions(2, 2, 2, 2));
    }
    // The same versions, or later ones, are kept.
    let same = state(&[("root.json", "{\"same\":1}")]);
    trusted
        .replace(&pin(), &same, &versions(2, 2, 2, 2))
        .unwrap();
    trusted
        .replace(&pin(), &same, &versions(3, 2, 9, 2))
        .unwrap();
    assert_eq!(
        trusted.load(&pin()).unwrap().unwrap().versions,
        versions(3, 2, 9, 2)
    );
}

#[test]
fn only_the_trusted_states_names_are_kept() {
    let (t, trusted) = store();
    trusted
        .replace(
            &pin(),
            &state(&[("root.json", "{}")]),
            &versions(1, 1, 1, 1),
        )
        .unwrap();
    for bad in [
        state(&[("versions", "{}")]),
        state(&[("../root.json", "{}")]),
        state(&[("root.json", "{}"), ("root.json", "{}")]),
        state(&[("a b.json", "{}")]),
    ] {
        let e = trusted
            .replace(&pin(), &bad, &versions(1, 1, 1, 1))
            .unwrap_err();
        assert!(
            e.to_string()
                .ends_with(": isn't the name of a file of the trusted state, or is given twice"),
            "{e}"
        );
        let (files, _) = contents(trusted.load(&pin()).unwrap().unwrap());
        assert_eq!(files, [("root.json".to_owned(), "{}".to_owned())]);
    }
    let many: Vec<(String, File)> = (0..=MAX_STATE_FILES)
        .map(|i| (format!("{i}.json"), holding("{}")))
        .collect();
    let e = trusted
        .replace(&pin(), &many, &versions(1, 1, 1, 1))
        .unwrap_err();
    assert!(
        e.to_string()
            .contains("a state of more than 8 files was given"),
        "{e}"
    );
    // What a refusal left beside the state is removed by the next.
    let next = PathBuf::from(format!("{}.new", dir_of(&t).display()));
    assert!(next.exists());
    trusted
        .replace(
            &pin(),
            &state(&[("root.json", "{\"v\":2}")]),
            &versions(1, 1, 1, 1),
        )
        .unwrap();
    assert!(!next.exists());
}

#[test]
fn a_file_too_large_is_refused() {
    let (_t, trusted) = store();
    let f = tempfile::tempfile().unwrap();
    f.set_len(MAX_STATE_FILE + 1).unwrap();
    let e = trusted
        .replace(
            &pin(),
            &[("root.json".to_owned(), f)],
            &versions(1, 1, 1, 1),
        )
        .unwrap_err();
    assert!(
        e.to_string()
            .ends_with(&format!("would hold more than {MAX_STATE_FILE} bytes")),
        "{e}"
    );
    assert!(trusted.load(&pin()).unwrap().is_none());
}

#[test]
fn a_damaged_state_is_refused_not_mended() {
    let (t, trusted) = store();
    trusted
        .replace(
            &pin(),
            &state(&[("root.json", "{}")]),
            &versions(1, 1, 1, 1),
        )
        .unwrap();
    let dir = dir_of(&t);
    let refused = |trusted: &Trusted| {
        let e = trusted.load(&pin()).unwrap_err().to_string();
        assert!(
            e.ends_with(
                "the trusted state is damaged, and is refused rather than mended, since \
                 metadata lost from it could let a rollback through; to trust the pinned \
                 root again from the start, remove its directory"
            ),
            "{e}"
        );
        e
    };
    // A file it never holds.
    put(&dir.join("other"), b"");
    assert!(refused(&trusted).contains("other: isn't a file of the trusted state"));
    fs::remove_file(dir.join("other")).unwrap();
    // Its record, garbled.
    put(&dir.join("versions"), b"{\"root\":1}");
    assert!(refused(&trusted).contains("versions: isn't a record of role versions: "));
    // Its record, lost; a replacement is refused too, rather than taken
    // without the record.
    fs::remove_file(dir.join("versions")).unwrap();
    assert!(refused(&trusted).contains("versions: is missing"));
    assert!(matches!(
        trusted.replace(&pin(), &state(&[]), &versions(1, 1, 1, 1)),
        Err(ReplaceError::Input(InputError::Invalid { .. }))
    ));
    put(
        &dir.join("versions"),
        b"{\"root\":1,\"targets\":1,\"snapshot\":1,\"timestamp\":1}",
    );
    // More files than a state holds.
    for i in 0..MAX_STATE_FILES {
        put(&dir.join(format!("{i}.json")), b"{}");
    }
    assert!(refused(&trusted).contains("holds more than 8 files"));
    for i in 0..MAX_STATE_FILES {
        fs::remove_file(dir.join(format!("{i}.json"))).unwrap();
    }
    trusted.load(&pin()).unwrap().unwrap();
    // A name that isn't text.
    use std::os::unix::ffi::OsStrExt;
    let odd = dir.join(std::ffi::OsStr::from_bytes(b"\xff.json"));
    put(&odd, b"{}");
    assert!(refused(&trusted).contains("holds a file whose name isn't UTF-8"));
    fs::remove_file(&odd).unwrap();
    // A file others may read.
    fs::set_permissions(dir.join("root.json"), fs::Permissions::from_mode(0o644)).unwrap();
    assert!(matches!(
        trusted.load(&pin()),
        Err(InputError::Unsafe { .. })
    ));
    fs::set_permissions(dir.join("root.json"), fs::Permissions::from_mode(0o600)).unwrap();
    trusted.load(&pin()).unwrap().unwrap();
    // Its directory, which others may read.
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o750)).unwrap();
    assert!(matches!(
        trusted.load(&pin()),
        Err(InputError::Unsafe { .. })
    ));
}

#[test]
fn what_a_crash_left_beside_a_state_is_removed_only_if_it_is_files() {
    let (t, trusted) = store();
    let next = PathBuf::from(format!("{}.new", dir_of(&t).display()));
    fs::create_dir(&next).unwrap();
    fs::set_permissions(&next, fs::Permissions::from_mode(0o700)).unwrap();
    put(&next.join("root.json"), b"half");
    trusted
        .replace(
            &pin(),
            &state(&[("root.json", "{}")]),
            &versions(1, 1, 1, 1),
        )
        .unwrap();
    assert!(!next.exists());
    // Something that isn't a file there is refused, not removed.
    fs::create_dir_all(next.join("sub")).unwrap();
    fs::set_permissions(&next, fs::Permissions::from_mode(0o700)).unwrap();
    let e = trusted
        .replace(
            &pin(),
            &state(&[("root.json", "{}")]),
            &versions(1, 1, 1, 1),
        )
        .unwrap_err();
    assert!(e.to_string().contains("sub: removing it: "), "{e}");
    assert!(next.join("sub").exists());
    // Nor is a directory others may read there, whatever it holds.
    fs::remove_dir(next.join("sub")).unwrap();
    fs::set_permissions(&next, fs::Permissions::from_mode(0o755)).unwrap();
    let e = trusted
        .replace(
            &pin(),
            &state(&[("root.json", "{}")]),
            &versions(1, 1, 1, 1),
        )
        .unwrap_err();
    assert!(
        matches!(e, ReplaceError::Input(InputError::Unsafe { .. })),
        "{e:?}"
    );
    assert!(next.exists());
}

#[test]
fn every_pin_has_its_own_state() {
    let (_t, trusted) = store();
    let other: Digest = "sha256:fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
        .parse()
        .unwrap();
    trusted
        .replace(
            &pin(),
            &state(&[("root.json", "{\"a\":1}")]),
            &versions(5, 5, 5, 5),
        )
        .unwrap();
    trusted
        .replace(
            &other,
            &state(&[("root.json", "{\"b\":1}")]),
            &versions(1, 1, 1, 1),
        )
        .unwrap();
    let (a, va) = contents(trusted.load(&pin()).unwrap().unwrap());
    let (b, vb) = contents(trusted.load(&other).unwrap().unwrap());
    assert_eq!(a, [("root.json".to_owned(), "{\"a\":1}".to_owned())]);
    assert_eq!(b, [("root.json".to_owned(), "{\"b\":1}".to_owned())]);
    assert_eq!((va, vb), (versions(5, 5, 5, 5), versions(1, 1, 1, 1)));
    assert_eq!(name(&other), format!("sha256-{}", &other.to_string()[7..]));
}
