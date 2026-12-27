// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

use std::fs::{self, File};
use std::io::Read;
use std::os::unix::fs::{PermissionsExt, symlink};

use super::*;

const PIN: &str = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn me() -> u32 {
    rustix::process::geteuid().as_raw()
}

fn chmod(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

/// A root whose `/etc/ordin/repository.toml` is `text`, with an empty
/// `auth` beside it.
fn host(text: &str) -> (tempfile::TempDir, Dir) {
    let t = tempfile::tempdir().unwrap();
    chmod(t.path(), 0o755);
    fs::create_dir_all(t.path().join("etc/ordin/auth")).unwrap();
    for (dir, mode) in [
        ("etc", 0o755),
        ("etc/ordin", 0o755),
        ("etc/ordin/auth", 0o700),
    ] {
        chmod(&t.path().join(dir), mode);
    }
    let file = t.path().join("etc/ordin/repository.toml");
    fs::write(&file, text).unwrap();
    chmod(&file, 0o644);
    let root = Dir::root(t.path(), me()).unwrap();
    (t, root)
}

/// Writes the secret `text` at `rel` beneath `auth`, 0600.
fn secret_at(t: &tempfile::TempDir, rel: &str, text: &str) {
    let path = t.path().join("etc/ordin/auth").join(rel);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, text).unwrap();
    chmod(&path, 0o600);
}

fn plain() -> String {
    format!("url = \"https://example.org/r/\"\npin = \"{PIN}\"\n")
}

fn read(fd: OwnedFd) -> String {
    let mut text = String::new();
    File::from(fd).read_to_string(&mut text).unwrap();
    text
}

#[test]
fn the_repositories_are_read_once_every_directory_is_safe() {
    let (t, root) = host(&plain());
    let r = repositories(&root, me()).unwrap();
    assert_eq!(r.repository.url, "https://example.org/r/");
    assert_eq!(r.repository.pin.to_string(), PIN);
    assert!(r.updates.is_none());
    assert!(login(&root, &r.repository, me()).unwrap().is_none());
    for (rel, mode) in [
        ("etc", 0o775),
        ("etc/ordin", 0o757),
        ("etc/ordin/repository.toml", 0o664),
    ] {
        let path = t.path().join(rel);
        let old = fs::metadata(&path).unwrap().permissions().mode() & 0o7777;
        chmod(&path, mode);
        let e = repositories(&root, me()).unwrap_err();
        assert!(
            matches!(&e, InputError::Unsafe { path: p, .. } if *p == path),
            "{rel}: {e:?}"
        );
        chmod(&path, old);
    }
    repositories(&root, me()).unwrap();
}

#[test]
fn a_file_put_in_through_a_link_is_refused() {
    let (t, root) = host(&plain());
    let file = t.path().join("etc/ordin/repository.toml");
    fs::rename(&file, t.path().join("elsewhere.toml")).unwrap();
    symlink("../../elsewhere.toml", &file).unwrap();
    let e = repositories(&root, me()).unwrap_err();
    assert!(matches!(e, InputError::Unsafe { .. }), "{e:?}");
    fs::remove_file(&file).unwrap();
    let e = repositories(&root, me()).unwrap_err();
    assert_eq!(e.to_string(), format!("{} is missing", file.display()));
}

#[test]
fn what_isnt_a_repository_file_says_where() {
    let (t, root) = host("url = 1\n");
    let file = t.path().join("etc/ordin/repository.toml");
    let e = repositories(&root, me()).unwrap_err();
    assert_eq!(
        e.to_string(),
        format!(
            "{}: 1:7: expected a string, found an integer",
            file.display()
        )
    );
    fs::write(&file, b"\xff").unwrap();
    let e = repositories(&root, me()).unwrap_err();
    assert_eq!(
        e.to_string(),
        format!("{}: isn't UTF-8 text", file.display())
    );
    fs::write(&file, vec![b'#'; MAX_SIZE + 1]).unwrap();
    let e = repositories(&root, me()).unwrap_err();
    assert_eq!(
        e.to_string(),
        format!("{}: holds more than {MAX_SIZE} bytes", file.display())
    );
}

#[test]
fn a_web_login_hands_on_the_token_then_the_certificate_and_its_key() {
    let text = format!(
        "{}token-file = \"/etc/ordin/auth/token\"\n\
         client-cert = \"/etc/ordin/auth/tls/cert.pem\"\n\
         client-key = \"/etc/ordin/auth/tls/key.pem\"\n",
        plain()
    );
    let (t, root) = host(&text);
    secret_at(&t, "token", "the token\n");
    secret_at(&t, "tls/cert.pem", "the certificate\n");
    secret_at(&t, "tls/key.pem", "the key\n");
    chmod(&t.path().join("etc/ordin/auth/tls"), 0o755);
    let r = repositories(&root, me()).unwrap();
    let (said, fds) = login(&root, &r.repository, me()).unwrap().unwrap();
    assert_eq!(
        said,
        fetch::Login::Web {
            token: true,
            client: true
        }
    );
    assert_eq!(said.descriptors(), fds.len());
    let texts: Vec<String> = fds.into_iter().map(read).collect();
    assert_eq!(texts, ["the token\n", "the certificate\n", "the key\n"]);
    // A directory between that others may change is refused, as is a
    // secret they may read.
    chmod(&t.path().join("etc/ordin/auth/tls"), 0o777);
    let e = login(&root, &r.repository, me()).unwrap_err();
    assert!(
        matches!(&e, InputError::Unsafe { path, .. } if *path == t.path().join("etc/ordin/auth/tls")),
        "{e:?}"
    );
    chmod(&t.path().join("etc/ordin/auth/tls"), 0o700);
    chmod(&t.path().join("etc/ordin/auth/tls/key.pem"), 0o640);
    let e = login(&root, &r.repository, me()).unwrap_err();
    assert_eq!(
        e.to_string(),
        format!(
            "{} may be read or changed by others than its owner (mode 640)",
            t.path().join("etc/ordin/auth/tls/key.pem").display()
        )
    );
    // So is an auth directory others may change.
    chmod(&t.path().join("etc/ordin/auth/tls/key.pem"), 0o600);
    chmod(&t.path().join("etc/ordin/auth"), 0o777);
    let e = login(&root, &r.repository, me()).unwrap_err();
    assert!(
        matches!(&e, InputError::Unsafe { path, .. } if *path == t.path().join("etc/ordin/auth")),
        "{e:?}"
    );
}

#[test]
fn a_token_alone_or_a_certificate_alone_is_handed_on_alone() {
    let text = format!("{}token-file = \"/etc/ordin/auth/token\"\n", plain());
    let (t, root) = host(&text);
    secret_at(&t, "token", "t\n");
    let r = repositories(&root, me()).unwrap();
    let (said, fds) = login(&root, &r.repository, me()).unwrap().unwrap();
    assert_eq!(
        said,
        fetch::Login::Web {
            token: true,
            client: false
        }
    );
    assert_eq!(fds.into_iter().map(read).collect::<Vec<_>>(), ["t\n"]);
    let text = format!(
        "{}client-cert = \"/etc/ordin/auth/c\"\nclient-key = \"/etc/ordin/auth/k\"\n",
        plain()
    );
    let (t, root) = host(&text);
    secret_at(&t, "c", "c\n");
    secret_at(&t, "k", "k\n");
    let r = repositories(&root, me()).unwrap();
    let (said, fds) = login(&root, &r.repository, me()).unwrap().unwrap();
    assert_eq!(
        said,
        fetch::Login::Web {
            token: false,
            client: true
        }
    );
    assert_eq!(
        fds.into_iter().map(read).collect::<Vec<_>>(),
        ["c\n", "k\n"]
    );
}

#[test]
fn a_registry_login_hands_on_the_password() {
    let text = format!(
        "url = \"oci://registry.example.org/r\"\npin = \"{PIN}\"\n\
         registry-user = \"me\"\nregistry-password-file = \"/etc/ordin/auth/password\"\n"
    );
    let (t, root) = host(&text);
    let r = repositories(&root, me()).unwrap();
    let e = login(&root, &r.repository, me()).unwrap_err();
    assert_eq!(
        e.to_string(),
        format!(
            "{} is missing",
            t.path().join("etc/ordin/auth/password").display()
        )
    );
    secret_at(&t, "password", "secret\n");
    let (said, fds) = login(&root, &r.repository, me()).unwrap().unwrap();
    assert_eq!(said, fetch::Login::Registry { user: "me".into() });
    assert_eq!(fds.into_iter().map(read).collect::<Vec<_>>(), ["secret\n"]);
    // A link in its place is refused.
    fs::remove_file(t.path().join("etc/ordin/auth/password")).unwrap();
    secret_at(&t, "real", "secret\n");
    symlink("real", t.path().join("etc/ordin/auth/password")).unwrap();
    let e = login(&root, &r.repository, me()).unwrap_err();
    assert!(matches!(e, InputError::Unsafe { .. }), "{e:?}");
}

#[test]
fn a_credential_is_only_ever_beneath_auth() {
    for good in ["/etc/ordin/auth/a", "/etc/ordin/auth/a/b/c"] {
        let (dirs, file) = beneath_auth(Path::new(good)).unwrap();
        assert_eq!(dirs.len() + 1, good.split('/').count() - 4, "{good}");
        assert!(!file.is_empty());
    }
    for bad in [
        "/etc/ordin/auth",
        "/etc/ordin/auth/",
        "/etc/ordin/auth/../x",
        "/etc/ordin/authx/a",
        "/etc/ordin/a",
        "etc/ordin/auth/a",
    ] {
        let e = beneath_auth(Path::new(bad)).unwrap_err();
        assert_eq!(
            e.to_string(),
            format!("{bad}: isn't a file beneath /etc/ordin/auth"),
            "{bad}"
        );
    }
}
