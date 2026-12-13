// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

use std::fs;

use super::*;

fn args(module: Option<&str>, pin: Option<&str>) -> TokenArgs {
    TokenArgs {
        pkcs11_module: module.map(PathBuf::from),
        pin_file: pin.map(PathBuf::from),
    }
}

#[test]
fn a_spec_is_a_uri_only_if_it_says_pkcs11() {
    assert_eq!(uri_of(Path::new("keys/root")).unwrap(), None);
    assert_eq!(uri_of(Path::new("./pkcs11:object=k")).unwrap(), None);
    assert_eq!(uri_of(Path::new("PKCS11:object=k")).unwrap(), None);
    assert_eq!(
        uri_of(Path::new("pkcs11:object=k")).unwrap(),
        Some("pkcs11:object=k".parse().unwrap())
    );
    let e = uri_of(Path::new("pkcs11:object=k?pin-value=1")).unwrap_err();
    assert!(e.to_string().contains("takes no query"), "{e}");
    let bad: &std::ffi::OsStr = std::os::unix::ffi::OsStrExt::from_bytes(b"pkcs11:\xff");
    assert_eq!(uri_of(Path::new(bad)).unwrap(), None);
}

#[test]
fn a_module_is_loaded_only_for_a_uri() {
    let e = Tokens::new(&args(None, None), [Path::new("pkcs11:object=k")])
        .err()
        .unwrap();
    assert_eq!(
        e.to_string(),
        "a key is a pkcs11: URI, so --pkcs11-module is needed"
    );
    let e = Tokens::new(&args(Some("/usr/lib/x.so"), None), [Path::new("keys/root")])
        .err()
        .unwrap();
    assert_eq!(
        e.to_string(),
        "no key is a pkcs11: URI, so --pkcs11-module isn't needed"
    );
    let none = Tokens::new(&args(None, None), [Path::new("keys/root")]).unwrap();
    let e = none.key(&"pkcs11:object=k".parse().unwrap()).unwrap_err();
    assert_eq!(
        e.to_string(),
        "a key is a pkcs11: URI, so --pkcs11-module is needed"
    );
    let e = Tokens::new(
        &args(Some("module.so"), None),
        [Path::new("pkcs11:object=k")],
    )
    .err()
    .unwrap();
    assert_eq!(
        e.to_string(),
        "the PKCS#11 module module.so: must be an absolute path"
    );
    let e = Tokens::new(&args(None, None), [Path::new("pkcs11:id=")])
        .err()
        .unwrap();
    assert!(e.to_string().contains("gives id as 0 bytes"), "{e}");
}

#[test]
fn a_pin_file_is_kept_as_a_secret_is() {
    assert!(kept_secret(0, 0o100_600, 1000).is_ok());
    assert!(kept_secret(1000, 0o100_400, 1000).is_ok());
    assert_eq!(
        kept_secret(1001, 0o100_600, 1000).unwrap_err().to_string(),
        "a PIN file must belong to root or to the user who runs this, not to user 1001"
    );
    for (mode, shown) in [
        (0o100_640, "0640"),
        (0o100_604, "0604"),
        (0o104_700 | 0o010, "4710"),
    ] {
        assert_eq!(
            kept_secret(0, mode, 1000).unwrap_err().to_string(),
            format!("a PIN file must be readable by its owner only, not mode {shown}")
        );
    }
}

fn pin_file(dir: &Path, bytes: &[u8], mode: u32) -> PathBuf {
    let path = dir.join(format!("pin-{}", bytes.len()));
    fs::write(&path, bytes).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
    path
}

#[test]
fn a_pin_is_one_line_of_a_secret_file() {
    let dir = tempfile::tempdir().unwrap();
    for (bytes, pin) in [
        (&b"1234"[..], "1234"),
        (b"1234\n", "1234"),
        (b"12 34\r\n", "12 34"),
        (b"p\xc3\xa9n", "pén"),
    ] {
        let path = pin_file(dir.path(), bytes, 0o600);
        assert_eq!(read_pin(&path).unwrap().as_str(), pin);
        fs::remove_file(path).unwrap();
    }
    for (bytes, why) in [
        (&b""[..], "a PIN is one line, and not empty"),
        (b"\n", "a PIN is one line, and not empty"),
        (b"12\n34", "a PIN is one line, and not empty"),
        (b"12\n\n", "a PIN is one line, and not empty"),
        (b"\xff", "a PIN is UTF-8 text"),
    ] {
        let path = pin_file(dir.path(), bytes, 0o600);
        assert_eq!(
            read_pin(&path).unwrap_err().to_string(),
            format!("{}: {why}", path.display())
        );
        fs::remove_file(path).unwrap();
    }
    // The longest PIN file is read; one byte more is refused.
    let longest = vec![b'1'; usize::try_from(MAX_PIN).unwrap()];
    let path = pin_file(dir.path(), &longest, 0o600);
    assert_eq!(read_pin(&path).unwrap().as_bytes(), &longest[..]);
    let long = vec![b'1'; usize::try_from(MAX_PIN).unwrap() + 1];
    let path = pin_file(dir.path(), &long, 0o600);
    assert_eq!(
        read_pin(&path).unwrap_err().to_string(),
        format!("{}: a PIN file is at most {MAX_PIN} bytes", path.display())
    );
    let open = pin_file(dir.path(), b"1234", 0o644);
    assert_eq!(
        format!("{:#}", read_pin(&open).unwrap_err()),
        format!(
            "{}: a PIN file must be readable by its owner only, not mode 0644",
            open.display()
        )
    );
    assert!(
        read_pin(dir.path())
            .unwrap_err()
            .to_string()
            .ends_with("a PIN file must be a regular file")
    );
}

#[test]
fn a_pin_comes_from_its_file_or_isnt_asked_without_a_terminal() {
    let dir = tempfile::tempdir().unwrap();
    let path = pin_file(dir.path(), b"1234\n", 0o600);
    let tokens = Tokens {
        module: None,
        pin_file: Some(path),
    };
    assert_eq!(tokens.pin("ordin").unwrap().as_str(), "1234");
    let missing = Tokens {
        module: None,
        pin_file: Some(dir.path().join("missing")),
    };
    assert!(missing.pin("ordin").unwrap_err().contains("missing"));
}
