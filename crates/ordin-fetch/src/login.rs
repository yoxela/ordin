// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! What proves to a server who asks (ORD-322), read from files that are
//! already open: whoever fetches needs no access to where they are kept.
//!
//! A file that holds a secret must be a regular one that belongs to root
//! or to the user this runs as, and that nobody else has any access to.
//! Nothing here shows a secret, in an error or with `Debug`.

use std::fmt;
use std::fs::File;
use std::io::Read;
use std::os::unix::fs::{MetadataExt, PermissionsExt};

use reqwest::Identity;
use zeroize::Zeroizing;

/// The most bytes read of a file with a secret or certificates.
pub const MAX_SECRET: u64 = 64 << 10;

/// How many bytes are asked for, to tell a larger file from the largest.
const ASKED: u64 = MAX_SECRET + 1;

/// Why a file doesn't give what proves who asks.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum LoginError {
    /// It couldn't be read.
    #[error("{0}")]
    Read(String),
    /// It is a directory, a device or a pipe.
    #[error("isn't a regular file")]
    NotRegular,
    /// Someone else could change it.
    #[error("{what} must belong to root or to the user who runs this, not to user {owner}")]
    Owner {
        /// What the file is.
        what: &'static str,
        /// The user ID of its owner.
        owner: u32,
    },
    /// Others have access to it.
    #[error("{what} must be readable by its owner only, not mode {mode:04o}")]
    Mode {
        /// What the file is.
        what: &'static str,
        /// Its permissions.
        mode: u32,
    },
    /// It is too large.
    #[error("is over {MAX_SECRET} bytes")]
    TooLarge,
    /// It doesn't hold what it should.
    #[error("{0}")]
    Content(&'static str),
}

/// The user name and password, or token, a person has for a registry.
#[derive(Clone)]
pub struct Credentials {
    /// The name.
    pub user: String,
    /// The password.
    pub password: Zeroizing<String>,
}

impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Credentials(..)")
    }
}

impl Credentials {
    /// The credentials of `user`, whose password is the one line of
    /// `password`.
    ///
    /// # Errors
    ///
    /// The file can't be read, isn't kept as a secret is, or isn't one
    /// line.
    pub fn read(user: String, password: &File) -> Result<Self, LoginError> {
        Self::of(user, &secret(password, "a password file")?)
    }

    /// As [`Credentials::read`], from a descriptor handed on by a process
    /// that checked the file it came from: see [`Token::handed`].
    ///
    /// # Errors
    ///
    /// The file can't be read, or isn't one line.
    pub fn handed(user: String, password: &File) -> Result<Self, LoginError> {
        Self::of(user, &whole(password)?)
    }

    fn of(user: String, bytes: &[u8]) -> Result<Self, LoginError> {
        let password = line(bytes)?;
        if password.is_empty() || password.contains(char::is_control) {
            return Err(LoginError::Content("a password is one line, and not empty"));
        }
        Ok(Self {
            user,
            password: Zeroizing::new(password.to_owned()),
        })
    }
}

/// A bearer token, for a web server.
#[derive(Clone)]
pub struct Token(Zeroizing<String>);

impl fmt::Debug for Token {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Token(..)")
    }
}

impl Token {
    /// The token that is the one line of `file`.
    ///
    /// # Errors
    ///
    /// The file can't be read, isn't kept as a secret is, or isn't one
    /// line of visible ASCII characters, which is all a header takes.
    pub fn read(file: &File) -> Result<Self, LoginError> {
        Self::of(&secret(file, "a token file")?)
    }

    /// As [`Token::read`], from a descriptor handed on by a process that
    /// checked the file it came from, as `ordind` checks a host's
    /// credential files before it hands them to a fetch helper. Who owns
    /// the descriptor's file and its mode aren't checked: in a helper's
    /// user namespace, root's files show as another user's.
    ///
    /// # Errors
    ///
    /// The file can't be read, or isn't one line of visible ASCII
    /// characters.
    pub fn handed(file: &File) -> Result<Self, LoginError> {
        Self::of(&whole(file)?)
    }

    fn of(bytes: &[u8]) -> Result<Self, LoginError> {
        let token = line(bytes)?;
        if token.is_empty() || !token.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(LoginError::Content(
                "a token is one line of ASCII characters without spaces, and not empty",
            ));
        }
        Ok(Self(Zeroizing::new(token.to_owned())))
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

/// The private key of a [`ClientCertificate`].
pub struct ClientKey(Zeroizing<String>);

impl fmt::Debug for ClientKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ClientKey(..)")
    }
}

impl ClientKey {
    /// The one private key in `file`, as PEM. What else the file holds,
    /// for one its certificates, is ignored.
    ///
    /// # Errors
    ///
    /// The file can't be read, isn't kept as a secret is, or doesn't hold
    /// one key that isn't encrypted.
    pub fn read(file: &File) -> Result<Self, LoginError> {
        Self::of(&secret(file, "a private key file")?)
    }

    /// As [`ClientKey::read`], from a descriptor handed on by a process
    /// that checked the file it came from: see [`Token::handed`].
    ///
    /// # Errors
    ///
    /// The file can't be read, or doesn't hold one key that isn't
    /// encrypted.
    pub fn handed(file: &File) -> Result<Self, LoginError> {
        Self::of(&whole(file)?)
    }

    fn of(bytes: &[u8]) -> Result<Self, LoginError> {
        let text = text(bytes)?;
        // PKCS#8 says so in its label, and the older forms in a header.
        if text.contains("-----BEGIN ENCRYPTED PRIVATE KEY-----")
            || text.contains("Proc-Type: 4,ENCRYPTED")
        {
            return Err(LoginError::Content(
                "the private key is encrypted, and nothing here can ask for its passphrase",
            ));
        }
        let mut keys = ["PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY"]
            .iter()
            .flat_map(|label| sections(text, label));
        match (keys.next(), keys.next()) {
            (Some(key), None) => Ok(Self(Zeroizing::new(key.to_owned()))),
            _ => Err(LoginError::Content("doesn't hold one private key in PEM")),
        }
    }
}

/// A certificate that proves to a web server who asks, in the TLS
/// handshake.
#[derive(Clone)]
pub struct ClientCertificate(pub(crate) Identity);

impl fmt::Debug for ClientCertificate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ClientCertificate(..)")
    }
}

impl ClientCertificate {
    /// The certificate of `key` that is first in `file`, as PEM, with any
    /// others that lead from it to a CA after it. Anyone may read the
    /// file. What else it holds, for one the key, is ignored.
    ///
    /// Whether the key is the certificate's is checked when
    /// [`Remote::entitled`](crate::Remote::entitled) is given both.
    ///
    /// # Errors
    ///
    /// The file can't be read, or it or the key isn't good PEM.
    pub fn read(file: &File, key: &ClientKey) -> Result<Self, LoginError> {
        let bytes = whole(file)?;
        let certificates = sections(text(&bytes)?, "CERTIFICATE");
        if certificates.is_empty() {
            return Err(LoginError::Content("doesn't hold a certificate in PEM"));
        }
        let mut pem = certificates.join("\n");
        pem.push('\n');
        // With all the room it needs, so that no copy is left behind.
        let mut all = Zeroizing::new(String::with_capacity(pem.len() + key.0.len()));
        all.push_str(&pem);
        all.push_str(&key.0);
        Identity::from_pem(all.as_bytes())
            .map(Self)
            .map_err(|_| LoginError::Content("the certificate or its key isn't good PEM"))
    }
}

/// What proves to a repository's own server who asks.
#[derive(Clone, Debug)]
pub enum Login {
    /// To a web server: a token with each request, a certificate with each
    /// connection, or both.
    Web {
        /// The token.
        token: Option<Token>,
        /// The certificate.
        certificate: Option<ClientCertificate>,
    },
    /// To a registry, and the token service it names.
    Registry(Credentials),
}

/// Reads all of `file`, a regular one.
fn whole(file: &File) -> Result<Zeroizing<Vec<u8>>, LoginError> {
    let failed = |e: std::io::Error| LoginError::Read(e.to_string());
    if !file.metadata().map_err(failed)?.is_file() {
        return Err(LoginError::NotRegular);
    }
    // With all the room it can need: a vector that grows leaves what it
    // held behind in memory.
    let room = usize::try_from(ASKED).unwrap_or_default();
    let mut bytes = Zeroizing::new(Vec::with_capacity(room));
    file.take(ASKED).read_to_end(&mut bytes).map_err(failed)?;
    if bytes.len() as u64 > MAX_SECRET {
        return Err(LoginError::TooLarge);
    }
    Ok(bytes)
}

/// Reads all of `file`, which holds a secret: `what` names it.
fn secret(file: &File, what: &'static str) -> Result<Zeroizing<Vec<u8>>, LoginError> {
    let about = file
        .metadata()
        .map_err(|e| LoginError::Read(e.to_string()))?;
    let me = rustix::process::geteuid().as_raw();
    private(what, about.uid(), about.permissions().mode(), me)?;
    whole(file)
}

/// Whether only root and the user `me` have any say over a file of `owner`
/// with `mode`.
fn private(what: &'static str, owner: u32, mode: u32, me: u32) -> Result<(), LoginError> {
    if owner != 0 && owner != me {
        return Err(LoginError::Owner { what, owner });
    }
    let mode = mode & 0o7777;
    if mode & 0o077 != 0 {
        return Err(LoginError::Mode { what, mode });
    }
    Ok(())
}

fn text(bytes: &[u8]) -> Result<&str, LoginError> {
    std::str::from_utf8(bytes).map_err(|_| LoginError::Content("isn't UTF-8 text"))
}

/// The text `bytes` without the line break an editor ends it with.
fn line(bytes: &[u8]) -> Result<&str, LoginError> {
    let text = text(bytes)?;
    let text = text.strip_suffix('\n').unwrap_or(text);
    Ok(text.strip_suffix('\r').unwrap_or(text))
}

/// Each section of the PEM `text` with this label, with the lines that
/// start and end it.
fn sections<'a>(text: &'a str, label: &str) -> Vec<&'a str> {
    let end = format!("-----END {label}-----");
    text.split_inclusive(&end)
        .filter(|part| part.ends_with(&end))
        .filter_map(|part| part.get(part.find(&format!("-----BEGIN {label}-----"))?..))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;

    /// An open file with `bytes` and `mode`.
    fn file(bytes: &[u8], mode: u32) -> File {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("file");
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .unwrap();
        file.write_all(bytes).unwrap();
        file.set_permissions(std::fs::Permissions::from_mode(mode))
            .unwrap();
        File::open(&path).unwrap()
    }

    fn key(text: &str) -> Result<String, LoginError> {
        ClientKey::read(&file(text.as_bytes(), 0o600)).map(|k| k.0.to_string())
    }

    const CERTIFICATE: &str = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----";

    #[test]
    fn a_secret_is_roots_or_ones_own_and_nobody_elses() {
        for (owner, mode) in [(0, 0o600), (1000, 0o100_400), (1000, 0o700), (0, 0o4600)] {
            assert_eq!(private("it", owner, mode, 1000), Ok(()), "{owner} {mode:o}");
        }
        for me in [0, 1000] {
            let owner = LoginError::Owner {
                what: "it",
                owner: 1001,
            };
            assert_eq!(private("it", 1001, 0o600, me), Err(owner));
        }
        for mode in [0o640, 0o620, 0o610, 0o604, 0o602, 0o601] {
            let refused = LoginError::Mode { what: "it", mode };
            assert_eq!(private("it", 1000, 0o100_000 | mode, 1000), Err(refused));
        }
        let shown = private("it", 0, 0o640, 0).unwrap_err().to_string();
        assert_eq!(
            shown,
            "it must be readable by its owner only, not mode 0640"
        );
        // Each kind of secret is read that way, and certificates aren't.
        let open = || file(b"-----BEGIN PRIVATE KEY-----", 0o644);
        for (what, refused) in [
            ("a token file", Token::read(&open()).unwrap_err()),
            (
                "a password file",
                Credentials::read(String::new(), &open()).unwrap_err(),
            ),
            ("a private key file", ClientKey::read(&open()).unwrap_err()),
        ] {
            assert_eq!(refused, LoginError::Mode { what, mode: 0o644 });
        }
        let dir = File::open("/").unwrap();
        assert_eq!(whole(&dir).unwrap_err(), LoginError::NotRegular);
    }

    #[test]
    fn a_handed_secret_is_checked_for_what_it_holds_not_who_owns_it() {
        // What anyone could read, which `read` refuses, as a descriptor
        // handed on by whoever checked the file it came from.
        let open = |bytes: &[u8]| file(bytes, 0o644);
        let token = Token::handed(&open(b"a-token\n")).unwrap();
        assert_eq!(token.as_str(), "a-token");
        let credentials = Credentials::handed("me".into(), &open(b"a password")).unwrap();
        assert_eq!(
            (credentials.user.as_str(), credentials.password.as_str()),
            ("me", "a password")
        );
        let one = "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----";
        assert_eq!(*ClientKey::handed(&open(one.as_bytes())).unwrap().0, one);
        // What it holds is checked as `read` checks it.
        let token = Token::handed(&open(b"a b")).unwrap_err().to_string();
        assert!(token.starts_with("a token is one line"), "{token}");
        let password = Credentials::handed("me".into(), &open(b"")).unwrap_err();
        assert_eq!(
            password,
            LoginError::Content("a password is one line, and not empty")
        );
        let key = ClientKey::handed(&open(b"no key")).unwrap_err();
        assert_eq!(
            key,
            LoginError::Content("doesn't hold one private key in PEM")
        );
        let over = vec![b'a'; usize::try_from(MAX_SECRET + 1).unwrap()];
        assert_eq!(
            Token::handed(&open(&over)).unwrap_err(),
            LoginError::TooLarge
        );
        let dir = File::open("/").unwrap();
        assert_eq!(Token::handed(&dir).unwrap_err(), LoginError::NotRegular);
    }

    #[test]
    fn a_token_is_one_line_that_a_header_takes() {
        let read = |bytes: &[u8]| Token::read(&file(bytes, 0o600)).map(|t| t.as_str().to_owned());
        for text in ["a.b-c_d~e+f/g==", "a\n", "a\r\n"] {
            assert_eq!(read(text.as_bytes()).unwrap(), text.trim_end());
        }
        for text in ["", "\n", "a b", "a\nb", "a\n\n", "\ta", "é"] {
            let why = read(text.as_bytes()).unwrap_err().to_string();
            assert!(why.starts_with("a token is one line"), "{text:?}: {why}");
        }
        let utf8 = LoginError::Content("isn't UTF-8 text");
        assert_eq!(read(b"a\xff").unwrap_err(), utf8);
        let most = vec![b'a'; usize::try_from(MAX_SECRET).unwrap()];
        assert_eq!(read(&most).unwrap().len(), most.len());
        let over = [&most[..], b"a"].concat();
        assert_eq!(read(&over).unwrap_err(), LoginError::TooLarge);
    }

    #[test]
    fn a_password_may_have_spaces_but_not_lines() {
        let read = |text: &str| Credentials::read("me".into(), &file(text.as_bytes(), 0o400));
        let credentials = read("a é b\r\n").unwrap();
        assert_eq!(credentials.user, "me");
        assert_eq!(*credentials.password, "a é b");
        for text in ["", "\n", "a\nb", "a\tb"] {
            let why = LoginError::Content("a password is one line, and not empty");
            assert_eq!(read(text).unwrap_err(), why, "{text:?}");
        }
    }

    #[test]
    fn one_private_key_is_taken_and_never_an_encrypted_one() {
        for label in ["PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY"] {
            let one = format!("-----BEGIN {label}-----\nAAAA\n-----END {label}-----");
            assert_eq!(key(&one).unwrap(), one);
            // openssl writes a curve's parameters before its key.
            let among = format!(
                "-----BEGIN EC PARAMETERS-----\nBggq\n-----END EC PARAMETERS-----\n{one}\n{CERTIFICATE}\n"
            );
            assert_eq!(key(&among).unwrap(), one);
            let none = LoginError::Content("doesn't hold one private key in PEM");
            assert_eq!(key(&format!("{one}\n{one}")).unwrap_err(), none);
            let half = one.trim_end_matches('-');
            assert_eq!(key(half).unwrap_err(), none);
        }
        for text in [
            "-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----",
            "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\n\nAAAA\n-----END RSA PRIVATE KEY-----",
        ] {
            let why = key(text).unwrap_err().to_string();
            assert!(why.contains("is encrypted"), "{why}");
        }
    }

    #[test]
    fn certificates_are_taken_from_what_anyone_may_read() {
        let one = "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----";
        let key = ClientKey::read(&file(one.as_bytes(), 0o600)).unwrap();
        let read = |text: &str| ClientCertificate::read(&file(text.as_bytes(), 0o644), &key);
        // Another key beside it is never used.
        let both = format!("text\n{CERTIFICATE}\n{one}\n{CERTIFICATE}");
        assert_eq!(
            format!("{:?}", read(&both).unwrap()),
            "ClientCertificate(..)"
        );
        assert_eq!(sections(&both, "CERTIFICATE"), [CERTIFICATE, CERTIFICATE]);
        let none = LoginError::Content("doesn't hold a certificate in PEM");
        assert_eq!(read(one).unwrap_err(), none);
        let bad = CERTIFICATE.replace("AAAA", "*");
        let why = LoginError::Content("the certificate or its key isn't good PEM");
        assert_eq!(read(&bad).unwrap_err(), why);
    }

    #[test]
    fn nothing_shows_a_secret() {
        let token = Token::read(&file(b"secret", 0o600)).unwrap();
        let credentials = Credentials::read("me".into(), &file(b"secret", 0o600)).unwrap();
        let one = "-----BEGIN PRIVATE KEY-----\nsecret\n-----END PRIVATE KEY-----";
        let key = ClientKey::read(&file(one.as_bytes(), 0o600)).unwrap();
        assert_eq!(format!("{key:?}"), "ClientKey(..)");
        let web = Login::Web {
            token: Some(token),
            certificate: None,
        };
        assert_eq!(
            format!("{web:?}"),
            "Web { token: Some(Token(..)), certificate: None }"
        );
        let registry = Login::Registry(credentials);
        assert_eq!(format!("{registry:?}"), "Registry(Credentials(..))");
    }
}
