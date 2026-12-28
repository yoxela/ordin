// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! `/etc/ordin/repository.toml`: where a host takes its packages from.
//! `REPOSITORY.md` is the reference.

use std::collections::BTreeSet;
use std::ops::Range;
use std::path::{Component, Path, PathBuf};

use ordin_core::{Algorithm, Digest};
use toml::Spanned;
use toml::de::{DeTable, DeValue};

use crate::Error;

/// Where the file is.
pub const PATH: &str = "/etc/ordin/repository.toml";

/// The directory every credential file must be beneath: only root may
/// read it.
pub const AUTH_DIR: &str = "/etc/ordin/auth";

/// The largest file read.
pub const MAX_SIZE: usize = 64 << 10;

/// The most URLs one repository may be read from, its own and its
/// mirrors', as `ordin-fetch` allows.
pub const MAX_MIRRORS: usize = 64;

/// The longest credential path, and the longest user name.
const MAX_PATH: usize = 4096;
const MAX_USER: usize = 256;

/// The keys of the file, of `[updates]`, and those that say what the
/// repository is read with.
const TOP: &[&str] = &[
    "url",
    "pin",
    "mirrors",
    "token-file",
    "client-cert",
    "client-key",
    "registry-user",
    "registry-password-file",
    "updates",
];
const UPDATES: &[&str] = &["url", "pin", "mirrors"];
const CREDENTIALS: &[&str] = &[
    "token-file",
    "client-cert",
    "client-key",
    "registry-user",
    "registry-password-file",
];

/// The host's repositories: the one it takes its packages from, and the
/// one it looks for updates on their bases in (ORD-341), if any.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Repositories {
    /// The repository.
    pub repository: Repository,
    /// The repository of updates.
    pub updates: Option<Updates>,
}

/// The repository a host takes its packages from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Repository {
    /// Its URL: `https://` or `oci://`.
    pub url: String,
    /// The root it is trusted from: `sha256:` and the digest of one root
    /// version's exact bytes.
    pub pin: Digest,
    /// Its mirrors' URLs, tried after its own. None of them is told the
    /// login.
    pub mirrors: Vec<String>,
    /// What it is read with, if it is read with anything.
    pub login: Option<Login>,
}

/// The repository of updates: read without credentials, as `ordin repo
/// verify --updates-repo` reads it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Updates {
    /// Its URL: `https://` or `oci://`.
    pub url: String,
    /// The root it is trusted from.
    pub pin: Digest,
    /// Its mirrors' URLs.
    pub mirrors: Vec<String>,
}

/// What a repository is read with: files beneath [`AUTH_DIR`], which
/// `ordind` opens and hands on, and only to the repository's own URL.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Login {
    /// For a web server, at an `https://` URL: a bearer token, a client
    /// certificate and its key, or both.
    Web {
        /// The file holding the token.
        token: Option<PathBuf>,
        /// The files holding the certificate, then its key.
        client: Option<(PathBuf, PathBuf)>,
    },
    /// For a registry, at an `oci://` URL.
    Registry {
        /// The user.
        user: String,
        /// The file holding the password.
        password: PathBuf,
    },
}

/// The TCP port a repository's URL is reached on: the one it names, or
/// 443, since both `https://` and `oci://` are read over HTTPS. `None` if
/// it names one that isn't a number from 1 to 65535. A host in brackets
/// is an IPv6 address, whose colons name no port.
#[must_use]
pub fn port(url: &str) -> Option<u16> {
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("oci://"))
        .unwrap_or(url);
    let host = rest.split('/').next().unwrap_or("");
    let named = if let Some(v6) = host.strip_prefix('[') {
        let (_, after) = v6.split_once(']')?;
        if after.is_empty() {
            None
        } else {
            Some(after.strip_prefix(':')?)
        }
    } else {
        host.rsplit_once(':').map(|(_, p)| p)
    };
    match named {
        None => Some(443),
        Some(digits) if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) => {
            digits.parse::<u16>().ok().filter(|p| *p != 0)
        }
        Some(_) => None,
    }
}

impl Repository {
    /// The ports its URL and its mirrors' are reached on, each once.
    #[must_use]
    pub fn ports(&self) -> Vec<u16> {
        ports(&self.url, &self.mirrors)
    }
}

impl Updates {
    /// The ports its URL and its mirrors' are reached on, each once.
    #[must_use]
    pub fn ports(&self) -> Vec<u16> {
        ports(&self.url, &self.mirrors)
    }
}

/// The ports of `url` and `mirrors`, sorted, each once.
fn ports(url: &str, mirrors: &[String]) -> Vec<u16> {
    let all: BTreeSet<u16> = std::iter::once(url)
        .chain(mirrors.iter().map(String::as_str))
        .filter_map(port)
        .collect();
    all.into_iter().collect()
}

type Span = Range<usize>;
type Value<'i> = Spanned<DeValue<'i>>;

/// The line and column, from 1, of a byte offset; the column counts
/// characters.
fn position(text: &str, offset: usize) -> (usize, usize) {
    let before = &text[..text.floor_char_boundary(offset)];
    let line = before.matches('\n').count() + 1;
    let column = before.rsplit('\n').next().unwrap_or("").chars().count() + 1;
    (line, column)
}

/// A value's type, for messages.
fn kind(v: &DeValue<'_>) -> &'static str {
    match v {
        DeValue::String(_) => "a string",
        DeValue::Integer(_) => "an integer",
        DeValue::Float(_) => "a float",
        DeValue::Boolean(_) => "a boolean",
        DeValue::Datetime(_) => "a date",
        DeValue::Array(_) => "an array",
        DeValue::Table(_) => "a table",
    }
}

/// `a, b or c`.
fn one_of(allowed: &[&str]) -> String {
    match allowed.split_last() {
        Some((last, rest)) if !rest.is_empty() => format!("{} or {last}", rest.join(", ")),
        _ => allowed.join(""),
    }
}

/// One table, and what it is called in messages.
struct Table<'a, 'i> {
    entries: &'a DeTable<'i>,
    span: Span,
    name: &'static str,
}

impl<'a, 'i> Table<'a, 'i> {
    fn get(&self, key: &str) -> Option<&'a Value<'i>> {
        self.entries
            .iter()
            .find(|(k, _)| {
                let k: &str = k.get_ref();
                k == key
            })
            .map(|(_, v)| v)
    }
}

struct Reader<'t> {
    text: &'t str,
}

impl Reader<'_> {
    fn error(&self, span: &Span, message: impl Into<String>) -> Error {
        let (line, column) = position(self.text, span.start);
        Error {
            line,
            column,
            message: message.into(),
        }
    }

    fn wrong(&self, v: &Value<'_>, expected: &str) -> Error {
        self.error(
            &v.span(),
            format!("expected {expected}, found {}", kind(v.get_ref())),
        )
    }

    /// Refuses every key `allowed` doesn't list.
    fn keys(&self, t: &Table<'_, '_>, allowed: &[&str]) -> Result<(), Error> {
        for (key, _) in t.entries.iter() {
            let k: &str = key.get_ref();
            if !allowed.contains(&k) {
                return Err(self.error(
                    &key.span(),
                    format!("{} has no key {k:?}; expected {}", t.name, one_of(allowed)),
                ));
            }
        }
        Ok(())
    }

    fn string<'a>(&self, v: &'a Value<'_>) -> Result<&'a str, Error> {
        match v.get_ref() {
            DeValue::String(s) => Ok(s),
            _ => Err(self.wrong(v, "a string")),
        }
    }

    fn required<'a, 'i>(&self, t: &Table<'a, 'i>, key: &str) -> Result<&'a Value<'i>, Error> {
        t.get(key)
            .ok_or_else(|| self.error(&t.span, format!("{} needs {key}", t.name)))
    }

    /// A repository's URL: `https://` or `oci://`, a host, and a path, in
    /// printable ASCII, with no login, query or fragment in it.
    fn url(&self, v: &Value<'_>) -> Result<String, Error> {
        let url = self.string(v)?;
        let bad = |why: &str| Err(self.error(&v.span(), format!("{url:?} {why}")));
        let Some(rest) = url
            .strip_prefix("https://")
            .or_else(|| url.strip_prefix("oci://"))
        else {
            return bad("isn't a repository's URL: it starts with https:// or oci://");
        };
        if !url.bytes().all(|b| b.is_ascii_graphic()) {
            return bad("isn't a repository's URL: it is printable ASCII, without spaces");
        }
        let host = rest.split('/').next().unwrap_or("");
        if host.is_empty() {
            return bad("names no host");
        }
        if host.contains('@') {
            return bad("has a login in it: give it as a file in /etc/ordin/auth instead");
        }
        if url.contains(['?', '#']) {
            return bad("has a query or fragment, which no repository's URL has");
        }
        if port(url).is_none() {
            return bad("has a port that isn't a number from 1 to 65535");
        }
        Ok(url.to_owned())
    }

    /// `sha256:` and the 64 lowercase hex digits of a root's digest, as
    /// `ordin_tuf::RootPin` writes it.
    fn pin(&self, v: &Value<'_>) -> Result<Digest, Error> {
        let text = self.string(v)?;
        match text.parse::<Digest>() {
            Ok(pin) if pin.algorithm() == Algorithm::Sha256 => Ok(pin),
            _ => Err(self.error(
                &v.span(),
                format!("{text:?} isn't a root pin: it is sha256: and 64 lowercase hex digits"),
            )),
        }
    }

    /// The mirrors, none twice and none the repository's own `url`.
    fn mirrors(&self, t: &Table<'_, '_>, url: &str) -> Result<Vec<String>, Error> {
        let Some(v) = t.get("mirrors") else {
            return Ok(Vec::new());
        };
        let DeValue::Array(items) = v.get_ref() else {
            return Err(self.wrong(v, "an array of URLs"));
        };
        if items.is_empty() {
            return Err(self.error(&v.span(), "mirrors is empty: leave it out instead"));
        }
        if items.len() >= MAX_MIRRORS {
            return Err(self.error(
                &v.span(),
                format!(
                    "a repository is read from at most {MAX_MIRRORS} URLs, its own and its mirrors'"
                ),
            ));
        }
        let mut seen = BTreeSet::from([url.to_owned()]);
        let mut mirrors = Vec::new();
        for item in items.iter() {
            let mirror = self.url(item)?;
            if !seen.insert(mirror.clone()) {
                return Err(self.error(&item.span(), format!("{mirror:?} is listed already")));
            }
            mirrors.push(mirror);
        }
        Ok(mirrors)
    }

    /// A credential file: a path beneath [`AUTH_DIR`], written as it
    /// is, with no `.`, `..`, `//` or trailing `/` in it.
    fn credential(&self, v: &Value<'_>) -> Result<PathBuf, Error> {
        let text = self.string(v)?;
        let bad = |why: &str| self.error(&v.span(), format!("{text:?} {why}"));
        if text.len() > MAX_PATH || text.contains(char::is_control) {
            return Err(bad("isn't a path a credential can be at"));
        }
        let path = Path::new(text);
        let Ok(below) = path.strip_prefix(AUTH_DIR) else {
            return Err(bad(
                "isn't beneath /etc/ordin/auth, where credentials are kept",
            ));
        };
        // `components` drops `.`, doubled and trailing `/`, so a path
        // written plainly is the one it is rebuilt to.
        let plain = below
            .components()
            .all(|c| matches!(c, Component::Normal(_)));
        let rebuilt: PathBuf = path.components().collect();
        if below.as_os_str().is_empty() || !plain || rebuilt.as_os_str() != text {
            return Err(bad("isn't a plain path to a file beneath /etc/ordin/auth"));
        }
        Ok(path.to_path_buf())
    }

    /// What the repository at `url` is read with, from the keys of `t`.
    fn login(&self, t: &Table<'_, '_>, url: &str) -> Result<Option<Login>, Error> {
        let cred = |key| t.get(key).map(|v| self.credential(v)).transpose();
        let token = cred("token-file")?;
        let cert = cred("client-cert")?;
        let key = cred("client-key")?;
        let password = cred("registry-password-file")?;
        let user = t.get("registry-user");
        let web = ["token-file", "client-cert", "client-key"];
        let registry = ["registry-user", "registry-password-file"];
        let first = |keys: &[&str]| keys.iter().find_map(|k| t.get(k));
        if url.starts_with("oci://") {
            if let Some(v) = first(&web) {
                return Err(self.error(
                    &v.span(),
                    "token-file, client-cert and client-key are for a web server, at an https:// URL",
                ));
            }
            return match (user, password) {
                (None, None) => Ok(None),
                (Some(user), Some(password)) => Ok(Some(Login::Registry {
                    user: self.user(user)?,
                    password,
                })),
                _ => Err(self.error(
                    &first(&registry).map_or(t.span.clone(), Value::span),
                    "registry-user and registry-password-file come together",
                )),
            };
        }
        if let Some(v) = first(&registry) {
            return Err(self.error(
                &v.span(),
                "registry-user and registry-password-file are for a registry, at an oci:// URL",
            ));
        }
        let client = match (cert, key) {
            (None, None) => None,
            (Some(cert), Some(key)) => Some((cert, key)),
            _ => {
                return Err(self.error(
                    &first(&["client-cert", "client-key"]).map_or(t.span.clone(), Value::span),
                    "client-cert and client-key come together",
                ));
            }
        };
        if token.is_none() && client.is_none() {
            return Ok(None);
        }
        Ok(Some(Login::Web { token, client }))
    }

    /// A registry's user: a name with no `:`, which basic authentication
    /// would split at, and nothing unprintable.
    fn user(&self, v: &Value<'_>) -> Result<String, Error> {
        let user = self.string(v)?;
        if user.is_empty()
            || user.len() > MAX_USER
            || user.contains(':')
            || user.contains(char::is_control)
        {
            return Err(self.error(
                &v.span(),
                format!(
                    "{user:?} isn't a user: 1 to {MAX_USER} bytes, with no ':' and nothing unprintable"
                ),
            ));
        }
        Ok(user.to_owned())
    }

    fn updates(&self, v: &Value<'_>, repository: &str) -> Result<Updates, Error> {
        let DeValue::Table(entries) = v.get_ref() else {
            return Err(self.wrong(v, "a table, written [updates]"));
        };
        let t = Table {
            entries,
            span: v.span(),
            name: "[updates]",
        };
        for (key, _) in t.entries.iter() {
            let k: &str = key.get_ref();
            if CREDENTIALS.contains(&k) {
                return Err(self.error(
                    &key.span(),
                    format!("[updates] has no key {k:?}: the updates repository is read without credentials"),
                ));
            }
        }
        self.keys(&t, UPDATES)?;
        let url_value = self.required(&t, "url")?;
        let url = self.url(url_value)?;
        if url == repository {
            return Err(self.error(
                &url_value.span(),
                "the updates repository is another repository than the one the packages come from",
            ));
        }
        let pin = self.pin(self.required(&t, "pin")?)?;
        let mirrors = self.mirrors(&t, &url)?;
        Ok(Updates { url, pin, mirrors })
    }
}

impl Repositories {
    /// Reads the text of `/etc/ordin/repository.toml`.
    ///
    /// # Errors
    ///
    /// The first thing in the text that isn't as `REPOSITORY.md` says, and
    /// where it is.
    pub fn parse(text: &str) -> Result<Self, Error> {
        let r = Reader { text };
        if text.len() > MAX_SIZE {
            return Err(r.error(
                &(0..0),
                format!("the file is {} bytes, more than {MAX_SIZE}", text.len()),
            ));
        }
        let doc = DeTable::parse(text).map_err(|e| {
            let span = e.span().unwrap_or(0..0);
            let message: Vec<&str> = e.message().lines().map(str::trim).collect();
            r.error(&span, format!("not valid TOML: {}", message.join("; ")))
        })?;
        let top = Table {
            entries: doc.get_ref(),
            span: doc.span(),
            name: "repository.toml",
        };
        r.keys(&top, TOP)?;
        let url = r.url(r.required(&top, "url")?)?;
        let pin = r.pin(r.required(&top, "pin")?)?;
        let mirrors = r.mirrors(&top, &url)?;
        let login = r.login(&top, &url)?;
        let updates = top.get("updates").map(|v| r.updates(v, &url)).transpose()?;
        Ok(Self {
            repository: Repository {
                url,
                pin,
                mirrors,
                login,
            },
            updates,
        })
    }
}

#[cfg(test)]
mod tests;
