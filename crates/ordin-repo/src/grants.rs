// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! A repository's grants (ORD-301): which signers may publish which
//! names. `FORMAT.md` in this crate defines them, as people write them in
//! TOML and as `grants.json` stores them.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::ops::Range;

use ordin_core::json::{self, Value};
use ordin_sign::{Bundle, Pin, PublicKey, Signature, TrustedRoot};
use toml::Spanned;
use toml::de::{DeTable, DeValue};

use crate::index::{
    FormatError, MAX_KEY, as_array, as_format, as_str, bad, check_size, get, members, object,
    read_canonical, text,
};

/// The format version of grants files.
pub const FORMAT: i64 = 1;
/// The largest grants file, as JSON or as TOML.
pub const MAX_GRANTS: u64 = 1 << 20;
/// The most namespaces.
pub const MAX_NAMESPACES: usize = 1024;
/// The most patterns in a namespace.
pub const MAX_PATTERNS: usize = 1024;
/// The most keys in a namespace, and the most identities.
pub const MAX_SIGNERS: usize = 64;
/// The longest namespace name, in bytes.
pub const MAX_NAME: usize = 64;
/// The longest sigstore identity or issuer, in bytes.
pub const MAX_IDENTITY: usize = 1024;

/// One namespace: what its signers may publish.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Namespace {
    /// Its name, a label for people and errors.
    pub name: String,
    /// What its signers may publish, in order, each once.
    pub provides: Vec<String>,
    /// The keys that sign for it, in order, each once.
    pub keys: Vec<PublicKey>,
    /// The sigstore identities that sign for it, in order of identity,
    /// then issuer, each once.
    pub identities: Vec<Pin>,
}

impl Namespace {
    /// Whether `signer` signs for this namespace.
    #[must_use]
    pub fn lists(&self, signer: &Signer) -> bool {
        match signer {
            Signer::Key(key) => self.keys.contains(key),
            Signer::Identity(pin) => self.identities.contains(pin),
        }
    }
}

/// Who signed a package: a key whose signature verifies, or a sigstore
/// identity whose bundle verifies with it pinned.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Signer {
    /// A plain key.
    Key(PublicKey),
    /// A sigstore identity and its issuer.
    Identity(Pin),
}

impl fmt::Display for Signer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Key(key) => write!(f, "key {key}"),
            Self::Identity(pin) => write!(f, "{} from {}", pin.identity, pin.issuer),
        }
    }
}

/// Whether `pattern` matches `key`: exactly, or by prefix if it ends in
/// `*`.
#[must_use]
pub fn matches(pattern: &str, key: &str) -> bool {
    match pattern.strip_suffix('*') {
        Some(prefix) => key.starts_with(prefix),
        None => pattern == key,
    }
}

/// A repository's grants, checked against every rule of the format.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Grants {
    namespaces: Vec<Namespace>,
}

impl Grants {
    /// The namespaces, in order of name.
    #[must_use]
    pub fn namespaces(&self) -> &[Namespace] {
        &self.namespaces
    }

    /// Whether some namespace that lists `signer` has a pattern matching
    /// `key`.
    #[must_use]
    pub fn grants(&self, signer: &Signer, key: &str) -> bool {
        self.namespaces
            .iter()
            .any(|n| n.lists(signer) && n.provides.iter().any(|p| matches(p, key)))
    }

    /// The first of `keys` that `signer` isn't granted, if any.
    #[must_use]
    pub fn first_ungranted<'k>(&self, signer: &Signer, keys: &'k [String]) -> Option<&'k str> {
        keys.iter()
            .map(String::as_str)
            .find(|k| !self.grants(signer, k))
    }

    /// Checks the rule a publish and a client both apply: one of the
    /// package's signers is granted every key of `keys`, its name and each
    /// atom it provides. Its signers are the key of each signature in
    /// `signatures`, each of which must already have verified, and the
    /// identity of each bundle in `bundles` that these grants pin and that
    /// verifies against `root` with that pin. A bundle is verified only if
    /// its identity would be granted every key. Returns the first signer
    /// that is granted them all.
    ///
    /// # Errors
    ///
    /// No signer is granted every key: why not, for each signer.
    pub fn check_signers(
        &self,
        signatures: &[Signature],
        bundles: &[Bundle],
        keys: &[String],
        root: &TrustedRoot,
    ) -> Result<Signer, String> {
        Self::check_signers_in(&[self], signatures, bundles, keys, root)
    }

    /// Checks the rule of [`Grants::check_signers`] against each of `all`
    /// at once: one of the package's signers must be granted every key of
    /// `keys` by every one of them. An update whose base is in another
    /// repository is checked against its own repository's grants and the
    /// base's repository's, in that order (ORD-341), so only a signer the
    /// base's repository trusts with the name can update it. A bundle's
    /// identity must be in each; an identity is its name and issuer, so it
    /// is the same pin in each.
    ///
    /// # Errors
    ///
    /// `all` is empty, or no signer is granted every key by every one of
    /// them: why not, for each signer.
    pub fn check_signers_in(
        all: &[&Self],
        signatures: &[Signature],
        bundles: &[Bundle],
        keys: &[String],
        root: &TrustedRoot,
    ) -> Result<Signer, String> {
        if all.is_empty() {
            return Err("there are no grants to check its signers against".to_owned());
        }
        // Which grants a message is about: the first are the package's own.
        let of = |i: usize| {
            if i == 0 {
                ""
            } else {
                " of the bases' repository"
            }
        };
        let by = |i: usize| {
            if i == 0 {
                ""
            } else {
                " by the bases' repository"
            }
        };
        // Why `signer` isn't granted every key by every one of `all`.
        let ungranted = |signer: &Signer| {
            all.iter().enumerate().find_map(|(i, grants)| {
                grants
                    .first_ungranted(signer, keys)
                    .map(|key| format!("{signer} isn't granted {key:?}{}", by(i)))
            })
        };
        let mut why = Vec::new();
        for signature in signatures {
            let signer = Signer::Key(signature.key());
            match ungranted(&signer) {
                None => return Ok(signer),
                Some(not) => why.push(not),
            }
        }
        for bundle in bundles {
            let (identity, issuer) = (bundle.identity(), bundle.issuer());
            if let Some(i) = all.iter().position(|g| g.pin(identity, issuer).is_none()) {
                why.push(format!(
                    "{identity} from {issuer} isn't in the grants{}",
                    of(i)
                ));
                continue;
            }
            let pin = Pin {
                identity: identity.to_owned(),
                issuer: issuer.to_owned(),
            };
            let signer = Signer::Identity(pin.clone());
            match ungranted(&signer) {
                Some(not) => why.push(not),
                None => match bundle.verify(root, Some(&pin)) {
                    Ok(()) => return Ok(signer),
                    Err(e) => why.push(format!("{signer}: its bundle doesn't verify: {e}")),
                },
            }
        }
        Err(format!(
            "none of its signers is granted every name it is listed under: {}",
            why.join("; ")
        ))
    }

    /// The identity some namespace lists as `identity` from `issuer`.
    #[must_use]
    pub fn pin(&self, identity: &str, issuer: &str) -> Option<&Pin> {
        self.namespaces
            .iter()
            .flat_map(|n| &n.identities)
            .find(|p| p.identity == identity && p.issuer == issuer)
    }

    /// Grants of `namespaces`, in any order.
    ///
    /// # Errors
    ///
    /// They break a rule of the format: a limit, a name, a pattern or an
    /// identity, something listed twice, or a namespace with no signer.
    pub fn new(mut namespaces: Vec<Namespace>) -> Result<Self, FormatError> {
        for n in &mut namespaces {
            n.provides.sort();
            n.keys.sort();
            n.identities.sort_by(pin_order);
        }
        namespaces.sort_by(|a, b| a.name.cmp(&b.name));
        check(&namespaces).map_err(bad)?;
        Ok(Self { namespaces })
    }

    /// The grants file: canonical JSON.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let namespaces = self
            .namespaces
            .iter()
            .map(|n| {
                object([
                    (
                        "identities",
                        Value::Array(
                            n.identities
                                .iter()
                                .map(|p| {
                                    object([
                                        ("identity", text(&p.identity)),
                                        ("issuer", text(&p.issuer)),
                                    ])
                                })
                                .collect(),
                        ),
                    ),
                    (
                        "keys",
                        Value::Array(n.keys.iter().map(|k| text(&k.to_string())).collect()),
                    ),
                    ("name", text(&n.name)),
                    (
                        "provides",
                        Value::Array(n.provides.iter().map(|p| text(p)).collect()),
                    ),
                ])
            })
            .collect();
        json::canonical(&object([
            ("namespaces", Value::Array(namespaces)),
            ("ordin-repo-grants", Value::Int(FORMAT)),
        ]))
        .into_bytes()
    }

    /// Reads a grants file.
    ///
    /// # Errors
    ///
    /// It is over [`MAX_GRANTS`], isn't canonical JSON, lists anything
    /// out of order, or breaks a rule of the format.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, FormatError> {
        let what = "the grants file";
        check_size(what, bytes.len() as u64, MAX_GRANTS)?;
        let value = read_canonical(bytes, what, bytes.len())?;
        let top = members(&value, what, &["namespaces", "ordin-repo-grants"], &[])?;
        as_format(get(top, "ordin-repo-grants"), what, FORMAT)?;
        let mut namespaces = Vec::new();
        for n in as_array(get(top, "namespaces"), &format!("{what}'s namespaces"))? {
            namespaces.push(namespace_of(n)?);
        }
        let grants = Self::new(namespaces.clone())?;
        if grants.namespaces != namespaces {
            return Err(bad(format!(
                "{what} doesn't list its namespaces, and each one's patterns, keys and identities, in order"
            )));
        }
        Ok(grants)
    }

    /// Reads grants written as TOML: a `[namespace.NAME]` table for each
    /// namespace, with `provides`, and `keys` or `identities` or both.
    ///
    /// # Errors
    ///
    /// It is over [`MAX_GRANTS`], isn't TOML, has a key the format
    /// doesn't, or breaks a rule of the format. The error names the line
    /// and column.
    pub fn from_toml(text: &str) -> Result<Self, FormatError> {
        check_size("the grants", text.len() as u64, MAX_GRANTS)?;
        let r = Toml { text };
        let doc = DeTable::parse(text).map_err(|e| {
            let message: Vec<&str> = e.message().lines().map(str::trim).collect();
            r.error(
                &e.span().unwrap_or(0..0),
                format!("not valid TOML: {}", message.join("; ")),
            )
        })?;
        r.only(doc.get_ref(), "the grants", &["namespace"])?;
        let Some(all) = find(doc.get_ref(), "namespace") else {
            return Err(r.error(
                &(0..0),
                "the grants have a [namespace.NAME] table for each namespace",
            ));
        };
        let all = r.table(all, "namespace")?;
        let mut namespaces = Vec::new();
        for (name, value) in all.iter() {
            let name: &str = name.get_ref();
            let what = format!("namespace {name:?}");
            let t = r.table(value, &what)?;
            r.only(t, &what, &["identities", "keys", "provides"])?;
            let provides = find(t, "provides")
                .ok_or_else(|| r.error(&value.span(), format!("{what} has no provides")))?;
            let provides = r.strings(provides, &format!("{what}'s provides"))?;
            let keys = match find(t, "keys") {
                Some(v) => r
                    .strings(v, &format!("{what}'s keys"))?
                    .into_iter()
                    .map(|(k, span)| {
                        k.parse::<PublicKey>()
                            .map_err(|e| r.error(&span, format!("{what}'s keys: {e}")))
                    })
                    .collect::<Result<_, _>>()?,
                None => Vec::new(),
            };
            let identities = match find(t, "identities") {
                Some(v) => r.identities(v, &what)?,
                None => Vec::new(),
            };
            let namespace = Namespace {
                name: name.to_owned(),
                provides: provides.into_iter().map(|(p, _)| p).collect(),
                keys,
                identities,
            };
            check_namespace(&namespace)
                .map_err(|why| r.error(&value.span(), format!("{what}: {why}")))?;
            namespaces.push(namespace);
        }
        Self::new(namespaces)
    }
}

/// The order identities are listed in.
fn pin_order(a: &Pin, b: &Pin) -> std::cmp::Ordering {
    (&a.identity, &a.issuer).cmp(&(&b.identity, &b.issuer))
}

/// The first value listed twice in `items`, which are in order.
fn twice<T: PartialEq>(items: &[T]) -> Option<&T> {
    items.windows(2).find(|w| w[0] == w[1]).map(|w| &w[1])
}

/// Checks a namespace name: 1 to [`MAX_NAME`] bytes of lowercase letters,
/// digits and `-`, starting with a letter or digit.
fn check_name(name: &str) -> Result<(), String> {
    let first_ok = name
        .bytes()
        .next()
        .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
    let rest_ok = name
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    if name.len() > MAX_NAME || !first_ok || !rest_ok {
        return Err(format!(
            "{name:?} isn't a namespace name: 1 to {MAX_NAME} bytes of lowercase letters, digits and -, starting with a letter or digit"
        ));
    }
    Ok(())
}

/// Checks a pattern: 1 to [`MAX_KEY`] bytes, with `*` only at the end.
fn check_pattern(pattern: &str) -> Result<(), String> {
    let star = pattern.find('*');
    if pattern.is_empty() || pattern.len() > MAX_KEY {
        return Err(format!(
            "a pattern of {} bytes; a pattern is 1 to {MAX_KEY}",
            pattern.len()
        ));
    }
    if star.is_some_and(|at| at + 1 != pattern.len()) {
        return Err(format!("{pattern:?} has a * that isn't its last character"));
    }
    Ok(())
}

/// Checks one namespace, whose lists are in order.
fn check_namespace(n: &Namespace) -> Result<(), String> {
    check_name(&n.name)?;
    if n.provides.is_empty() || n.provides.len() > MAX_PATTERNS {
        return Err(format!(
            "{} patterns; a namespace has 1 to {MAX_PATTERNS}",
            n.provides.len()
        ));
    }
    for p in &n.provides {
        check_pattern(p)?;
    }
    if n.keys.len() > MAX_SIGNERS || n.identities.len() > MAX_SIGNERS {
        return Err(format!(
            "{} keys and {} identities; a namespace has at most {MAX_SIGNERS} of each",
            n.keys.len(),
            n.identities.len()
        ));
    }
    if n.keys.is_empty() && n.identities.is_empty() {
        return Err("no key or identity signs for it".to_owned());
    }
    for pin in &n.identities {
        for (field, value) in [("identity", &pin.identity), ("issuer", &pin.issuer)] {
            if value.is_empty() || value.len() > MAX_IDENTITY {
                return Err(format!(
                    "an {field} of {} bytes; it is 1 to {MAX_IDENTITY}",
                    value.len()
                ));
            }
        }
    }
    if let Some(p) = twice(&n.provides) {
        return Err(format!("the pattern {p:?} is listed twice"));
    }
    if let Some(k) = twice(&n.keys) {
        return Err(format!("the key {k} is listed twice"));
    }
    if let Some(p) = twice(&n.identities) {
        return Err(format!(
            "the identity {} from {} is listed twice",
            p.identity, p.issuer
        ));
    }
    Ok(())
}

/// Checks every namespace, which are in order of name.
fn check(namespaces: &[Namespace]) -> Result<(), String> {
    if namespaces.is_empty() || namespaces.len() > MAX_NAMESPACES {
        return Err(format!(
            "the grants have {} namespaces; they have 1 to {MAX_NAMESPACES}",
            namespaces.len()
        ));
    }
    for n in namespaces {
        check_namespace(n).map_err(|why| format!("namespace {:?}: {why}", n.name))?;
    }
    let names: Vec<&String> = namespaces.iter().map(|n| &n.name).collect();
    if let Some(name) = twice(&names) {
        return Err(format!("the namespace {name:?} is listed twice"));
    }
    Ok(())
}

/// One namespace of a grants file.
fn namespace_of(value: &Value) -> Result<Namespace, FormatError> {
    let what = "a namespace";
    let m = members(
        value,
        what,
        &["identities", "keys", "name", "provides"],
        &[],
    )?;
    let name = as_str(get(m, "name"), what)?.to_owned();
    let what = format!("namespace {name:?}");
    let strings = |key: &str| -> Result<Vec<String>, FormatError> {
        as_array(get(m, key), &format!("{what}'s {key}"))?
            .iter()
            .map(|v| as_str(v, &format!("one of {what}'s {key}")).map(str::to_owned))
            .collect()
    };
    let keys = strings("keys")?
        .iter()
        .map(|k| {
            let key: PublicKey = k.parse().map_err(|e| bad(format!("{what}'s keys: {e}")))?;
            Ok(key)
        })
        .collect::<Result<_, FormatError>>()?;
    let identities = as_array(get(m, "identities"), &format!("{what}'s identities"))?
        .iter()
        .map(|v| {
            let w = format!("an identity of {what}");
            let p = members(v, &w, &["identity", "issuer"], &[])?;
            Ok(Pin {
                identity: as_str(get(p, "identity"), &w)?.to_owned(),
                issuer: as_str(get(p, "issuer"), &w)?.to_owned(),
            })
        })
        .collect::<Result<_, FormatError>>()?;
    Ok(Namespace {
        name,
        provides: strings("provides")?,
        keys,
        identities,
    })
}

type Span = Range<usize>;

/// Reading grants written as TOML, with errors that name the line and
/// column.
struct Toml<'t> {
    text: &'t str,
}

/// `table[key]`.
fn find<'a, 'i>(table: &'a DeTable<'i>, key: &str) -> Option<&'a Spanned<DeValue<'i>>> {
    table
        .iter()
        .find(|(k, _)| {
            let k: &str = k.get_ref();
            k == key
        })
        .map(|(_, v)| v)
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

impl Toml<'_> {
    fn error(&self, span: &Span, message: impl fmt::Display) -> FormatError {
        let before = &self.text[..self.text.floor_char_boundary(span.start)];
        let line = before.matches('\n').count() + 1;
        let column = before.rsplit('\n').next().unwrap_or("").chars().count() + 1;
        bad(format!("line {line}, column {column}: {message}"))
    }

    fn wrong(&self, v: &Spanned<DeValue<'_>>, expected: &str) -> FormatError {
        self.error(
            &v.span(),
            format!("expected {expected}, found {}", kind(v.get_ref())),
        )
    }

    /// Refuses a key of `table` that `allowed` doesn't list.
    fn only(&self, table: &DeTable<'_>, what: &str, allowed: &[&str]) -> Result<(), FormatError> {
        for (key, _) in table.iter() {
            let k: &str = key.get_ref();
            if !allowed.contains(&k) {
                return Err(self.error(
                    &key.span(),
                    format!(
                        "{k:?} isn't a key of {what}; expected {}",
                        allowed.join(", ")
                    ),
                ));
            }
        }
        Ok(())
    }

    fn table<'a, 'i>(
        &self,
        v: &'a Spanned<DeValue<'i>>,
        what: &str,
    ) -> Result<&'a DeTable<'i>, FormatError> {
        match v.get_ref() {
            DeValue::Table(t) => Ok(t),
            _ => Err(self.wrong(v, &format!("a table for {what}"))),
        }
    }

    /// An array of strings, each with where it is, holding nothing twice.
    fn strings(
        &self,
        v: &Spanned<DeValue<'_>>,
        what: &str,
    ) -> Result<Vec<(String, Span)>, FormatError> {
        let DeValue::Array(items) = v.get_ref() else {
            return Err(self.wrong(v, &format!("an array of strings for {what}")));
        };
        let mut seen = BTreeSet::new();
        let mut out = Vec::new();
        for item in items {
            let DeValue::String(s) = item.get_ref() else {
                return Err(self.wrong(item, &format!("a string in {what}")));
            };
            if !seen.insert(s.to_string()) {
                return Err(self.error(&item.span(), format!("{what} lists {s:?} twice")));
            }
            out.push((s.to_string(), item.span()));
        }
        Ok(out)
    }

    /// A namespace's identities: `{ identity = …, issuer = … }` tables.
    fn identities(&self, v: &Spanned<DeValue<'_>>, what: &str) -> Result<Vec<Pin>, FormatError> {
        let what = format!("{what}'s identities");
        let DeValue::Array(items) = v.get_ref() else {
            return Err(self.wrong(v, &format!("an array of tables for {what}")));
        };
        let mut seen = BTreeMap::new();
        for item in items {
            let t = self.table(item, &what)?;
            self.only(t, &what, &["identity", "issuer"])?;
            let field = |key: &str| match find(t, key) {
                Some(f) => match f.get_ref() {
                    DeValue::String(s) => Ok(s.to_string()),
                    _ => Err(self.wrong(f, &format!("a string for {key}"))),
                },
                None => {
                    Err(self.error(&item.span(), format!("an identity in {what} has no {key}")))
                }
            };
            let pin = Pin {
                identity: field("identity")?,
                issuer: field("issuer")?,
            };
            let key = (pin.identity.clone(), pin.issuer.clone());
            if seen.insert(key, pin).is_some() {
                return Err(self.error(
                    &item.span(),
                    format!("{what} has one identity and issuer twice"),
                ));
            }
        }
        Ok(seen.into_values().collect())
    }
}

#[cfg(test)]
mod tests;
