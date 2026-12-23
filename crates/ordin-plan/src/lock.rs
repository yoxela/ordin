// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! The lock: what a resolution chose, and why. `LOCK.md` is the
//! reference for the format.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::str::FromStr;

use ordin_core::json::{self, Value};
use ordin_core::{Arch, Atom, Digest, Facet, PackageName};
use ordin_depexpr::Expr;
use ordin_version::Version;

use crate::error::{Error, ErrorKind};
use crate::json::{
    Obj, R, array, canonical, check_size, expr, list, map, parsed, put, rule, s, string, strings,
};

/// The format's major version.
pub const FORMAT: i64 = 1;

/// The largest lock, in bytes.
pub const MAX_SIZE: usize = 16 << 20;

/// What a resolution chose, and why.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Lock {
    /// The machine it was resolved for: `x86_64` or `aarch64`.
    pub arch: Arch,
    /// What was asked for.
    pub request: Vec<Expr>,
    /// The snapshot the packages came from, if they came from a
    /// repository.
    pub snapshot: Option<Snapshot>,
    /// The preference policy, beyond the default.
    pub policy: Policy,
    /// Every package, one per name.
    pub packages: Vec<Package>,
    /// Every requirement more than one package could have satisfied, and
    /// what satisfied it.
    pub choices: Vec<Choice>,
    /// Every recommend and supplement that installed something or was
    /// skipped, and which.
    pub soft: Vec<Soft>,
}

/// A repository's snapshot: everything the packages were chosen from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Snapshot {
    /// Its name: the UTC time it was published, `20261206T164012Z`.
    pub name: String,
    /// The SHA-256 digest of its index file, which fixes every package in
    /// it.
    pub index: Digest,
}

/// Reads the snapshot `v`, at `path`: a lock's, or one a plan is bound
/// to.
pub(crate) fn decode_snapshot(v: &Value, path: &str) -> R<Snapshot> {
    let mut e = Obj::new(v, path)?;
    let (name, np) = e.req("name")?;
    let name = string(name, &np)?;
    if !snapshot_name(name) {
        return rule(
            &np,
            "a snapshot's name is a UTC time such as 20261206T164012Z",
        );
    }
    let (index, ip) = e.req("index")?;
    let index: Digest = canonical(index, &ip)?;
    if index.algorithm() != ordin_core::Algorithm::Sha256 {
        return rule(&ip, "an index file is named by its SHA-256 digest");
    }
    e.finish()?;
    Ok(Snapshot {
        name: name.to_owned(),
        index,
    })
}

/// Whether `name` is written as a snapshot's name is: eight digits, `T`,
/// six digits and `Z`.
fn snapshot_name(name: &str) -> bool {
    name.len() == 16
        && name.bytes().enumerate().all(|(i, b)| match i {
            8 => b == b'T',
            15 => b == b'Z',
            _ => b.is_ascii_digit(),
        })
}

/// A recommend or supplement, and what came of it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Soft {
    /// The package that wrote it: the recommending package, or the
    /// supplementing one.
    pub by: PackageName,
    /// Which relationship it is.
    pub kind: SoftKind,
    /// The expression written: what is recommended, or what the package
    /// supplements.
    pub requires: Expr,
    /// What came of it.
    pub result: SoftResult,
}

/// One resolved package.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Package {
    /// Its name.
    pub name: PackageName,
    /// Its version.
    pub version: Version,
    /// What it runs on: the lock's machine or `noarch`.
    pub arch: Arch,
    /// Its identity: the BLAKE3 digest of its manifest.
    pub manifest: Digest,
    /// The facets installed.
    pub facets: BTreeSet<Facet>,
}

/// The preference policy, beyond its fixed order of rules.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Policy {
    /// For a requirement on an atom that several packages provide, the
    /// package to try first: `prefer cap:mta = postfix`.
    pub prefer: BTreeMap<Atom, PackageName>,
}

/// A requirement with alternatives, and the one that was taken.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Choice {
    /// The package the requirement came from; `None` for the request.
    pub by: Option<PackageName>,
    /// The requirement: an `or` group, or an atom several packages
    /// provide.
    pub requires: Expr,
    /// What was taken.
    pub chose: Chosen,
    /// The rule that decided it.
    pub reason: Reason,
}

/// What a choice took: a package, or a branch of an `or` group that is
/// more than one requirement (`b and c`, `not d`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Chosen {
    /// A package.
    Package(PackageName),
    /// A compound branch.
    Branch(Expr),
}

impl fmt::Display for Chosen {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Package(name) => write!(f, "{name}"),
            Self::Branch(expr) => write!(f, "{expr}"),
        }
    }
}

macro_rules! words {
    ($(#[$meta:meta])* $name:ident { $($(#[$vmeta:meta])* $variant:ident = $text:literal,)+ }) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub enum $name {
            $($(#[$vmeta])* $variant,)+
        }

        impl $name {
            /// Every value, in order.
            pub const ALL: &[Self] = &[$(Self::$variant,)+];

            /// The value as written.
            #[must_use]
            pub fn as_str(self) -> &'static str {
                match self {
                    $(Self::$variant => $text,)+
                }
            }
        }

        impl FromStr for $name {
            type Err = String;

            fn from_str(text: &str) -> Result<Self, String> {
                match text {
                    $($text => Ok(Self::$variant),)+
                    _ => Err(format!(
                        "{text:?} isn't one of {}",
                        Self::ALL.iter().map(|v| v.as_str()).collect::<Vec<_>>().join(", ")
                    )),
                }
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(self.as_str())
            }
        }
    };
}

words! {
    /// A soft relationship.
    SoftKind {
        /// "Install this too, if it can be."
        Recommends = "recommends",
        /// "Install me when this is present."
        Supplements = "supplements",
    }
}

words! {
    /// What came of a recommend or supplement.
    SoftResult {
        /// It was installed, with what it needs.
        Installed = "installed",
        /// Nothing that meets it can be installed at all, even on its own:
        /// nothing provides it, or what does can't be installed.
        Missing = "missing",
        /// It can't be installed without breaking or changing what the
        /// hard requirements chose.
        Conflicts = "conflicts",
    }
}

/// The order soft entries are kept in: by package, then kind, then
/// expression text.
fn soft_order(a: &Soft, b: &Soft) -> Ordering {
    a.by.cmp(&b.by)
        .then_with(|| a.kind.cmp(&b.kind))
        .then_with(|| a.requires.to_string().cmp(&b.requires.to_string()))
}

words! {
    /// The rule of the preference policy that decided a choice.
    Reason {
        /// Only one alternative could be installed at all.
        Only = "only",
        /// The policy names it for this atom (`prefer`).
        Prefer = "prefer",
        /// It was already installed.
        Installed = "installed",
        /// The level names it.
        Level = "level",
        /// Its repository has the higher priority.
        Priority = "priority",
        /// Something else needed it anyway, so it adds no package.
        Present = "present",
        /// It is written first in its `or` group.
        Order = "order",
        /// It sorts first.
        Lexical = "lexical",
        /// Every alternative ranked before it couldn't be installed with
        /// the rest.
        Fallback = "fallback",
    }
}

/// The order choices are kept in: the request's first, then by package,
/// then by requirement text.
fn choice_order(a: &Choice, b: &Choice) -> Ordering {
    a.by.cmp(&b.by)
        .then_with(|| a.requires.to_string().cmp(&b.requires.to_string()))
}

impl Lock {
    /// The lock's canonical bytes, after checking every rule of the format.
    ///
    /// # Errors
    ///
    /// Returns the first rule the lock breaks, and where.
    pub fn to_canonical_bytes(&self) -> Result<Vec<u8>, Error> {
        let text = json::canonical(&self.encode());
        check_size(text.len(), MAX_SIZE)?;
        let decoded = decode(
            &json::parse(&text).map_err(|e| Error::whole(ErrorKind::Json(e.0)))?,
            "",
        )?;
        // Encoding sorts every set, so the decoded lock can differ from
        // this one only in order; a lock is held to its sorted form.
        if decoded != *self {
            return Err(Error::whole(ErrorKind::Rule(
                "sets must be sorted and hold no duplicates".to_owned(),
            )));
        }
        Ok(text.into_bytes())
    }

    /// The lock's identity: the BLAKE3 digest of its canonical bytes.
    ///
    /// # Errors
    ///
    /// Returns the first rule the lock breaks, and where.
    pub fn digest(&self) -> Result<Digest, Error> {
        self.to_canonical_bytes().map(|b| Digest::blake3(&b))
    }

    /// Reads a lock. The bytes must be its canonical encoding already.
    /// Returns the lock and its identity.
    ///
    /// # Errors
    ///
    /// Returns the first rule the bytes break, and where.
    pub fn from_bytes(bytes: &[u8]) -> Result<(Self, Digest), Error> {
        check_size(bytes.len(), MAX_SIZE)?;
        let text = std::str::from_utf8(bytes).map_err(|_| Error::whole(ErrorKind::NotUtf8))?;
        let value = json::parse(text).map_err(|e| Error::whole(ErrorKind::Json(e.0)))?;
        let lock = decode(&value, "")?;
        let encoded = json::canonical(&lock.encode());
        if encoded != text {
            return Err(Error::whole(ErrorKind::NotCanonical {
                at: json::first_difference(text.as_bytes(), encoded.as_bytes()),
            }));
        }
        Ok((lock, Digest::blake3(bytes)))
    }

    pub(crate) fn encode(&self) -> Value {
        let mut o = BTreeMap::new();
        o.insert("lock".to_owned(), Value::Int(FORMAT));
        o.insert("arch".to_owned(), s(self.arch));
        let mut request: Vec<String> = self.request.iter().map(ToString::to_string).collect();
        request.sort();
        request.dedup();
        put(&mut o, "request", strings(request));
        if let Some(snapshot) = &self.snapshot {
            let mut e = BTreeMap::new();
            e.insert("index".to_owned(), s(snapshot.index));
            e.insert("name".to_owned(), s(&snapshot.name));
            o.insert("snapshot".to_owned(), Value::Object(e));
        }
        if !self.policy.prefer.is_empty() {
            let prefer = self
                .policy
                .prefer
                .iter()
                .map(|(atom, name)| (atom.to_string(), s(name)))
                .collect();
            let mut policy = BTreeMap::new();
            policy.insert("prefer".to_owned(), Value::Object(prefer));
            o.insert("policy".to_owned(), Value::Object(policy));
        }
        let mut packages: Vec<&Package> = self.packages.iter().collect();
        packages.sort_by(|a, b| a.name.cmp(&b.name));
        put(
            &mut o,
            "packages",
            list(packages.into_iter().map(|p| {
                let mut e = BTreeMap::new();
                e.insert("name".to_owned(), s(&p.name));
                e.insert("version".to_owned(), s(&p.version));
                e.insert("arch".to_owned(), s(p.arch));
                e.insert("manifest".to_owned(), s(p.manifest));
                put(
                    &mut e,
                    "facets",
                    strings(p.facets.iter().map(ToString::to_string).collect()),
                );
                Value::Object(e)
            })),
        );
        let mut choices: Vec<&Choice> = self.choices.iter().collect();
        choices.sort_by(|a, b| choice_order(a, b));
        put(
            &mut o,
            "choices",
            list(choices.into_iter().map(|c| {
                let mut e = BTreeMap::new();
                if let Some(by) = &c.by {
                    e.insert("by".to_owned(), s(by));
                }
                e.insert("requires".to_owned(), s(&c.requires));
                e.insert("chose".to_owned(), s(&c.chose));
                e.insert("reason".to_owned(), s(c.reason));
                Value::Object(e)
            })),
        );
        let mut soft: Vec<&Soft> = self.soft.iter().collect();
        soft.sort_by(|a, b| soft_order(a, b));
        put(
            &mut o,
            "soft",
            list(soft.into_iter().map(|x| {
                let mut e = BTreeMap::new();
                e.insert("by".to_owned(), s(&x.by));
                e.insert("kind".to_owned(), s(x.kind));
                e.insert("requires".to_owned(), s(&x.requires));
                e.insert("result".to_owned(), s(x.result));
                Value::Object(e)
            })),
        );
        Value::Object(o)
    }
}

/// Reads the lock `v`, which is at `path` of what holds it: the root of
/// a lock's own bytes, or a plan's `lock`.
pub(crate) fn decode(v: &Value, path: &str) -> R<Lock> {
    let mut o = Obj::new(v, path)?;
    let (format, p) = o.req("lock")?;
    if *format != Value::Int(FORMAT) {
        return rule(&p, format!("this reader reads lock format {FORMAT} only"));
    }
    let (arch, p) = o.req("arch")?;
    let arch: Arch = parsed(arch, &p)?;
    if arch == Arch::Noarch {
        return rule(&p, "a lock is for x86_64 or aarch64, not noarch");
    }
    let mut request = Vec::new();
    if let Some((v, p)) = o.opt("request") {
        let mut last: Option<String> = None;
        for (i, item) in array(v, &p)?.iter().enumerate() {
            let at = format!("{p}[{i}]");
            let e = expr(item, &at)?;
            let text = e.to_string();
            if last.as_ref().is_some_and(|l| *l >= text) {
                return rule(&at, "the request must be sorted, without duplicates");
            }
            last = Some(text);
            request.push(e);
        }
    }
    let snapshot = match o.opt("snapshot") {
        None => None,
        Some((v, p)) => Some(decode_snapshot(v, &p)?),
    };
    let mut policy = Policy::default();
    if let Some((v, p)) = o.opt("policy") {
        let mut po = Obj::new(v, &p)?;
        let (prefer, pp) = po.req("prefer")?;
        for (key, name) in map(prefer, &pp)? {
            let at = format!("{pp}.{key}");
            let atom: Atom = key.parse().map_err(|e: ordin_core::Error| {
                Error::at(&at, ErrorKind::Invalid(e.to_string()))
            })?;
            policy.prefer.insert(atom, canonical(name, &at)?);
        }
        po.finish()?;
    }
    let mut packages: Vec<Package> = Vec::new();
    if let Some((v, p)) = o.opt("packages") {
        for (i, item) in array(v, &p)?.iter().enumerate() {
            let at = format!("{p}[{i}]");
            let mut e = Obj::new(item, &at)?;
            let (name, np) = e.req("name")?;
            let name: PackageName = canonical(name, &np)?;
            if packages.last().is_some_and(|last| last.name >= name) {
                return rule(&np, "packages must be sorted by name, one per name");
            }
            let (version, vp) = e.req("version")?;
            let version: Version = canonical(version, &vp)?;
            let (parch, ap) = e.req("arch")?;
            let parch: Arch = parsed(parch, &ap)?;
            if parch != arch && parch != Arch::Noarch {
                return rule(&ap, format!("a package for {parch} in a lock for {arch}"));
            }
            let (manifest, mp) = e.req("manifest")?;
            let manifest: Digest = canonical(manifest, &mp)?;
            if manifest.algorithm() != ordin_core::Algorithm::Blake3 {
                return rule(&mp, "a package's identity is a BLAKE3 digest");
            }
            let mut facets = BTreeSet::new();
            if let Some((v, fp)) = e.opt("facets") {
                for (j, f) in array(v, &fp)?.iter().enumerate() {
                    let at = format!("{fp}[{j}]");
                    let facet: Facet = canonical(f, &at)?;
                    if facets.last().is_some_and(|last: &Facet| *last >= facet) {
                        return rule(&at, "facets must be sorted, without duplicates");
                    }
                    facets.insert(facet);
                }
            }
            e.finish()?;
            packages.push(Package {
                name,
                version,
                arch: parch,
                manifest,
                facets,
            });
        }
    }
    let names: BTreeSet<&PackageName> = packages.iter().map(|p| &p.name).collect();
    let mut choices: Vec<Choice> = Vec::new();
    if let Some((v, p)) = o.opt("choices") {
        for (i, item) in array(v, &p)?.iter().enumerate() {
            let at = format!("{p}[{i}]");
            let mut e = Obj::new(item, &at)?;
            let by = match e.opt("by") {
                None => None,
                Some((v, bp)) => {
                    let by: PackageName = canonical(v, &bp)?;
                    if !names.contains(&by) {
                        return rule(&bp, format!("{by} isn't one of the lock's packages"));
                    }
                    Some(by)
                }
            };
            let (requires, rp) = e.req("requires")?;
            let requires = expr(requires, &rp)?;
            if !matches!(requires, Expr::Or(_) | Expr::Req(_)) {
                return rule(&rp, "a choice is for an 'or' group or one atom");
            }
            let (chose, cp) = e.req("chose")?;
            let chose = chosen(chose, &cp)?;
            if let Chosen::Package(name) = &chose
                && !names.contains(name)
            {
                return rule(&cp, format!("{name} isn't one of the lock's packages"));
            }
            let (reason, sp) = e.req("reason")?;
            let reason: Reason = parsed(reason, &sp)?;
            e.finish()?;
            let choice = Choice {
                by,
                requires,
                chose,
                reason,
            };
            if choices
                .last()
                .is_some_and(|last| choice_order(last, &choice) != Ordering::Less)
            {
                return rule(
                    &at,
                    "choices must be sorted by package and requirement, one per requirement",
                );
            }
            choices.push(choice);
        }
    }
    let mut soft: Vec<Soft> = Vec::new();
    if let Some((v, p)) = o.opt("soft") {
        for (i, item) in array(v, &p)?.iter().enumerate() {
            let at = format!("{p}[{i}]");
            let mut e = Obj::new(item, &at)?;
            let (by, bp) = e.req("by")?;
            let by: PackageName = canonical(by, &bp)?;
            let (kind, kp) = e.req("kind")?;
            let kind: SoftKind = parsed(kind, &kp)?;
            let (requires, rp) = e.req("requires")?;
            let requires = expr(requires, &rp)?;
            let (result, sp) = e.req("result")?;
            let result: SoftResult = parsed(result, &sp)?;
            e.finish()?;
            // A recommending package is installed, and so is a
            // supplementing one exactly when it was installed.
            let installed = kind == SoftKind::Recommends || result == SoftResult::Installed;
            if installed && !names.contains(&by) {
                return rule(&bp, format!("{by} isn't one of the lock's packages"));
            }
            if !installed && names.contains(&by) {
                return rule(&bp, format!("{by} is installed, so it wasn't skipped"));
            }
            let entry = Soft {
                by,
                kind,
                requires,
                result,
            };
            if soft
                .last()
                .is_some_and(|last| soft_order(last, &entry) != Ordering::Less)
            {
                return rule(
                    &at,
                    "soft entries must be sorted by package, kind and expression, one each",
                );
            }
            soft.push(entry);
        }
    }
    o.finish()?;
    Ok(Lock {
        arch,
        request,
        snapshot,
        policy,
        packages,
        choices,
        soft,
    })
}

/// A package name, or a compound branch in its canonical text.
fn chosen(v: &Value, path: &str) -> R<Chosen> {
    let text = string(v, path)?;
    if let Ok(name) = text.parse::<PackageName>() {
        return Ok(Chosen::Package(name));
    }
    match expr(v, path)? {
        Expr::Req(_) => rule(
            path,
            "a single requirement isn't a branch; name the package that met it",
        ),
        e => Ok(Chosen::Branch(e)),
    }
}

#[cfg(test)]
mod tests;
