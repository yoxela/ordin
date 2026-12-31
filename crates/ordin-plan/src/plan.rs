// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! A plan: what a change would do to a host, bound to what it was made
//! against, and the diff of two locks it is made from. `PLAN.md` is the
//! reference for the format.

use std::collections::{BTreeMap, BTreeSet};

use ordin_core::json::{self, MAX_INT, Value};
use ordin_core::{Algorithm, Arch, Digest, Facet, PackageName};
use ordin_depexpr::Expr;
use ordin_version::Version;

use crate::error::{Error, ErrorKind};
use crate::json::{
    Obj, R, array, canonical, check_size, expr, parsed, put, rule, s, string, strings, wrong,
};
use crate::lock::{self, Lock, Package, Snapshot};

/// The plan format's major version.
pub const PLAN_FORMAT: i64 = 1;

/// The largest plan, in bytes: a whole lock, and the changes besides.
pub const MAX_PLAN_SIZE: usize = 32 << 20;

/// The most signatures a plan lists for one package: as many signatures
/// and sigstore bundles as a `.ordin` file may carry.
pub const MAX_SIGNATURES: usize = 64;

/// What a change would do to a host: the lock it would install, how that
/// differs from the lock installed now, what was asked for, and what the
/// plan is bound to. Its identity is the BLAKE3 digest of its canonical
/// bytes, and applying it names only that digest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Plan {
    /// What was asked for.
    pub request: Request,
    /// Where the change applies.
    pub scope: Scope,
    /// The generation it was made from, which must still be current when
    /// it is applied.
    pub from: Start,
    /// The lock it would install.
    pub lock: Lock,
    /// How each package changes from the lock installed now, by name. A
    /// package that stays as it is isn't listed.
    pub changes: Vec<Change>,
    /// The repository the packages were chosen from, as it was checked.
    pub repository: Bound,
    /// The repository updates were looked for in (ORD-341), if there was
    /// one.
    pub updates: Option<Bound>,
    /// The signatures of each package of the lock, by its manifest's
    /// digest: the BLAKE3 digest of every signature and sigstore bundle it
    /// carried when it was checked. Applying the plan keeps exactly these
    /// with each package it adds.
    pub signatures: BTreeMap<Digest, BTreeSet<Digest>>,
    /// When it may no longer be applied: seconds since 1970-01-01T00:00:00
    /// UTC.
    pub expires: i64,
}

/// What a plan was asked to do.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Request {
    /// Install what these require, beside what is installed.
    Install(Vec<Expr>),
    /// Remove these packages.
    Remove(BTreeSet<PackageName>),
    /// Take the newest of these packages the repository offers, or of
    /// every package if there are none.
    Update(BTreeSet<PackageName>),
}

/// Where a change applies. Only the system for now; a user's or a
/// project directory's come later.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scope {
    /// The whole host.
    System,
}

/// The generation a plan was made from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Start {
    /// Its number.
    pub generation: u64,
    /// The identity of its record.
    pub digest: Digest,
    /// The identity of its lock.
    pub lock: Digest,
}

/// How one package changes: what it was, what it becomes, or both.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Change {
    /// Its name.
    pub name: PackageName,
    /// What is installed now; none for a package being added.
    pub from: Option<Side>,
    /// What it becomes; none for a package being removed.
    pub to: Option<Side>,
}

/// A package on one side of a change.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Side {
    /// Its version.
    pub version: Version,
    /// What it runs on.
    pub arch: Arch,
    /// Its identity: the BLAKE3 digest of its manifest.
    pub manifest: Digest,
    /// The facets installed.
    pub facets: BTreeSet<Facet>,
}

/// A repository, as a plan's packages were checked against it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bound {
    /// Its URL: `https://` or `oci://`.
    pub url: String,
    /// The versions of its signed metadata that were trusted.
    pub versions: RoleVersions,
    /// Its current snapshot.
    pub snapshot: Snapshot,
}

/// The versions of a repository's top-level TUF roles.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RoleVersions {
    /// `root`.
    pub root: u64,
    /// `targets`.
    pub targets: u64,
    /// `snapshot`.
    pub snapshot: u64,
    /// `timestamp`.
    pub timestamp: u64,
}

impl Side {
    /// A lock's package, as one side of a change.
    #[must_use]
    pub fn of(package: &Package) -> Self {
        Self {
            version: package.version.clone(),
            arch: package.arch,
            manifest: package.manifest,
            facets: package.facets.clone(),
        }
    }
}

/// How the packages of `new` differ from those of `old`, by name, sorted:
/// each package added, removed, or changed in its version, machine,
/// manifest or facets. A package that stays as it is isn't listed.
#[must_use]
pub fn diff(old: &Lock, new: &Lock) -> Vec<Change> {
    let sides = |lock: &Lock| -> BTreeMap<PackageName, Side> {
        lock.packages
            .iter()
            .map(|p| (p.name.clone(), Side::of(p)))
            .collect()
    };
    let before = sides(old);
    let after = sides(new);
    let names: BTreeSet<&PackageName> = before.keys().chain(after.keys()).collect();
    names
        .into_iter()
        .filter_map(|name| {
            let from = before.get(name).cloned();
            let to = after.get(name).cloned();
            (from != to).then(|| Change {
                name: name.clone(),
                from,
                to,
            })
        })
        .collect()
}

impl Plan {
    /// The plan's canonical bytes, after checking every rule of the
    /// format.
    ///
    /// # Errors
    ///
    /// Returns the first rule the plan breaks, and where.
    pub fn to_canonical_bytes(&self) -> Result<Vec<u8>, Error> {
        let text = json::canonical(&encode(self)?);
        check_size(text.len(), MAX_PLAN_SIZE)?;
        let value = json::parse(&text).map_err(|e| Error::whole(ErrorKind::Json(e.0)))?;
        let decoded = decode(&value)?;
        // Encoding sorts every set, so the decoded plan can differ from
        // this one only in order; a plan is held to its sorted form.
        if decoded != *self {
            return Err(Error::whole(ErrorKind::Rule(
                "sets must be sorted and hold no duplicates".to_owned(),
            )));
        }
        Ok(text.into_bytes())
    }

    /// The plan's identity: the BLAKE3 digest of its canonical bytes.
    ///
    /// # Errors
    ///
    /// Returns the first rule the plan breaks, and where.
    pub fn digest(&self) -> Result<Digest, Error> {
        self.to_canonical_bytes().map(|b| Digest::blake3(&b))
    }

    /// Reads a plan, which must be its canonical bytes already, and
    /// returns it with its identity.
    ///
    /// # Errors
    ///
    /// Returns the first rule the bytes break, and where.
    pub fn from_bytes(bytes: &[u8]) -> Result<(Self, Digest), Error> {
        check_size(bytes.len(), MAX_PLAN_SIZE)?;
        let text = std::str::from_utf8(bytes).map_err(|_| Error::whole(ErrorKind::NotUtf8))?;
        let value = json::parse(text).map_err(|e| Error::whole(ErrorKind::Json(e.0)))?;
        let plan = decode(&value)?;
        let again = json::canonical(&encode(&plan)?);
        if again != text {
            return Err(Error::whole(ErrorKind::NotCanonical {
                at: json::first_difference(text.as_bytes(), again.as_bytes()),
            }));
        }
        Ok((plan, Digest::blake3(bytes)))
    }

    /// Whether the plan has expired at `now`, in seconds since
    /// 1970-01-01T00:00:00 UTC: from the second it names on, it may no
    /// longer be applied.
    #[must_use]
    pub fn expired(&self, now: i64) -> bool {
        now >= self.expires
    }
}

/// A positive number's JSON value, at `path`, if it fits.
fn int(n: impl Into<i128>, path: &str) -> R<Value> {
    let n = n.into();
    match i64::try_from(n) {
        Ok(n) if (1..=MAX_INT).contains(&n) => Ok(Value::Int(n)),
        _ => rule(path, format!("a number from 1 to {MAX_INT}, not {n}")),
    }
}

/// A positive integer: a generation number, a role's version, or a time.
fn positive(v: &Value, path: &str, what: &str) -> R<i64> {
    match v {
        Value::Int(n) if *n >= 1 => Ok(*n),
        Value::Int(_) => rule(path, format!("{what} is at least 1")),
        other => Err(wrong(path, "an integer", other)),
    }
}

/// A digest of the kind `algorithm`, in canonical text.
fn digest_of(v: &Value, path: &str, algorithm: Algorithm) -> R<Digest> {
    let d: Digest = canonical(v, path)?;
    if d.algorithm() != algorithm {
        return rule(path, format!("expected a {} digest", algorithm.as_str()));
    }
    Ok(d)
}

/// A set of names, sorted, without duplicates.
fn names(v: &Value, path: &str) -> R<BTreeSet<PackageName>> {
    let mut out = BTreeSet::new();
    for (i, item) in array(v, path)?.iter().enumerate() {
        let at = format!("{path}[{i}]");
        let name: PackageName = canonical(item, &at)?;
        if out.last().is_some_and(|last: &PackageName| *last >= name) {
            return rule(&at, "names must be sorted, without duplicates");
        }
        out.insert(name);
    }
    Ok(out)
}

fn encode(p: &Plan) -> R<Value> {
    let mut o = BTreeMap::new();
    o.insert("plan".to_owned(), Value::Int(PLAN_FORMAT));
    o.insert("request".to_owned(), encode_request(&p.request));
    o.insert(
        "scope".to_owned(),
        s(match p.scope {
            Scope::System => "system",
        }),
    );
    let mut from = BTreeMap::new();
    from.insert(
        "generation".to_owned(),
        int(p.from.generation, "from.generation")?,
    );
    from.insert("digest".to_owned(), s(p.from.digest));
    from.insert("lock".to_owned(), s(p.from.lock));
    o.insert("from".to_owned(), Value::Object(from));
    o.insert("lock".to_owned(), p.lock.encode());
    let mut changes: Vec<&Change> = p.changes.iter().collect();
    changes.sort_by(|a, b| a.name.cmp(&b.name));
    let changes = changes
        .into_iter()
        .map(|c| {
            let mut e = BTreeMap::new();
            e.insert("name".to_owned(), s(&c.name));
            if let Some(side) = &c.from {
                e.insert("from".to_owned(), encode_side(side));
            }
            if let Some(side) = &c.to {
                e.insert("to".to_owned(), encode_side(side));
            }
            Value::Object(e)
        })
        .collect::<Vec<_>>();
    if !changes.is_empty() {
        o.insert("changes".to_owned(), Value::Array(changes));
    }
    o.insert(
        "repository".to_owned(),
        encode_bound(&p.repository, "repository")?,
    );
    if let Some(updates) = &p.updates {
        o.insert("updates".to_owned(), encode_bound(updates, "updates")?);
    }
    let signatures = p
        .signatures
        .iter()
        .map(|(manifest, digests)| {
            let mut e = BTreeMap::new();
            e.insert("manifest".to_owned(), s(manifest));
            put(
                &mut e,
                "digests",
                strings(digests.iter().map(ToString::to_string).collect()),
            );
            Value::Object(e)
        })
        .collect::<Vec<_>>();
    if !signatures.is_empty() {
        o.insert("signatures".to_owned(), Value::Array(signatures));
    }
    o.insert("expires".to_owned(), int(p.expires, "expires")?);
    Ok(Value::Object(o))
}

fn encode_request(r: &Request) -> Value {
    let mut o = BTreeMap::new();
    match r {
        Request::Install(requires) => {
            o.insert("action".to_owned(), s("install"));
            let mut texts: Vec<String> = requires.iter().map(ToString::to_string).collect();
            texts.sort();
            texts.dedup();
            put(&mut o, "requires", strings(texts));
        }
        Request::Remove(names) => {
            o.insert("action".to_owned(), s("remove"));
            put(
                &mut o,
                "names",
                strings(names.iter().map(ToString::to_string).collect()),
            );
        }
        Request::Update(names) => {
            o.insert("action".to_owned(), s("update"));
            put(
                &mut o,
                "names",
                strings(names.iter().map(ToString::to_string).collect()),
            );
        }
    }
    Value::Object(o)
}

fn encode_side(side: &Side) -> Value {
    let mut e = BTreeMap::new();
    e.insert("version".to_owned(), s(&side.version));
    e.insert("arch".to_owned(), s(side.arch));
    e.insert("manifest".to_owned(), s(side.manifest));
    put(
        &mut e,
        "facets",
        strings(side.facets.iter().map(ToString::to_string).collect()),
    );
    Value::Object(e)
}

fn encode_bound(b: &Bound, path: &str) -> R<Value> {
    let mut o = BTreeMap::new();
    o.insert("url".to_owned(), s(&b.url));
    let mut versions = BTreeMap::new();
    for (role, n) in [
        ("root", b.versions.root),
        ("targets", b.versions.targets),
        ("snapshot", b.versions.snapshot),
        ("timestamp", b.versions.timestamp),
    ] {
        versions.insert(role.to_owned(), int(n, &format!("{path}.versions.{role}"))?);
    }
    o.insert("versions".to_owned(), Value::Object(versions));
    let mut snapshot = BTreeMap::new();
    snapshot.insert("name".to_owned(), s(&b.snapshot.name));
    snapshot.insert("index".to_owned(), s(b.snapshot.index));
    o.insert("snapshot".to_owned(), Value::Object(snapshot));
    Ok(Value::Object(o))
}

fn decode(v: &Value) -> R<Plan> {
    let mut o = Obj::new(v, "")?;
    let (format, p) = o.req("plan")?;
    if *format != Value::Int(PLAN_FORMAT) {
        return rule(
            &p,
            format!("this reader reads plan format {PLAN_FORMAT} only"),
        );
    }
    let (r, p) = o.req("request")?;
    let request = decode_request(r, &p)?;
    let (sc, p) = o.req("scope")?;
    let scope = match string(sc, &p)? {
        "system" => Scope::System,
        _ => return rule(&p, "the only scope is \"system\""),
    };
    let (f, p) = o.req("from")?;
    let from = decode_start(f, &p)?;
    let (l, p) = o.req("lock")?;
    let lock = lock::decode(l, &p)?;
    let changes = match o.opt("changes") {
        None => Vec::new(),
        Some((v, p)) => decode_changes(v, &p, &lock)?,
    };
    let (b, p) = o.req("repository")?;
    let repository = decode_bound(b, &p)?;
    if lock.snapshot.as_ref() != Some(&repository.snapshot) {
        return rule(
            "lock.snapshot",
            "a plan's lock comes from its repository's snapshot",
        );
    }
    let updates = match o.opt("updates") {
        None => None,
        Some((v, p)) => Some(decode_bound(v, &p)?),
    };
    let signatures = match o.opt("signatures") {
        None => BTreeMap::new(),
        Some((v, p)) => decode_signatures(v, &p)?,
    };
    // Each package of the lock has its signatures listed, and nothing
    // else does.
    let manifests: BTreeMap<Digest, &PackageName> = lock
        .packages
        .iter()
        .map(|p| (p.manifest, &p.name))
        .collect();
    if let Some(manifest) = signatures.keys().find(|m| !manifests.contains_key(m)) {
        return rule(
            "signatures",
            format!("the plan's lock holds no package whose manifest is {manifest}"),
        );
    }
    if let Some((_, name)) = manifests.iter().find(|(m, _)| !signatures.contains_key(m)) {
        return rule(
            "signatures",
            format!("the signatures of {name}, a package of the plan's lock, aren't listed"),
        );
    }
    let (e, p) = o.req("expires")?;
    let expires = positive(e, &p, "a time")?;
    o.finish()?;
    Ok(Plan {
        request,
        scope,
        from,
        lock,
        changes,
        repository,
        updates,
        signatures,
        expires,
    })
}

/// The signatures of each package, sorted by manifest, one entry per
/// package, each with at least one signature and at most
/// [`MAX_SIGNATURES`], sorted and without duplicates.
fn decode_signatures(v: &Value, path: &str) -> R<BTreeMap<Digest, BTreeSet<Digest>>> {
    let mut out: BTreeMap<Digest, BTreeSet<Digest>> = BTreeMap::new();
    for (i, item) in array(v, path)?.iter().enumerate() {
        let at = format!("{path}[{i}]");
        let mut o = Obj::new(item, &at)?;
        let (m, mp) = o.req("manifest")?;
        let manifest = digest_of(m, &mp, Algorithm::Blake3)?;
        if out
            .last_key_value()
            .is_some_and(|(last, _)| *last >= manifest)
        {
            return rule(
                &mp,
                "signatures must be sorted by manifest, one entry per package",
            );
        }
        let (d, dp) = o.req("digests")?;
        let items = array(d, &dp)?;
        if items.len() > MAX_SIGNATURES {
            return rule(
                &dp,
                format!(
                    "a package carries at most {MAX_SIGNATURES} signatures, not {}",
                    items.len()
                ),
            );
        }
        let mut digests = BTreeSet::new();
        for (j, item) in items.iter().enumerate() {
            let at = format!("{dp}[{j}]");
            let digest = digest_of(item, &at, Algorithm::Blake3)?;
            if digests.last().is_some_and(|last: &Digest| *last >= digest) {
                return rule(&at, "digests must be sorted, without duplicates");
            }
            digests.insert(digest);
        }
        o.finish()?;
        out.insert(manifest, digests);
    }
    Ok(out)
}

fn decode_request(v: &Value, path: &str) -> R<Request> {
    let mut o = Obj::new(v, path)?;
    let (a, ap) = o.req("action")?;
    let request = match string(a, &ap)? {
        "install" => {
            let (r, rp) = o.req("requires")?;
            let mut requires = Vec::new();
            let mut last: Option<String> = None;
            for (i, item) in array(r, &rp)?.iter().enumerate() {
                let at = format!("{rp}[{i}]");
                let e = expr(item, &at)?;
                let text = e.to_string();
                if last.as_ref().is_some_and(|l| *l >= text) {
                    return rule(&at, "requirements must be sorted, without duplicates");
                }
                last = Some(text);
                requires.push(e);
            }
            Request::Install(requires)
        }
        "remove" => {
            let (n, np) = o.req("names")?;
            Request::Remove(names(n, &np)?)
        }
        "update" => match o.opt("names") {
            None => Request::Update(BTreeSet::new()),
            Some((n, np)) => Request::Update(names(n, &np)?),
        },
        _ => {
            return rule(&ap, "the action is \"install\", \"remove\" or \"update\"");
        }
    };
    o.finish()?;
    Ok(request)
}

fn decode_start(v: &Value, path: &str) -> R<Start> {
    let mut o = Obj::new(v, path)?;
    let (g, gp) = o.req("generation")?;
    let generation = positive(g, &gp, "a generation number")?.unsigned_abs();
    let (d, dp) = o.req("digest")?;
    let digest = digest_of(d, &dp, Algorithm::Blake3)?;
    let (l, lp) = o.req("lock")?;
    let lock = digest_of(l, &lp, Algorithm::Blake3)?;
    o.finish()?;
    Ok(Start {
        generation,
        digest,
        lock,
    })
}

fn decode_changes(v: &Value, path: &str, lock: &Lock) -> R<Vec<Change>> {
    let installed: BTreeMap<&PackageName, &Package> =
        lock.packages.iter().map(|p| (&p.name, p)).collect();
    let mut out: Vec<Change> = Vec::new();
    for (i, item) in array(v, path)?.iter().enumerate() {
        let at = format!("{path}[{i}]");
        let mut o = Obj::new(item, &at)?;
        let (n, np) = o.req("name")?;
        let name: PackageName = canonical(n, &np)?;
        if out.last().is_some_and(|last| last.name >= name) {
            return rule(&np, "changes must be sorted by name, one per name");
        }
        let from = match o.opt("from") {
            None => None,
            Some((v, p)) => Some(decode_side(v, &p)?),
        };
        let to = match o.opt("to") {
            None => None,
            Some((v, p)) => Some(decode_side(v, &p)?),
        };
        o.finish()?;
        if from == to {
            return rule(&at, "a change changes something");
        }
        // What a package becomes is what the plan's lock holds.
        let locked = installed.get(&name).map(|p| Side::of(p));
        if to != locked {
            return rule(
                &at,
                "a change's \"to\" is the package as the plan's lock holds it",
            );
        }
        out.push(Change { name, from, to });
    }
    Ok(out)
}

fn decode_side(v: &Value, path: &str) -> R<Side> {
    let mut o = Obj::new(v, path)?;
    let (ver, p) = o.req("version")?;
    let version: Version = canonical(ver, &p)?;
    let (a, p) = o.req("arch")?;
    let arch: Arch = parsed(a, &p)?;
    let (m, p) = o.req("manifest")?;
    let manifest = digest_of(m, &p, Algorithm::Blake3)?;
    let mut facets = BTreeSet::new();
    if let Some((f, p)) = o.opt("facets") {
        for (i, item) in array(f, &p)?.iter().enumerate() {
            let at = format!("{p}[{i}]");
            let facet: Facet = canonical(item, &at)?;
            if facets.last().is_some_and(|last: &Facet| *last >= facet) {
                return rule(&at, "facets must be sorted, without duplicates");
            }
            facets.insert(facet);
        }
    }
    o.finish()?;
    Ok(Side {
        version,
        arch,
        manifest,
        facets,
    })
}

fn decode_bound(v: &Value, path: &str) -> R<Bound> {
    let mut o = Obj::new(v, path)?;
    let (u, up) = o.req("url")?;
    let url = string(u, &up)?;
    check_url(url, &up)?;
    let (ver, vp) = o.req("versions")?;
    let mut vo = Obj::new(ver, &vp)?;
    let mut role = |name: &'static str| -> R<u64> {
        let (n, p) = vo.req(name)?;
        Ok(positive(n, &p, "a version")?.unsigned_abs())
    };
    let versions = RoleVersions {
        root: role("root")?,
        targets: role("targets")?,
        snapshot: role("snapshot")?,
        timestamp: role("timestamp")?,
    };
    vo.finish()?;
    let (sn, sp) = o.req("snapshot")?;
    let snapshot = lock::decode_snapshot(sn, &sp)?;
    o.finish()?;
    Ok(Bound {
        url: url.to_owned(),
        versions,
        snapshot,
    })
}

/// A repository's URL, as a host reaches one: `https://` or `oci://` and
/// a host, in printable ASCII with no spaces.
fn check_url(url: &str, path: &str) -> R<()> {
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("oci://"));
    let Some(rest) = rest else {
        return rule(path, "a repository's URL starts with https:// or oci://");
    };
    if rest.is_empty() || rest.starts_with('/') {
        return rule(path, "a repository's URL names a host");
    }
    if !url.bytes().all(|b| b.is_ascii_graphic()) {
        return rule(
            path,
            "a repository's URL is printable ASCII, without spaces",
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests;
