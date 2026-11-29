// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! `cargo xtask solve-sample`: real dependency data for `ordin-solve`
//! (ORD-210).
//!
//! The sample is the closure of a list of server packages ([`TARGETS`]) in
//! Debian trixie's `main` archive for amd64, converted to Ordin's
//! dependency language. The index is pinned on snapshot.debian.org by size
//! and SHA-256, like the dogfood corpus, and decompressed with `xz`.
//! The SHA-256 was checked once against the `InRelease` file Debian
//! signed for that snapshot.
//!
//! The conversion follows Debian's meaning as far as Ordin has it:
//!
//! - `Depends` and `Pre-Depends` become `requires`, one expression per
//!   comma-separated group, with `|` as `or`.
//! - `<<` and `>>` become `<` and `>`; `=`, `<=` and `>=` stay.
//! - Architecture qualifiers (`:any`, `:amd64`, `:i386`) are dropped, since
//!   Ordin has no multilib.
//! - A name that is a real package in the index stays a package atom, so
//!   it is met by that package or by any package providing the name, as in
//!   Debian. Any other name becomes a `cap:` atom.
//! - `Provides` become `provides`, and `Conflicts` and `Breaks` become
//!   `conflicts`, both only where they name something in the sample.
//! - `amd64` becomes `x86_64`, and `all` becomes `noarch`.
//! - `Recommends`, `Suggests`, `Enhances` and `Replaces` are left out.
//!
//! The closure follows every alternative and every provider, so solving any
//! target needs nothing outside the sample. Debian's essential packages are
//! required implicitly there, and are only in the sample where something
//! requires them.
//!
//! `--update` writes the sample; the default checks the committed one
//! byte for byte, which CI does.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::path::PathBuf;

use ordin_core::PackageName;
use ordin_core::json::{self, Value};
use ordin_depexpr::Expr;
use ordin_version::Version;

use crate::corpus::fetch::{Pinned, fetch_pinned};
use crate::release::exec::{Cmd, Exec};
use crate::release::{Error, say};

/// Where the sample lives, relative to the workspace.
pub const SAMPLE: &str = "crates/ordin-solve/tests/data/trixie-server.jsonl";

/// Debian trixie `main`, amd64, as of the corpus's snapshot.
pub const INDEX: Pinned<'static> = Pinned {
    url: "https://snapshot.debian.org/archive/debian/20261002T203108Z/dists/trixie/main/binary-amd64/Packages.xz",
    size: 9_678_380,
    sha256: "7778d3e3f303b7ddb8ce0fe7c8d57473a076c6bf2e8f241f75421d2396352498",
};

/// The packages and virtual names whose closure is the sample.
pub const TARGETS: &[&str] = &[
    "apache2",
    "bind9",
    "chrony",
    "cron",
    "curl",
    "default-mta",
    "dovecot-imapd",
    "exim4-daemon-light",
    "git",
    "haproxy",
    "logrotate",
    "mail-transport-agent",
    "mariadb-server",
    "nftables",
    "nginx",
    "openssh-server",
    "podman",
    "postfix",
    "postgresql-17",
    "redis-server",
    "rsyslog",
    "sudo",
    "systemd",
    "unbound",
];

/// The largest decompressed index, in bytes.
pub const MAX_INDEX: usize = 256 << 20;

/// What a run needs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Options<'a> {
    /// The workspace.
    pub root: PathBuf,
    /// Cargo's target directory. Downloads are kept in `solve-sample/`
    /// below it.
    pub target: PathBuf,
    /// The index to read.
    pub index: Pinned<'a>,
    /// The packages whose closure is the sample.
    pub targets: &'a [&'a str],
    /// The largest decompressed index, in bytes: [`MAX_INDEX`].
    pub max_index: usize,
    /// Write the sample instead of checking it.
    pub update: bool,
}

/// What a run found: how many packages the sample holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Report {
    /// The packages in the sample.
    pub packages: usize,
}

/// Downloads the index, converts it, and writes or checks the sample.
///
/// # Errors
///
/// Returns an error if the download or `xz` fails, the index can't be
/// converted, or (without `update`) the committed sample differs.
pub fn run(exec: &dyn Exec, opts: &Options<'_>, log: &mut dyn Write) -> Result<Report, Error> {
    let downloads = opts.target.join("solve-sample/downloads");
    fs::create_dir_all(&downloads).map_err(|e| Error::io(&downloads, &e))?;
    let file = fetch_pinned(exec, &downloads, &opts.index, "solve-sample", log)?;
    let out = exec.run(
        &Cmd::new("xz")
            .args(["--decompress", "--stdout", "--"])
            .arg(&file),
    )?;
    if out.stdout.len() > opts.max_index {
        return Err(Error::check(format!(
            "the index decompresses to more than {} bytes",
            opts.max_index
        )));
    }
    let text =
        String::from_utf8(out.stdout).map_err(|_| Error::parse("the index", "it isn't UTF-8"))?;
    let (sample, packages) = generate(&text, &opts.index, opts.targets)?;
    let path = opts.root.join(SAMPLE);
    if opts.update {
        fs::write(&path, &sample).map_err(|e| Error::io(&path, &e))?;
        say(
            log,
            &format!("solve-sample: wrote {packages} packages to {SAMPLE}"),
        );
    } else {
        let committed = fs::read_to_string(&path).map_err(|e| Error::io(&path, &e))?;
        if let Some(line) = first_different_line(&committed, &sample) {
            return Err(Error::check(format!(
                "{SAMPLE} differs from the index at line {line}; \
                 run `cargo xtask solve-sample --update` and review the diff"
            )));
        }
    }
    Ok(Report { packages })
}

/// The first line, counting from 1, where `a` and `b` differ.
fn first_different_line(a: &str, b: &str) -> Option<usize> {
    let (x, y): (Vec<&str>, Vec<&str>) = (a.split('\n').collect(), b.split('\n').collect());
    (0..x.len().max(y.len()))
        .find(|&i| x.get(i) != y.get(i))
        .map(|i| i + 1)
}

/// One package in the index, with the fields the sample uses.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Stanza {
    /// `Package`
    pub name: String,
    /// `Version`
    pub version: String,
    /// `Architecture`
    pub arch: String,
    /// `Pre-Depends` then `Depends`, comma-separated.
    pub depends: Vec<String>,
    /// `Provides`, comma-separated.
    pub provides: Vec<String>,
    /// `Conflicts` then `Breaks`, comma-separated.
    pub conflicts: Vec<String>,
}

/// Reads a Debian `Packages` index.
///
/// # Errors
///
/// Returns an error for a package without `Package`, `Version` or
/// `Architecture`, the same version of a package listed twice, or a field
/// without a colon. A package may be listed at several versions.
pub fn parse_index(text: &str) -> Result<Vec<Stanza>, Error> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for paragraph in text.split("\n\n") {
        let mut fields: BTreeMap<&str, String> = BTreeMap::new();
        let mut last: Option<&str> = None;
        for line in paragraph.lines() {
            if line.trim().is_empty() {
                continue;
            }
            if line.starts_with([' ', '\t']) {
                // A continuation; the fields the sample reads have none
                // that matter, but they belong to the field before.
                if let Some(f) = last.and_then(|k| fields.get_mut(k)) {
                    f.push(' ');
                    f.push_str(line.trim());
                }
                continue;
            }
            let (key, value) = line
                .split_once(':')
                .ok_or_else(|| Error::parse("the index", format!("no colon in {line:?}")))?;
            fields.insert(key, value.trim().to_owned());
            last = Some(key);
        }
        if fields.is_empty() {
            continue;
        }
        let get = |k: &str| {
            fields
                .get(k)
                .cloned()
                .ok_or_else(|| Error::parse("the index", format!("a package has no {k} field")))
        };
        let list = |keys: &[&str]| -> Vec<String> {
            keys.iter()
                .filter_map(|k| fields.get(k))
                .flat_map(|v| v.split(','))
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
                .collect()
        };
        let stanza = Stanza {
            name: get("Package")?,
            version: get("Version")?,
            arch: get("Architecture")?,
            depends: list(&["Pre-Depends", "Depends"]),
            provides: list(&["Provides"]),
            conflicts: list(&["Conflicts", "Breaks"]),
        };
        if !seen.insert((stanza.name.clone(), stanza.version.clone())) {
            return Err(Error::parse(
                "the index",
                format!("{} {} appears twice", stanza.name, stanza.version),
            ));
        }
        out.push(stanza);
    }
    Ok(out)
}

/// One Debian relation: a name and perhaps a version constraint, written
/// with Ordin's operator.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Relation {
    /// The name, without an architecture qualifier.
    pub name: String,
    /// The operator and version, if any.
    pub constraint: Option<(&'static str, String)>,
}

/// Reads one relation: `name[:arch] [(op version)]`.
///
/// # Errors
///
/// Returns an error for an empty name, an unknown operator or a malformed
/// constraint.
pub fn relation(text: &str) -> Result<Relation, Error> {
    let text = text.trim();
    let bad = |why: &str| Error::parse("the index", format!("{why} in {text:?}"));
    let (head, constraint) = match text.split_once('(') {
        None => (text.trim(), None),
        Some((head, rest)) => {
            let inner = rest
                .strip_suffix(')')
                .ok_or_else(|| bad("no closing bracket"))?;
            let inner = inner.trim();
            let split = inner
                .find(|c: char| !matches!(c, '<' | '>' | '='))
                .ok_or_else(|| bad("no version"))?;
            let (op, version) = inner.split_at(split);
            let op = match op {
                "<<" => "<",
                "<=" => "<=",
                "=" => "=",
                ">=" => ">=",
                ">>" => ">",
                _ => return Err(bad("an unknown operator")),
            };
            let version = version.trim();
            if version.contains(char::is_whitespace) {
                return Err(bad("a malformed version"));
            }
            (head.trim(), Some((op, version.to_owned())))
        }
    };
    let name = head.split_once(':').map_or(head, |(name, _)| name);
    if name.is_empty() || name.contains(char::is_whitespace) {
        return Err(bad("a malformed name"));
    }
    Ok(Relation {
        name: name.to_owned(),
        constraint,
    })
}

/// The sample's text and how many packages it holds.
///
/// # Errors
///
/// Returns an error if the index can't be read, a target isn't in it, or
/// something in the closure doesn't convert (a name or version Ordin
/// can't express).
pub fn generate(
    text: &str,
    index: &Pinned<'_>,
    targets: &[&str],
) -> Result<(String, usize), Error> {
    let stanzas = parse_index(text)?;
    let converter = Converter::new(&stanzas)?;
    let closure = converter.closure(targets)?;
    let packages = converter.convert(&closure, targets)?;
    let mut out = String::new();
    for line in [
        "# The real dependency data for ordin-solve's tests (ORD-210): the",
        "# closure of a list of server packages in Debian trixie main (amd64),",
        "# converted to Ordin's dependency language by `cargo xtask",
        "# solve-sample --update`. Don't edit it; CI checks it against the index.",
    ] {
        out.push_str(line);
        out.push('\n');
    }
    out.push_str(&format!("# index: {}\n", index.url));
    out.push_str(&format!("# sha256: {}\n", index.sha256));
    out.push_str(&format!("# targets: {}\n", targets.join(" ")));
    for package in &packages {
        out.push_str(&json::canonical(package));
        out.push('\n');
    }
    Ok((out, packages.len()))
}

/// The index, read for converting. Packages are named by their position
/// in `stanzas`.
struct Converter<'a> {
    stanzas: &'a [Stanza],
    /// Each package's relations, parsed once, by position.
    parsed: Vec<Parsed>,
    /// The positions of each name's versions.
    by_name: BTreeMap<&'a str, Vec<usize>>,
    /// The positions of the packages that provide each name.
    providers: BTreeMap<String, BTreeSet<usize>>,
}

struct Parsed {
    depends: Vec<Vec<Relation>>,
    provides: Vec<Relation>,
    conflicts: Vec<Relation>,
}

impl<'a> Converter<'a> {
    fn new(stanzas: &'a [Stanza]) -> Result<Self, Error> {
        let mut parsed = Vec::with_capacity(stanzas.len());
        let mut by_name: BTreeMap<&'a str, Vec<usize>> = BTreeMap::new();
        let mut providers: BTreeMap<String, BTreeSet<usize>> = BTreeMap::new();
        for (i, s) in stanzas.iter().enumerate() {
            let depends = s
                .depends
                .iter()
                .map(|group| {
                    group
                        .split('|')
                        .map(relation)
                        .collect::<Result<Vec<_>, _>>()
                })
                .collect::<Result<Vec<_>, _>>()?;
            let provides = s
                .provides
                .iter()
                .map(|p| relation(p))
                .collect::<Result<Vec<_>, _>>()?;
            let conflicts = s
                .conflicts
                .iter()
                .map(|c| relation(c))
                .collect::<Result<Vec<_>, _>>()?;
            for r in &provides {
                providers.entry(r.name.clone()).or_default().insert(i);
            }
            by_name.entry(s.name.as_str()).or_default().push(i);
            parsed.push(Parsed {
                depends,
                provides,
                conflicts,
            });
        }
        Ok(Self {
            stanzas,
            parsed,
            by_name,
            providers,
        })
    }

    /// The packages that can satisfy `name`: each version of the package
    /// itself, if there is one, and every package providing it.
    fn candidates(&self, name: &str) -> BTreeSet<usize> {
        let mut out = self.providers.get(name).cloned().unwrap_or_default();
        if let Some(own) = self.by_name.get(name) {
            out.extend(own.iter().copied());
        }
        out
    }

    /// Every package reachable from `targets` through any alternative or
    /// provider.
    fn closure(&self, targets: &[&str]) -> Result<BTreeSet<usize>, Error> {
        let mut seen: BTreeSet<String> = BTreeSet::new();
        let mut packages = BTreeSet::new();
        let mut todo: Vec<String> = Vec::new();
        for t in targets {
            if self.candidates(t).is_empty() {
                return Err(Error::check(format!(
                    "nothing in the index is or provides the target {t}"
                )));
            }
            todo.push((*t).to_owned());
        }
        while let Some(name) = todo.pop() {
            if !seen.insert(name.clone()) {
                continue;
            }
            for c in self.candidates(&name) {
                if packages.insert(c) {
                    for group in &self.parsed[c].depends {
                        todo.extend(group.iter().map(|r| r.name.clone()));
                    }
                }
            }
        }
        Ok(packages)
    }

    /// An atom's text: a real package's name stays a package atom, and any
    /// other name is a capability.
    fn atom(&self, name: &str) -> String {
        if self.by_name.contains_key(name) {
            name.to_owned()
        } else {
            format!("cap:{name}")
        }
    }

    fn requirement(&self, r: &Relation) -> String {
        match &r.constraint {
            None => self.atom(&r.name),
            Some((op, v)) => format!("{} {op} {v}", self.atom(&r.name)),
        }
    }

    /// The packages of the closure, as JSON values sorted by name and then
    /// version.
    fn convert(&self, closure: &BTreeSet<usize>, targets: &[&str]) -> Result<Vec<Value>, Error> {
        // Names a target or something in the sample requires: only provides
        // of these matter. Names in the sample: only conflicts on these
        // matter.
        let mut required: BTreeSet<&str> = targets.iter().copied().collect();
        let mut present: BTreeSet<&str> = BTreeSet::new();
        for &i in closure {
            present.insert(self.stanzas[i].name.as_str());
            let p = &self.parsed[i];
            for group in &p.depends {
                required.extend(group.iter().map(|r| r.name.as_str()));
            }
            present.extend(p.provides.iter().map(|r| r.name.as_str()));
        }
        let mut out = Vec::new();
        for &i in closure {
            let s = &self.stanzas[i];
            let p = &self.parsed[i];
            let name = s.name.as_str();
            let what = |field: &str| format!("{name}'s {field}");
            name.parse::<PackageName>()
                .map_err(|e| Error::parse(&what("name"), e))?;
            let version: Version = s
                .version
                .parse()
                .map_err(|e| Error::parse(&what("version"), e))?;
            let arch = match s.arch.as_str() {
                "amd64" => "x86_64",
                "all" => "noarch",
                other => {
                    return Err(Error::parse(
                        &what("architecture"),
                        format!("{other} isn't amd64 or all"),
                    ));
                }
            };
            let mut requires = BTreeSet::new();
            for group in &p.depends {
                let text = group
                    .iter()
                    .map(|r| self.requirement(r))
                    .collect::<Vec<_>>()
                    .join(" or ");
                requires.insert(canonical(&text, &what("requirement"))?);
            }
            let mut provides = BTreeSet::new();
            for r in &p.provides {
                if r.name == name || !required.contains(r.name.as_str()) {
                    continue;
                }
                let atom = self.atom(&r.name);
                provides.insert(match &r.constraint {
                    None => atom,
                    Some(("=", v)) => {
                        let v: Version =
                            v.parse().map_err(|e| Error::parse(&what("provide"), e))?;
                        format!("{atom} = {v}")
                    }
                    Some(_) => {
                        return Err(Error::parse(
                            &what("provide"),
                            format!("{} has a version other than '='", r.name),
                        ));
                    }
                });
            }
            let mut conflicts = BTreeSet::new();
            for r in p
                .conflicts
                .iter()
                .filter(|r| present.contains(r.name.as_str()))
            {
                conflicts.insert(canonical(&self.requirement(r), &what("conflict"))?);
            }
            let mut object = BTreeMap::new();
            object.insert("name".to_owned(), Value::Str(name.to_owned()));
            object.insert("version".to_owned(), Value::Str(version.to_string()));
            object.insert("arch".to_owned(), Value::Str(arch.to_owned()));
            for (key, set) in [
                ("requires", requires),
                ("provides", provides),
                ("conflicts", conflicts),
            ] {
                if !set.is_empty() {
                    object.insert(
                        key.to_owned(),
                        Value::Array(set.into_iter().map(Value::Str).collect()),
                    );
                }
            }
            out.push((name, version, Value::Object(object)));
        }
        out.sort_by(|a, b| a.0.cmp(b.0).then_with(|| a.1.cmp(&b.1)));
        Ok(out.into_iter().map(|(_, _, v)| v).collect())
    }
}

/// `text` as an expression in canonical form.
fn canonical(text: &str, what: &str) -> Result<String, Error> {
    let expr: Expr = text
        .parse()
        .map_err(|e| Error::parse(what, format!("{text:?}: {e}")))?;
    Ok(expr.to_string())
}

#[cfg(test)]
mod tests;
