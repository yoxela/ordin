// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! What the commands print. Nothing else in the program prints.
//!
//! Results go to standard output, and warnings and errors to standard
//! error. With `--json`, a command prints one JSON object (RFC 8785
//! canonical form) on standard output instead, errors included, and
//! nothing on standard error.
//!
//! Warnings and errors can quote names from an install root or from inside
//! a package, so every line on standard error is made safe for a terminal:
//! control characters and bidirectional formatting characters are written
//! as `\u{…}`. JSON escapes control characters itself, and a program
//! reading it gets the exact text.

pub mod image;
pub mod query;
pub mod repo;
pub mod show;

use std::collections::BTreeMap;
use std::io::Write;

use ordin_core::json::{self, MAX_INT, Value};

use ordin_install::{Owners, Update, Verity};
use ordin_pack::Finding;

use crate::daemon::Shown;
use crate::install::{Install, Outcome as InstallOutcome};
use crate::keys::{Generated, InToken};
use crate::lint::Linted;
use crate::pack::Report;
use crate::resolve::{OfRepository, Origin, Outcome, Resolution};
use crate::sign::{By, Signed};
use crate::unpack::Unpacked;
use crate::verify::{Report as Verification, Signer, Verdict};
use ordin_api::{Collected, Job, Staged, State};
use ordin_store::{Finding as StoreFinding, Problem, Verification as StoreCheck};

fn text(s: impl ToString) -> Value {
    Value::Str(s.to_string())
}

fn int(n: u64) -> Value {
    Value::Int(i64::try_from(n).unwrap_or(MAX_INT))
}

fn object<const N: usize>(fields: [(&str, Value); N]) -> Value {
    Value::Object(fields.into_iter().map(|(k, v)| (k.to_owned(), v)).collect())
}

/// `ordin pack`'s result as JSON.
pub fn pack_json(report: &Report) -> String {
    let m = &report.packed.manifest;
    let facets: BTreeMap<String, Value> = m
        .facets
        .iter()
        .map(|(facet, entry)| {
            (
                facet.to_string(),
                object([("size", int(entry.size)), ("tree", text(entry.tree))]),
            )
        })
        .collect();
    let commit = m
        .provenance
        .as_ref()
        .and_then(|p| p.commit.as_ref())
        .map_or(Value::Null, text);
    let value = object([
        ("arch", text(m.arch)),
        ("commit", commit),
        ("facets", Value::Object(facets)),
        ("file", text(report.packed.out.display())),
        ("image", text(report.packed.written.image)),
        ("kind", text(m.kind.as_str())),
        ("license", text(&m.license.spdx)),
        ("name", text(&m.name)),
        ("package", text(report.packed.written.package)),
        (
            "recipe",
            report
                .recipe
                .as_ref()
                .map_or(Value::Null, |p| text(p.display())),
        ),
        (
            "provides",
            Value::Array(m.provides.iter().map(|p| text(&p.atom)).collect()),
        ),
        (
            "requires",
            Value::Array(m.requires.iter().map(text).collect()),
        ),
        (
            "signatures",
            Value::Array(report.signer.iter().map(text).collect()),
        ),
        ("removes", int(removed(m))),
        ("size", int(report.packed.written.size)),
        ("version", text(&m.version)),
        (
            "warnings",
            Value::Array(report.warnings.iter().map(text).collect()),
        ),
    ]);
    json::canonical(&value)
}

/// How many paths an update package removes from its base.
fn removed(m: &ordin_manifest::Manifest) -> u64 {
    m.removes.values().map(|paths| paths.len() as u64).sum()
}

/// `ordin pack`'s result for people.
pub fn pack_text(report: &Report) -> String {
    let m = &report.packed.manifest;
    let facets: Vec<String> = m
        .facets
        .iter()
        .map(|(facet, entry)| format!("{facet} ({} bytes)", entry.size))
        .collect();
    let mut out = format!(
        "wrote {} ({} bytes)\npackage {}\nfacets: {}\n",
        report.packed.out.display(),
        report.packed.written.size,
        report.packed.written.package,
        facets.join(", ")
    );
    if m.version.update() > 0 {
        let base = m
            .version
            .with_update(0)
            .map_or(String::new(), |v| v.to_string());
        out.push_str(&format!(
            "update {} on {} {base}, removing {} paths\n",
            m.version.update(),
            m.name,
            removed(m)
        ));
    }
    if let Some(recipe) = &report.recipe {
        out.push_str(&format!("recipe {}\n", recipe.display()));
    }
    if let Some(commit) = m.provenance.as_ref().and_then(|p| p.commit.as_ref()) {
        out.push_str(&format!("commit {commit}\n"));
    }
    if let Some(key) = &report.signer {
        out.push_str(&format!("signed by {key}\n"));
    }
    out
}

/// A sigstore identity and issuer as JSON.
fn identity_json(identity: &str, issuer: &str) -> Value {
    object([("identity", text(identity)), ("issuer", text(issuer))])
}

/// `ordin sign`'s result as JSON.
pub fn sign_json(signed: &Signed) -> String {
    let (key, identity) = match &signed.by {
        By::Key(key) => (text(key), Value::Null),
        By::Identity { identity, issuer } => (Value::Null, identity_json(identity, issuer)),
    };
    json::canonical(&object([
        (
            "bundles",
            Value::Array(
                signed
                    .bundles
                    .iter()
                    .map(|(identity, issuer)| identity_json(identity, issuer))
                    .collect(),
            ),
        ),
        ("file", text(signed.file.display())),
        ("identity", identity),
        ("image", text(signed.image)),
        ("key", key),
        ("package", text(signed.package)),
        ("replaced", Value::Bool(signed.replaced)),
        (
            "signatures",
            Value::Array(signed.signatures.iter().map(text).collect()),
        ),
    ]))
}

/// `ordin sign`'s result for people.
pub fn sign_text(signed: &Signed) -> String {
    let again = if signed.replaced {
        ", replacing its earlier signature"
    } else {
        ""
    };
    let by = match &signed.by {
        By::Key(key) => key.to_string(),
        By::Identity { identity, issuer } => {
            format!(
                "sigstore identity {} (issuer {})",
                show::safe(identity),
                show::safe(issuer)
            )
        }
    };
    format!(
        "signed {} with {by}{again}\npackage {}\nsignatures: {}\n",
        signed.file.display(),
        signed.package,
        signed.signatures.len() + signed.bundles.len()
    )
}

/// `ordin key generate`'s result as JSON.
pub fn key_json(made: &Generated) -> String {
    json::canonical(&object([
        ("encrypted", Value::Bool(made.encrypted)),
        ("key", text(made.key)),
        ("public", text(made.public.display())),
        ("secret", text(made.secret.display())),
    ]))
}

/// `ordin key generate`'s result for people.
pub fn key_text(made: &Generated) -> String {
    let sealed = if made.encrypted {
        "encrypted"
    } else {
        "not encrypted"
    };
    format!(
        "wrote {} (the secret key, {sealed})\nwrote {} (the public key)\nkey {}\n",
        made.secret.display(),
        made.public.display(),
        made.key
    )
}

/// `ordin key generate --pkcs11`'s or `ordin key public`'s result, as
/// JSON.
pub fn token_key_json(key: &InToken) -> String {
    json::canonical(&object([
        ("key", text(key.key)),
        ("made", Value::Bool(key.made)),
        ("public", text(key.public.display())),
        ("token", text(&key.uri)),
    ]))
}

/// `ordin key generate --pkcs11`'s or `ordin key public`'s result for
/// people.
pub fn token_key_text(key: &InToken) -> String {
    let how = if key.made { "made" } else { "found" };
    format!(
        "{how} {} in the token, as {}\nwrote {} (the public key)\n",
        key.key,
        key.uri,
        key.public.display()
    )
}

/// What a packager should know about a new key.
pub fn key_warnings(made: &Generated) -> Vec<String> {
    if made.encrypted {
        return Vec::new();
    }
    vec![format!(
        "{} isn't encrypted: anyone who can read it can sign as this key",
        made.secret.display()
    )]
}

/// `n` and `thing`, plural unless `n` is 1.
fn count(n: usize, thing: &str) -> String {
    plural(n, thing, &format!("{thing}s"))
}

/// `n` and `one` if `n` is 1, `many` otherwise.
fn plural(n: usize, one: &str, many: &str) -> String {
    if n == 1 {
        format!("1 {one}")
    } else {
        format!("{n} {many}")
    }
}

/// The generation numbers, joined.
fn numbers(ns: &[u64]) -> String {
    if ns.is_empty() {
        "none".to_owned()
    } else {
        ns.iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ")
    }
}

/// `n` objects of a kind, as a collection counts them.
fn objects(n: u64, kind: &str) -> String {
    if n == 1 {
        format!("1 {kind} object")
    } else {
        format!("{n} {kind} objects")
    }
}

/// `ordin gc`'s result for people.
pub fn gc_text(c: &Collected) -> String {
    let verb = if c.dry_run { "would remove" } else { "removed" };
    format!(
        "kept generations: {}
{verb} generations: {}
{verb} {} and {}, {}
",
        numbers(&c.kept),
        numbers(&c.removed),
        objects(c.files, "file"),
        objects(c.meta, "metadata"),
        show::size(c.bytes)
    )
}

/// `ordin gc`'s result as JSON.
pub fn gc_json(c: &Collected) -> String {
    json::canonical(&gc_value(c))
}

fn gc_value(c: &Collected) -> Value {
    let list = |ns: &[u64]| Value::Array(ns.iter().map(|n| int(*n)).collect());
    object([
        ("bytes", int(c.bytes)),
        ("dry_run", Value::Bool(c.dry_run)),
        ("files", int(c.files)),
        ("kept", list(&c.kept)),
        ("meta", int(c.meta)),
        ("removed", list(&c.removed)),
    ])
}

/// What `v1.apply`'s job staged, for people.
pub fn staged_text(s: &Staged) -> String {
    format!(
        "staged generation {}, from plan {}
took {} from the repository, and added {}, {}
",
        s.generation,
        s.plan,
        if s.packages == 1 {
            "1 package".to_owned()
        } else {
            format!("{} packages", s.packages)
        },
        objects(s.files, "file"),
        show::size(s.bytes)
    )
}

/// What `ordin apply` staged, as canonical JSON.
pub fn staged_json(s: &Staged) -> String {
    json::canonical(&staged_value(s))
}

fn staged_value(s: &Staged) -> Value {
    object([
        ("bytes", int(s.bytes)),
        ("files", int(s.files)),
        ("generation", int(s.generation)),
        ("packages", int(s.packages)),
        ("plan", text(s.plan)),
        ("record", text(s.record)),
    ])
}

/// One side of a package's change, for people: its version, then its
/// machine and facets.
fn side(s: &ordin_plan::Side) -> String {
    let facets: Vec<String> = s.facets.iter().map(ToString::to_string).collect();
    if facets.is_empty() {
        format!("{} ({})", s.version, s.arch)
    } else {
        format!("{} ({}) [{}]", s.version, s.arch, facets.join(", "))
    }
}

/// `ordin plan`'s result for people. What the repository's helpers said
/// is made safe for a terminal; names and versions are safe as they are.
pub fn plan_text(shown: &Shown) -> String {
    let (plan, planned) = (&shown.plan, &shown.planned);
    let expires = jiff::Timestamp::from_second(plan.expires)
        .map_or_else(|_| plan.expires.to_string(), |t| t.to_string());
    let mut out = format!(
        "plan {}\nfrom generation {}, until {expires}\n",
        planned.digest, plan.from.generation
    );
    let bound = |out: &mut String, what: &str, b: &ordin_plan::Bound| {
        out.push_str(&format!(
            "{what} {} at snapshot {}\n",
            show::safe(&b.url),
            b.snapshot.name
        ));
    };
    bound(&mut out, "repository", &plan.repository);
    if let Some(updates) = &plan.updates {
        bound(&mut out, "updates repository", updates);
    }
    if plan.changes.is_empty() {
        out.push_str("no package changes\n");
    }
    for c in &plan.changes {
        let line = match (&c.from, &c.to) {
            (None, Some(to)) => format!("  + {} {}", c.name, side(to)),
            (Some(from), None) => format!("  - {} {}", c.name, side(from)),
            (Some(from), Some(to)) => format!("  ~ {} {} -> {}", c.name, side(from), side(to)),
            (None, None) => format!("  ? {}", c.name),
        };
        out.push_str(&line);
        out.push('\n');
    }
    if !planned.updates.is_empty() {
        out.push_str("updates offered, which no plan takes yet:\n");
        for u in &planned.updates {
            let from = if u.from_updates_repository {
                ", from the updates repository"
            } else {
                ""
            };
            out.push_str(&format!("  {} {}{from}\n", u.name, show::safe(&u.version)));
        }
    }
    for p in &planned.passed_over {
        out.push_str(&format!(
            "passed over {}: {}\n",
            show::safe(&p.mirror),
            show::safe(&p.why)
        ));
    }
    out
}

/// `ordin plan`'s result as JSON: what the daemon gave, in canonical form.
///
/// # Errors
///
/// What the daemon gave can't be written as JSON.
pub fn plan_json(shown: &Shown) -> anyhow::Result<String> {
    let text = serde_json::to_string(&shown.planned)?;
    let value = json::parse(&text).map_err(|e| anyhow::anyhow!("the plan: {}", e.0))?;
    Ok(json::canonical(&value))
}

/// A job's stage, for people. The daemon may name stages this version
/// doesn't know; those are shown as they are, made safe for a terminal
/// when printed.
pub fn stage(stage: &str) -> &str {
    match stage {
        "starting" => "starting",
        "waiting" => "waiting for the store's lock",
        "reading" => "reading what the kept generations refer to",
        "removing" => "removing",
        "checking" => "checking the plan again",
        "opening" => "opening the plan's snapshot",
        "fetching" => "fetching and checking what the store lacks",
        "taking in" => "taking the files into the store",
        "composing" => "composing /usr",
        "staging" => "staging the new generation",
        other => other,
    }
}

fn state(s: State) -> &'static str {
    match s {
        State::Running => "running",
        State::Done => "done",
        State::Failed => "failed",
        State::Cancelled => "cancelled",
    }
}

/// A job in one line: its ID, method, owner and state.
fn job_line(j: &Job) -> String {
    let mut line = format!(
        "{} {} by user {}: {}",
        j.job,
        j.method,
        j.owner,
        state(j.state)
    );
    if let Some(now) = &j.stage {
        line.push_str(&format!(" ({})", stage(now)));
    }
    if j.cancellable {
        line.push_str(", cancellable");
    }
    show::safe(&line)
}

/// `ordin job watch`'s and `ordin job cancel`'s result for people: the
/// job, and what it did or why it failed.
pub fn job_text(j: &Job) -> String {
    let mut out = format!("job {}\n", job_line(j));
    match &j.result {
        Some(ordin_api::JobResult::Gc(c)) => out.push_str(&gc_text(c)),
        Some(ordin_api::JobResult::Apply(a)) => out.push_str(&staged_text(a)),
        Some(ordin_api::JobResult::Other(_)) => {
            out.push_str("its result is of a kind this version of ordin doesn't know\n");
        }
        None => {}
    }
    if let Some(e) = &j.error {
        out.push_str(&show::safe(&format!("error: {e}")));
        out.push('\n');
    }
    out
}

/// `ordin job list`'s result for people.
pub fn jobs_text(jobs: &[Job]) -> String {
    if jobs.is_empty() {
        return "no jobs\n".to_owned();
    }
    jobs.iter().map(|j| format!("{}\n", job_line(j))).collect()
}

/// A job as JSON, as the daemon describes it: a result of a kind this
/// version doesn't know is kept as it came.
fn job_value(j: &Job) -> Value {
    let opt_text = |t: &Option<String>| t.as_ref().map_or(Value::Null, text);
    let result = match &j.result {
        Some(ordin_api::JobResult::Gc(c)) => object([("gc", gc_value(c))]),
        Some(ordin_api::JobResult::Apply(a)) => object([("apply", staged_value(a))]),
        Some(ordin_api::JobResult::Other(other)) => serde_json::to_string(other)
            .ok()
            .and_then(|t| json::parse(&t).ok())
            .unwrap_or(Value::Null),
        None => Value::Null,
    };
    object([
        ("cancellable", Value::Bool(j.cancellable)),
        ("error", opt_text(&j.error)),
        ("job", text(j.job)),
        ("method", text(&j.method)),
        ("owner", int(j.owner.into())),
        ("result", result),
        ("stage", opt_text(&j.stage)),
        ("state", text(state(j.state))),
    ])
}

/// `ordin job watch`'s and `ordin job cancel`'s result as JSON.
pub fn job_json(j: &Job) -> String {
    json::canonical(&job_value(j))
}

/// `ordin job list`'s result as JSON.
pub fn jobs_json(jobs: &[Job]) -> String {
    json::canonical(&object([(
        "jobs",
        Value::Array(jobs.iter().map(job_value).collect()),
    )]))
}

/// A finding's line: what it is about, what is wrong, and the
/// generations it affects. Names come from the store's files, so the line
/// is made safe for a terminal.
fn finding(f: &StoreFinding) -> String {
    let affects = if f.generations.is_empty() {
        String::new()
    } else {
        let what = if f.generations.len() == 1 {
            "generation"
        } else {
            "generations"
        };
        format!(" ({what} {})", numbers(&f.generations))
    };
    show::safe(&format!("  {}: {}{affects}", f.object, f.problem))
}

/// `ordin verify --store`'s result for people.
pub fn store_text(path: &std::path::Path, v: &StoreCheck) -> String {
    let (damage, orphans): (Vec<&StoreFinding>, Vec<&StoreFinding>) = v
        .findings
        .iter()
        .partition(|f| !matches!(f.problem, Problem::Orphaned));
    let mut lines = vec![
        show::safe(&format!("store {}", path.display())),
        format!(
            "checked {}, {} and {}",
            count(v.generations.len(), "generation"),
            count(v.meta, "metadata object"),
            count(v.files, "file object")
        ),
    ];
    if !v.locked {
        lines.push(
            "checked without the store's lock, which only who may change the store can take: \
             an object a collection removed meanwhile shows as missing"
                .to_owned(),
        );
    }
    if damage.is_empty() {
        lines.push("every generation is intact".to_owned());
    } else {
        lines.push(format!("damaged: {}", count(damage.len(), "problem")));
        lines.extend(damage.iter().map(|f| finding(f)));
    }
    if !orphans.is_empty() {
        lines.push(format!(
            "orphaned: {}, which `ordin gc` removes",
            count(orphans.len(), "object")
        ));
        lines.extend(orphans.iter().map(|f| finding(f)));
    }
    lines.join("\n") + "\n"
}

/// `ordin verify --store`'s result as JSON.
pub fn store_json(path: &std::path::Path, v: &StoreCheck) -> String {
    let findings = v
        .findings
        .iter()
        .map(|f| {
            let (problem, why) = match &f.problem {
                Problem::Missing => ("missing", None),
                Problem::Corrupt(why) => ("corrupt", Some(why)),
                Problem::Orphaned => ("orphaned", None),
            };
            let mut o = std::collections::BTreeMap::new();
            o.insert("object".to_owned(), text(&f.object));
            o.insert("problem".to_owned(), text(problem));
            o.insert(
                "generations".to_owned(),
                Value::Array(f.generations.iter().map(|n| int(*n)).collect()),
            );
            if let Some(why) = why {
                o.insert("why".to_owned(), text(why));
            }
            Value::Object(o)
        })
        .collect();
    json::canonical(&object([
        ("damaged", Value::Bool(v.damaged())),
        ("files", int(v.files as u64)),
        ("findings", Value::Array(findings)),
        (
            "generations",
            Value::Array(v.generations.iter().map(|n| int(*n)).collect()),
        ),
        ("locked", Value::Bool(v.locked)),
        ("meta", int(v.meta as u64)),
        ("store", text(path.display())),
    ]))
}

/// `ordin resolve`'s result for people: what was offered, the lock if
/// there is one, and what was skipped. Names come from the directory and
/// the packages, so every line is made safe for a terminal.
pub fn resolve_text(r: &Resolution) -> String {
    let mut lines = origin_lines(&r.origin);
    if let Outcome::Resolved { lock, updates, .. } = &r.outcome {
        lines.push(format!(
            "resolved {} for {}:",
            count(lock.packages.len(), "package"),
            lock.arch
        ));
        for p in &lock.packages {
            let facets: Vec<String> = p.facets.iter().map(ToString::to_string).collect();
            lines.push(show::safe(&format!(
                "  {} {} ({}) {} [{}]",
                p.name,
                p.version,
                p.arch,
                p.manifest,
                facets.join(", ")
            )));
        }
        if !lock.choices.is_empty() {
            lines.push("choices:".to_owned());
        }
        for c in &lock.choices {
            let by =
                c.by.as_ref()
                    .map_or_else(|| "the request".to_owned(), ToString::to_string);
            lines.push(show::safe(&format!(
                "  {by} requires {}: chose {} ({})",
                c.requires, c.chose, c.reason
            )));
        }
        if !lock.soft.is_empty() {
            lines.push("recommends and supplements:".to_owned());
        }
        for x in &lock.soft {
            lines.push(show::safe(&format!(
                "  {} {} {}: {}",
                x.by, x.kind, x.requires, x.result
            )));
        }
        lines.extend(update_lines(updates));
    }
    lines.extend(skipped_lines(&r.origin));
    lines.join("\n") + "\n"
}

/// `ordin resolve`'s result as JSON: the lock and the updates found for
/// it, or why there is none, and what was skipped.
pub fn resolve_json(r: &Resolution) -> String {
    let value = match &r.outcome {
        Outcome::Resolved { json, updates, .. } => with_origin(
            [("lock", json.clone()), ("updates", updates_json(updates))],
            &r.origin,
        ),
        Outcome::Unsolvable(why) => with_origin([("unsolvable", text(why))], &r.origin),
    };
    json::canonical(&value)
}

/// Where packages were taken from, as lines: one, and one more for the
/// updates repository if there was one.
fn origin_lines(origin: &Origin) -> Vec<String> {
    let snapshot = |r: &OfRepository| {
        format!(
            "{}: snapshot {} of {}",
            r.url,
            r.snapshot,
            count(usize::try_from(r.packages).unwrap_or(usize::MAX), "package")
        )
    };
    let lines = match origin {
        Origin::Dir {
            from,
            offered,
            skipped,
        } => vec![format!(
            "from {}: {} offered, {} skipped",
            from.display(),
            count(*offered, "package"),
            count(skipped.len(), "file")
        )],
        Origin::Repository(r, updates) => std::iter::once(format!("from {}", snapshot(r)))
            .chain(
                updates
                    .iter()
                    .map(|u| format!("updates from {}", snapshot(u))),
            )
            .collect(),
    };
    lines.iter().map(|line| show::safe(line)).collect()
}

/// The update packages found and not applied (ORD-432 applies them), as
/// lines.
fn update_lines(updates: &[Update]) -> Vec<String> {
    let mut lines = Vec::new();
    if !updates.is_empty() {
        lines.push("updates not applied yet:".to_owned());
    }
    for u in updates {
        let elsewhere = if u.from_updates_repository {
            " (from the updates repository)"
        } else {
            ""
        };
        lines.push(show::safe(&format!(
            "  {} {} {}{elsewhere}",
            u.name, u.version, u.package
        )));
    }
    lines
}

/// The update packages found and not applied, as JSON.
fn updates_json(updates: &[Update]) -> Value {
    Value::Array(
        updates
            .iter()
            .map(|u| {
                object([
                    (
                        "from_updates_repository",
                        Value::Bool(u.from_updates_repository),
                    ),
                    ("name", text(&u.name)),
                    ("package", text(u.package)),
                    ("version", text(&u.version)),
                ])
            })
            .collect(),
    )
}

/// The lines for files skipped in a package directory.
fn skipped_lines(origin: &Origin) -> Vec<String> {
    let mut lines = Vec::new();
    let Origin::Dir { skipped, .. } = origin else {
        return lines;
    };
    if !skipped.is_empty() {
        lines.push("skipped:".to_owned());
    }
    for s in skipped {
        lines.push(show::safe(&format!("  {}: {}", s.name, s.why)));
    }
    lines
}

/// An object of `fields`, with where the packages were taken from: the
/// files `skipped` in a directory, and the `repository`, if it was one.
fn with_origin<const N: usize>(fields: [(&str, Value); N], origin: &Origin) -> Value {
    let mut all: BTreeMap<String, Value> =
        fields.into_iter().map(|(k, v)| (k.to_owned(), v)).collect();
    let skipped = match origin {
        Origin::Dir { skipped, .. } => skipped
            .iter()
            .map(|s| object([("file", text(&s.name)), ("why", text(&s.why))]))
            .collect(),
        Origin::Repository(r, updates) => {
            all.insert("repository".to_owned(), repository_json(r));
            if let Some(u) = updates {
                all.insert("updates_repository".to_owned(), repository_json(u));
            }
            Vec::new()
        }
    };
    all.insert("skipped".to_owned(), Value::Array(skipped));
    Value::Object(all)
}

/// A repository packages were taken from, as JSON.
fn repository_json(r: &OfRepository) -> Value {
    object([
        ("index", text(r.index)),
        ("packages", int(r.packages)),
        ("passed_over", repo::passed_over_json(&r.passed_over)),
        ("snapshot", text(&r.snapshot)),
        ("stale", repo::stale_json(&r.stale)),
        ("url", text(&r.url)),
    ])
}

/// How `/etc` was owned, in words.
fn owners_word(owners: Owners) -> &'static str {
    match owners {
        Owners::Set => "set",
        Owners::Leave => "left",
    }
}

/// Whether fs-verity was required, in words.
fn verity_word(verity: Verity) -> &'static str {
    match verity {
        Verity::Require => "require",
        Verity::WhereSupported => "where-supported",
    }
}

/// `ordin install`'s result for people. Names come from the directory and
/// the packages, so every line is made safe for a terminal.
pub fn install_text(r: &Install) -> String {
    let mut lines = origin_lines(&r.origin);
    if let InstallOutcome::Installed { installed, .. } = &r.outcome {
        let i = installed.as_ref();
        lines.push(show::safe(&format!(
            "installed generation {} into {} ({}):",
            i.generation.number,
            r.root.display(),
            count(i.lock.packages.len(), "package")
        )));
        for (p, imported) in i.lock.packages.iter().zip(&i.imported) {
            let facets: Vec<String> = p.facets.iter().map(ToString::to_string).collect();
            lines.push(show::safe(&format!(
                "  {} {} ({}) [{}]: {} written, {} there already",
                p.name,
                p.version,
                p.arch,
                facets.join(", "),
                count(imported.written, "file object"),
                imported.present
            )));
        }
        if let Some(usr) = &i.generation.usr {
            lines.push(format!("/usr image: {}", usr.image));
        }
        lines.push(format!("/etc: {}", count(i.etc, "path")));
        lines.push(match i.options.owners {
            Owners::Set => "owners: set".to_owned(),
            Owners::Leave => {
                "owners: left to this user (run as root to set them, as a root to boot needs)"
                    .to_owned()
            }
        });
        lines.push(match i.options.verity {
            Verity::Require => "fs-verity: required".to_owned(),
            Verity::WhereSupported => "fs-verity: where supported".to_owned(),
        });
        lines.push(format!("generation record: {}", i.record));
        lines.push("refs: current, committed".to_owned());
        lines.extend(update_lines(&i.updates));
    }
    lines.extend(skipped_lines(&r.origin));
    lines.join("\n") + "\n"
}

/// `ordin install`'s result as JSON: the generation and its lock, or why
/// the request can't be met, and what was skipped.
pub fn install_json(r: &Install) -> String {
    json::canonical(&install_value(r))
}

/// [`install_json`]'s value, which `ordin image` holds too.
pub(crate) fn install_value(r: &Install) -> Value {
    match &r.outcome {
        InstallOutcome::Installed { installed, lock } => {
            let i = installed.as_ref();
            let packages = i
                .imported
                .iter()
                .map(|p| {
                    object([
                        ("bytes", int(p.bytes)),
                        ("manifest", text(p.package)),
                        ("present", int(p.present as u64)),
                        (
                            "trusted_by",
                            p.trusted_by.as_ref().map_or(Value::Null, text),
                        ),
                        ("verity", Value::Bool(p.verity)),
                        ("written", int(p.written as u64)),
                    ])
                })
                .collect();
            let fields = [
                ("etc", int(i.etc as u64)),
                ("generation", int(i.generation.number)),
                (
                    "image",
                    i.generation
                        .usr
                        .as_ref()
                        .map_or(Value::Null, |u| text(u.image)),
                ),
                ("imported", Value::Array(packages)),
                ("lock", lock.clone()),
                ("owners", text(owners_word(i.options.owners))),
                ("record", text(i.record)),
                (
                    "refs",
                    Value::Array(vec![text("committed"), text("current")]),
                ),
                ("root", text(r.root.display())),
                ("updates", updates_json(&i.updates)),
                ("verity", text(verity_word(i.options.verity))),
            ];
            with_origin(fields, &r.origin)
        }
        InstallOutcome::Unsolvable(why) => with_origin([("unsolvable", text(why))], &r.origin),
    }
}

/// Why a request can't be met, on standard error, a line at a time.
pub fn print_unsolvable(why: &str) {
    print_failure("the request can't be met:");
    for line in why.lines() {
        let _ = std::io::stderr()
            .lock()
            .write_all(format!("  {}\n", show::safe(line)).as_bytes());
    }
}

/// `ordin unpack`'s result for people.
pub fn unpack_text(u: &Unpacked) -> String {
    let facets: Vec<String> = u.facets.iter().map(ToString::to_string).collect();
    format!(
        "unpacked {} into {}\npackage {}\nfacets: {}\n{}, {} ({}), {}, {}\n\
         not applied, recorded in {}: owners, setuid, setgid and sticky bits, \
         extended attributes and capabilities\n",
        u.file.display(),
        u.to.display(),
        u.package,
        facets.join(", "),
        plural(u.dirs, "directory", "directories"),
        count(u.files, "file"),
        show::size(u.size),
        count(u.symlinks, "symlink"),
        count(u.hard_links, "hard link"),
        u.meta.display()
    )
}

/// `ordin unpack`'s result as JSON.
pub fn unpack_json(u: &Unpacked) -> String {
    json::canonical(&object([
        ("dirs", int(u.dirs as u64)),
        ("facets", Value::Array(u.facets.iter().map(text).collect())),
        ("file", text(u.file.display())),
        ("files", int(u.files as u64)),
        ("hard_links", int(u.hard_links as u64)),
        ("meta", text(u.meta.display())),
        ("package", text(u.package)),
        ("size", int(u.size)),
        ("symlinks", int(u.symlinks as u64)),
        ("to", text(u.to.display())),
    ]))
}

/// A lint warning's first line: its ID, the path it is about, and what
/// is wrong.
fn finding_line(label: &str, f: &Finding) -> String {
    match &f.path {
        Some(path) => format!("{label}[{}] {path}: {}", f.check, f.message),
        None => format!("{label}[{}] {}", f.check, f.message),
    }
}

/// `ordin lint`'s result for people. Paths and names come from inside
/// the package, so every line is made safe for a terminal.
pub fn lint_text(linted: &Linted) -> String {
    let r = &linted.report;
    let mut lines = vec![format!("lint {}", linted.file.display())];
    if let Some(recipe) = &linted.recipe {
        lines.push(format!("recipe {}", recipe.display()));
    }
    for f in &r.warnings {
        lines.push(finding_line("warning", f));
        if let Some(hint) = &f.hint {
            lines.push(format!("  hint: {hint}"));
        }
    }
    let recipe = linted
        .recipe
        .as_ref()
        .map_or_else(|| "the recipe".to_owned(), |p| p.display().to_string());
    for a in &r.allowed {
        lines.push(finding_line("allowed", &a.finding));
        lines.push(format!("  reason ({recipe}:{}): {}", a.line, a.reason));
    }
    let warnings = match r.warnings.len() {
        0 => "no warnings".to_owned(),
        n => count(n, "warning"),
    };
    lines.push(if r.allowed.is_empty() {
        warnings
    } else {
        format!("{warnings}, {} allowed", r.allowed.len())
    });
    lines.iter().map(|l| show::safe(l) + "\n").collect()
}

/// A lint warning as JSON.
fn finding_json(f: &Finding) -> [(&'static str, Value); 4] {
    [
        ("hint", f.hint.as_ref().map_or(Value::Null, text)),
        ("id", text(f.check)),
        ("message", text(&f.message)),
        ("path", f.path.as_ref().map_or(Value::Null, text)),
    ]
}

/// `ordin lint`'s result as JSON.
pub fn lint_json(linted: &Linted) -> String {
    let r = &linted.report;
    let warnings = r.warnings.iter().map(|f| object(finding_json(f))).collect();
    let allowed = r
        .allowed
        .iter()
        .map(|a| {
            let mut fields = finding_json(&a.finding).to_vec();
            fields.push(("line", int(a.line as u64)));
            fields.push(("reason", text(&a.reason)));
            Value::Object(fields.into_iter().map(|(k, v)| (k.to_owned(), v)).collect())
        })
        .collect();
    json::canonical(&object([
        ("allowed", Value::Array(allowed)),
        ("file", text(linted.file.display())),
        (
            "recipe",
            linted
                .recipe
                .as_ref()
                .map_or(Value::Null, |p| text(p.display())),
        ),
        ("warnings", Value::Array(warnings)),
    ]))
}

/// `ordin verify`'s result for people, for an intact package.
pub fn verify_text(report: &Verification) -> String {
    let facets: Vec<String> = report
        .verified
        .facets
        .iter()
        .map(|f| {
            format!(
                "{} ({} in {}, {})",
                f.facet,
                count(f.files, "file"),
                count(f.chunks, "chunk"),
                show::size(f.size)
            )
        })
        .collect();
    let mut out = format!(
        "{} is intact\npackage {}\nimage {}\nfacets: {}\n",
        report.file.display(),
        report.package,
        report.image,
        // A manifest has at least one facet.
        facets.join(", ")
    );
    if report.signers.is_empty() {
        out.push_str("not signed\n");
    }
    for signer in &report.signers {
        let trusted = if signer.trusted() {
            "trusted".to_owned()
        } else {
            "not trusted".to_owned()
        };
        let line = match signer {
            Signer::Key { key, .. } => format!("signed by {key}, {trusted}"),
            Signer::Keyless {
                identity,
                issuer,
                failed,
                ..
            } => {
                let state = failed.as_ref().map_or(trusted, |why| {
                    format!("not trusted: it doesn't verify: {why}")
                });
                format!("signed by sigstore identity {identity} (issuer {issuer}), {state}")
            }
        };
        out.push_str(&show::safe(&line));
        out.push('\n');
    }
    out
}

/// Why an intact package isn't trusted, if it isn't.
pub fn verify_failure(report: &Verification) -> Option<String> {
    let file = report.file.display();
    match report.verdict() {
        Verdict::Trusted => None,
        Verdict::Unsigned => Some(format!("{file} is intact but not signed")),
        Verdict::Untrusted if report.trust_given => Some(format!(
            "{file} is intact, but no key given with --trust or identity given with --identity signed it"
        )),
        Verdict::Untrusted => Some(format!(
            "{file} is intact, but no signer is trusted; give the keys you trust with --trust, \
             or the sigstore identity with --identity and --issuer"
        )),
    }
}

/// `ordin verify`'s result as JSON, for an intact package.
pub fn verify_json(report: &Verification) -> String {
    let facets = report
        .verified
        .facets
        .iter()
        .map(|f| {
            object([
                ("chunks", int(f.chunks as u64)),
                ("facet", text(&f.facet)),
                ("files", int(f.files as u64)),
                ("size", int(f.size)),
            ])
        })
        .collect();
    let signatures = report
        .signers
        .iter()
        .map(|signer| match signer {
            Signer::Key { key, trusted } => {
                object([("key", text(key)), ("trusted", Value::Bool(*trusted))])
            }
            Signer::Keyless {
                identity,
                issuer,
                failed,
                trusted,
            } => object([
                ("error", failed.as_ref().map_or(Value::Null, text)),
                ("identity", text(identity)),
                ("issuer", text(issuer)),
                ("trusted", Value::Bool(*trusted)),
            ]),
        })
        .collect();
    json::canonical(&object([
        ("facets", Value::Array(facets)),
        ("file", text(report.file.display())),
        ("image", text(report.image)),
        ("licenses", int(report.verified.licenses as u64)),
        ("package", text(report.package)),
        ("result", text(report.verdict().name())),
        ("signatures", Value::Array(signatures)),
    ]))
}

/// `ordin verify`'s result as JSON, for a corrupt package.
pub fn corrupt_json(e: &anyhow::Error) -> String {
    json::canonical(&object([
        ("error", text(format!("{e:#}"))),
        ("result", text("corrupt")),
    ]))
}

/// An error as JSON.
pub fn error_json(e: &anyhow::Error) -> String {
    json::canonical(&object([("error", text(format!("{e:#}")))]))
}

/// The line a warning is printed as, made safe for a terminal.
fn warning_line(warning: &str) -> String {
    format!("ordin: warning: {}\n", show::safe(warning))
}

/// The line an error is printed as, made safe for a terminal.
fn error_line(message: &str) -> String {
    format!("ordin: error: {}\n", show::safe(message))
}

/// Prints a command's result: its warnings on standard error, then the
/// result on standard output.
pub fn print(result: &str, warnings: &[String]) {
    let mut err = std::io::stderr().lock();
    for w in warnings {
        // Nothing useful can be done if standard error is gone.
        let _ = err.write_all(warning_line(w).as_bytes());
    }
    let _ = std::io::stdout().lock().write_all(result.as_bytes());
}

/// The line a note is printed as, made safe for a terminal.
fn note_line(note: &str) -> String {
    format!("ordin: {}\n", show::safe(note))
}

/// Prints a note on what is happening on standard error.
pub fn print_note(note: &str) {
    let _ = std::io::stderr()
        .lock()
        .write_all(note_line(note).as_bytes());
}

/// Prints an error on standard error.
pub fn print_error(e: &anyhow::Error) {
    print_failure(&format!("{e:#}"));
}

/// Prints why a command failed on standard error.
pub fn print_failure(message: &str) {
    let _ = std::io::stderr()
        .lock()
        .write_all(error_line(message).as_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_was_staged_is_counted_in_words() {
        let plan = ordin_core::Digest::blake3(b"a plan");
        let staged = |packages, files| Staged {
            plan,
            generation: 2,
            record: ordin_core::Digest::blake3(b"a record"),
            packages,
            files,
            bytes: 0,
        };
        assert_eq!(
            staged_text(&staged(2, 1)),
            format!(
                "staged generation 2, from plan {plan}\n\
                 took 2 packages from the repository, and added 1 file object, 0 B\n"
            )
        );
        assert!(staged_text(&staged(0, 0)).contains("took 0 packages"));
        assert!(staged_text(&staged(1, 0)).contains("took 1 package from"));
        assert_eq!(
            staged_json(&staged(1, 3)),
            format!(
                "{{\"bytes\":0,\"files\":3,\"generation\":2,\"packages\":1,\
                 \"plan\":\"{plan}\",\"record\":\"{}\"}}",
                ordin_core::Digest::blake3(b"a record")
            )
        );
    }

    #[test]
    fn every_stage_of_a_job_is_said_in_words() {
        for (name, said) in [
            ("starting", "starting"),
            ("waiting", "waiting for the store's lock"),
            ("reading", "reading what the kept generations refer to"),
            ("removing", "removing"),
            ("checking", "checking the plan again"),
            ("opening", "opening the plan's snapshot"),
            ("fetching", "fetching and checking what the store lacks"),
            ("taking in", "taking the files into the store"),
            ("composing", "composing /usr"),
            ("staging", "staging the new generation"),
            // A stage a newer daemon has is said as it is named.
            ("later", "later"),
        ] {
            assert_eq!(stage(name), said);
        }
    }

    /// A plan from generation 2 that changes nothing, bound to a
    /// repository and its updates repository.
    fn unchanged() -> Shown {
        use ordin_core::{Algorithm, Arch, Digest};
        use ordin_plan::{
            Bound, Lock, Plan, Policy, Request, RoleVersions, Scope, Snapshot, Start,
        };
        let snapshot = |name: &str| Snapshot {
            name: name.to_owned(),
            index: Digest::new(Algorithm::Sha256, [1; 32]),
        };
        let bound = |url: &str, name: &str| Bound {
            url: url.to_owned(),
            versions: RoleVersions {
                root: 1,
                targets: 1,
                snapshot: 1,
                timestamp: 1,
            },
            snapshot: snapshot(name),
        };
        let lock = Lock {
            arch: Arch::X86_64,
            request: Vec::new(),
            snapshot: Some(snapshot("20261226T000000Z")),
            policy: Policy::default(),
            packages: Vec::new(),
            choices: Vec::new(),
            soft: Vec::new(),
        };
        let plan = Plan {
            request: Request::Update(std::collections::BTreeSet::new()),
            scope: Scope::System,
            from: Start {
                generation: 2,
                digest: Digest::blake3(b"record"),
                lock: Digest::blake3(b"lock"),
            },
            lock,
            changes: Vec::new(),
            repository: bound("https://example.org/r/", "20261226T000000Z"),
            updates: Some(bound("https://example.org/u/", "20261225T000000Z")),
            signatures: std::collections::BTreeMap::new(),
            expires: 1_798_243_200,
        };
        let digest = plan.digest().unwrap();
        let planned = ordin_api::Planned {
            digest,
            plan: serde_json::from_slice(&plan.to_canonical_bytes().unwrap()).unwrap(),
            signers: Vec::new(),
            updates: vec![ordin_api::Offered {
                name: "app".parse().unwrap(),
                version: "1.0-1+u1".to_owned(),
                package: Digest::blake3(b"u"),
                from_updates_repository: true,
            }],
            passed_over: Vec::new(),
        };
        Shown { planned, plan }
    }

    #[test]
    fn a_plan_that_changes_nothing_says_so_and_names_both_repositories() {
        let shown = unchanged();
        assert_eq!(
            plan_text(&shown),
            format!(
                "plan {}\nfrom generation 2, until 2026-12-26T00:00:00Z\n\
                 repository https://example.org/r/ at snapshot 20261226T000000Z\n\
                 updates repository https://example.org/u/ at snapshot 20261225T000000Z\n\
                 no package changes\n\
                 updates offered, which no plan takes yet:\n\
                 \x20 app 1.0-1+u1, from the updates repository\n",
                shown.planned.digest
            )
        );
    }

    #[test]
    fn a_side_without_facets_names_none() {
        let side_of = |facets: &[&str]| ordin_plan::Side {
            version: "1.0-1".parse().unwrap(),
            arch: ordin_core::Arch::Aarch64,
            manifest: ordin_core::Digest::blake3(b"m"),
            facets: facets.iter().map(|f| f.parse().unwrap()).collect(),
        };
        assert_eq!(side(&side_of(&[])), "1.0-1 (aarch64)");
        assert_eq!(
            side(&side_of(&["runtime", "doc"])),
            "1.0-1 (aarch64) [doc, runtime]"
        );
    }

    #[test]
    fn every_line_on_standard_error_is_safe_for_a_terminal() {
        assert_eq!(
            error_line("/usr/bin/\u{202e}txt.sh in facet runtime: \x1b[2Jwrong"),
            "ordin: error: /usr/bin/\\u{202e}txt.sh in facet runtime: \\u{1b}[2Jwrong\n"
        );
        assert_eq!(
            warning_line("/opt/x\u{2066}y: not declared\r"),
            "ordin: warning: /opt/x\\u{2066}y: not declared\\u{d}\n"
        );
        // Already escaped text and plain text are left as they are.
        assert_eq!(
            error_line(r"/x\u{1b}: a name: \\ é"),
            "ordin: error: /x\\u{1b}: a name: \\\\ é\n"
        );
    }

    #[test]
    fn a_corrupt_package_is_reported_exactly_in_json() {
        let e = anyhow::anyhow!("/usr/bin/\u{202e}txt.sh in facet runtime: wrong")
            .context("p.ordin is corrupt");
        assert_eq!(
            corrupt_json(&e),
            "{\"error\":\"p.ordin is corrupt: /usr/bin/\u{202e}txt.sh in facet runtime: wrong\",\
             \"result\":\"corrupt\"}"
        );
    }

    #[test]
    fn counts_are_plural_unless_one() {
        assert_eq!(count(0, "file"), "0 files");
        assert_eq!(count(1, "file"), "1 file");
        assert_eq!(count(2, "chunk"), "2 chunks");
        assert_eq!(plural(1, "directory", "directories"), "1 directory");
        assert_eq!(plural(3, "directory", "directories"), "3 directories");
    }
}
