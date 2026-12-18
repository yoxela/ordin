// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! What `ordin repo init` and `ordin repo publish` (ORD-300), `ordin repo
//! grants` (ORD-301), `ordin repo gc` (ORD-302), `ordin repo verify`
//! (ORD-310), `ordin repo push` (ORD-321), and `ordin repo root`,
//! `targets`, `sign` and `apply` (ORD-311) print.

use std::collections::BTreeMap;
use std::path::Path;

use ordin_core::json::{self, Value};
use ordin_repo::grants::Grants;
use ordin_repo::{Checked, Contents, Count, Draft, PassedOver, RootPin, Signers, Stale, Swept};

use super::{count, int, object, show, text};
use crate::repo::{
    AppliedDrafts, Cleaned, Copied, Done, Drafted, Granted, Made, SignedDraft, UpdatesVerified,
    Verified,
};

/// `ordin repo init`'s result as text.
#[must_use]
pub fn init_text(m: &Made) -> String {
    let mut lines = vec![
        show::safe(&format!("made repository {}", m.dir.display())),
        format!("snapshot {} (empty)", m.init.snapshot),
        format!(
            "grants {} ({})",
            m.init.grants.file_name(),
            count(m.namespaces, "namespace")
        ),
    ];
    for (role, key) in &m.keys {
        lines.push(format!("{role} key {key}"));
    }
    for (role, threshold) in ["root", "targets"].into_iter().zip(m.thresholds) {
        let keys = m.keys.iter().filter(|(r, _)| *r == role).count();
        lines.push(format!("{role} threshold {threshold} of {keys}"));
    }
    lines.push(String::new());
    lines.join("\n")
}

/// `ordin repo init`'s result as JSON.
#[must_use]
pub fn init_json(m: &Made) -> String {
    // The offline roles may have several keys, the online ones one each.
    let mut keys = std::collections::BTreeMap::new();
    for (role, key) in &m.keys {
        if matches!(*role, "root" | "targets") {
            let list = keys
                .entry((*role).to_owned())
                .or_insert_with(|| Value::Array(Vec::new()));
            if let Value::Array(list) = list {
                list.push(text(key));
            }
        } else {
            keys.insert((*role).to_owned(), text(key));
        }
    }
    let [root, targets] = m.thresholds;
    json::canonical(&object([
        ("grants", text(m.init.grants.file_name())),
        ("index", text(m.init.index.file_name())),
        ("keys", Value::Object(keys)),
        ("namespaces", int(m.namespaces as u64)),
        ("repository", text(m.dir.display())),
        ("snapshot", text(&m.init.snapshot)),
        (
            "thresholds",
            object([("root", int(root.get())), ("targets", int(targets.get()))]),
        ),
    ]))
}

fn count_json(c: Count) -> Value {
    object([
        ("reused", int(c.reused as u64)),
        ("written", int(c.written as u64)),
    ])
}

/// `ordin repo publish`'s result as text.
#[must_use]
pub fn publish_text(d: &Done) -> String {
    let p = &d.published;
    let mut lines = vec![show::safe(&format!(
        "published snapshot {} to {} (after {})",
        p.snapshot,
        d.dir.display(),
        p.previous
    ))];
    for o in &p.packages {
        let what = if o.added { "added" } else { "already there" };
        lines.push(show::safe(&format!(
            "{what}: {} ({}, from {})",
            o.identity,
            o.package,
            o.file.display()
        )));
    }
    let c = |c: Count, what: &str| {
        format!(
            "{} written, {} already there",
            count(c.written, what),
            c.reused
        )
    };
    lines.push(format!(
        "{} in the snapshot",
        count(usize::try_from(p.total).unwrap_or(usize::MAX), "package")
    ));
    lines.push(format!(
        "{}; {}; {}",
        c(p.chunks, "chunk"),
        c(p.objects, "object"),
        c(p.shards, "shard")
    ));
    lines.push(format!(
        "metadata: index {}, snapshot {}, timestamp {}",
        p.versions[0], p.versions[1], p.versions[2]
    ));
    lines.push(String::new());
    let mut text = lines.join("\n");
    if let Some(copied) = &d.copied {
        text += &push_text(copied);
    }
    text
}

/// `ordin repo push`'s result as text.
#[must_use]
pub fn push_text(c: &Copied) -> String {
    let p = &c.pushed;
    let there = |c: Count, what: &str| {
        format!(
            "{} pushed, {} already there",
            count(c.written, what),
            c.reused
        )
    };
    [
        show::safe(&format!(
            "pushed snapshot {} of {} to {}",
            p.snapshot,
            c.dir.display(),
            c.registry
        )),
        format!(
            "{}; {}",
            there(p.packages, "package"),
            there(p.files, "file")
        ),
        format!("{}, {}", there(p.blobs, "blob"), show::size(p.bytes)),
        format!("metadata: timestamp {}", p.timestamp),
        String::new(),
    ]
    .join("\n")
}

fn pushed_json(c: &Copied) -> Value {
    let p = &c.pushed;
    object([
        ("blobs", count_json(p.blobs)),
        ("bytes", int(p.bytes)),
        ("files", count_json(p.files)),
        ("packages", count_json(p.packages)),
        ("registry", text(&c.registry)),
        ("repository", text(c.dir.display())),
        ("snapshot", text(&p.snapshot)),
        ("timestamp", int(p.timestamp)),
    ])
}

/// `ordin repo push`'s result as JSON.
#[must_use]
pub fn push_json(c: &Copied) -> String {
    json::canonical(&pushed_json(c))
}

/// `ordin repo publish`'s result as JSON.
#[must_use]
pub fn publish_json(d: &Done) -> String {
    let p = &d.published;
    let packages = p
        .packages
        .iter()
        .map(|o| {
            object([
                ("added", Value::Bool(o.added)),
                ("arch", text(&o.identity.arch)),
                ("file", text(o.file.display())),
                ("name", text(&o.identity.name)),
                ("package", text(o.package)),
                ("version", text(&o.identity.version)),
            ])
        })
        .collect();
    json::canonical(&object([
        ("chunks", count_json(p.chunks)),
        ("index", text(p.index.file_name())),
        ("objects", count_json(p.objects)),
        ("packages", Value::Array(packages)),
        ("previous", text(&p.previous)),
        ("pushed", d.copied.as_ref().map_or(Value::Null, pushed_json)),
        ("repository", text(d.dir.display())),
        ("shards", count_json(p.shards)),
        ("snapshot", text(&p.snapshot)),
        ("total", int(p.total)),
        (
            "versions",
            object([
                ("index", int(p.versions[0])),
                ("snapshot", int(p.versions[1])),
                ("timestamp", int(p.versions[2])),
            ]),
        ),
    ]))
}

/// `ordin repo grants`' result as text.
#[must_use]
pub fn grants_text(g: &Granted) -> String {
    let s = &g.set;
    let before = if s.previous == s.grants {
        "unchanged; targets renewed".to_owned()
    } else {
        format!("before: {}", s.previous.file_name())
    };
    let [targets, index, snapshot, timestamp] = s.versions;
    [
        show::safe(&format!(
            "set grants {} ({}) in {}",
            s.grants.file_name(),
            count(g.namespaces, "namespace"),
            g.dir.display()
        )),
        before,
        format!(
            "metadata: targets {targets}, index {index}, snapshot {snapshot}, timestamp {timestamp}"
        ),
        String::new(),
    ]
    .join("\n")
}

/// `ordin repo grants`' result as JSON.
#[must_use]
pub fn grants_json(g: &Granted) -> String {
    let s = &g.set;
    let [targets, index, snapshot, timestamp] = s.versions;
    json::canonical(&object([
        ("grants", text(s.grants.file_name())),
        ("namespaces", int(g.namespaces as u64)),
        ("previous", text(s.previous.file_name())),
        ("repository", text(g.dir.display())),
        (
            "versions",
            object([
                ("index", int(index)),
                ("snapshot", int(snapshot)),
                ("targets", int(targets)),
                ("timestamp", int(timestamp)),
            ]),
        ),
    ]))
}

/// Snapshot names, joined, or "none".
fn names(list: &[String]) -> String {
    if list.is_empty() {
        "none".to_owned()
    } else {
        list.join(", ")
    }
}

/// `ordin repo gc`'s result as text.
#[must_use]
pub fn gc_text(c: &Cleaned) -> String {
    let g = &c.collected;
    let verb = if c.dry_run { "would remove" } else { "removed" };
    let n = |x: u64| usize::try_from(x).unwrap_or(usize::MAX);
    // Each kind's count and bytes, removed or left.
    let files = |pick: fn(Swept) -> (u64, u64)| {
        let [snapshots, objects, chunks] = [g.snapshots, g.objects, g.chunks].map(pick);
        let bytes = [snapshots, objects, chunks]
            .iter()
            .fold(0_u64, |sum, (_, b)| sum.saturating_add(*b));
        format!(
            "{}, {} and {}, {}",
            count(n(snapshots.0), "index file"),
            count(n(objects.0), "object"),
            count(n(chunks.0), "chunk"),
            show::size(bytes)
        )
    };
    let kept: Vec<String> = g
        .kept
        .iter()
        .map(|k| {
            if *k == g.current {
                format!("{k} (current)")
            } else {
                k.clone()
            }
        })
        .collect();
    [
        show::safe(&format!("repository {}", c.dir.display())),
        format!("kept snapshots: {}", kept.join(", ")),
        format!("{verb} snapshots: {}", names(&g.removed)),
        format!("{verb} {}", files(|s| (s.removed, s.removed_bytes))),
        format!(
            "left until older than the grace: {}",
            files(|s| (s.waiting, s.waiting_bytes))
        ),
        String::new(),
    ]
    .join("\n")
}

fn swept_json(s: Swept) -> Value {
    object([
        ("removed", int(s.removed)),
        ("removed_bytes", int(s.removed_bytes)),
        ("waiting", int(s.waiting)),
        ("waiting_bytes", int(s.waiting_bytes)),
    ])
}

/// `ordin repo gc`'s result as JSON.
#[must_use]
pub fn gc_json(c: &Cleaned) -> String {
    let g = &c.collected;
    let list = |l: &[String]| Value::Array(l.iter().map(text).collect());
    json::canonical(&object([
        ("chunks", swept_json(g.chunks)),
        ("current", text(&g.current)),
        ("dry_run", Value::Bool(c.dry_run)),
        ("kept", list(&g.kept)),
        ("objects", swept_json(g.objects)),
        ("removed", list(&g.removed)),
        ("repository", text(c.dir.display())),
        ("snapshots", swept_json(g.snapshots)),
        ("waiting", list(&g.waiting)),
    ]))
}

/// `ordin repo verify`'s result as text.
#[must_use]
pub fn verify_text(v: &Verified) -> String {
    let mut lines = vec![show::safe(&format!(
        "verified repository {}",
        v.repository.display()
    ))];
    lines.extend(checked_lines(&v.root, &v.checked, v.state.as_deref()));
    if let Some(u) = &v.updates {
        lines.push(show::safe(&format!(
            "verified updates repository {}",
            u.url
        )));
        lines.extend(checked_lines(&u.root, &u.checked, u.state.as_deref()));
    }
    lines.push(String::new());
    lines.join("\n")
}

/// The lines saying what was checked of one repository.
fn checked_lines(root: &RootPin, c: &Checked, state: Option<&Path>) -> Vec<String> {
    let n = |x: u64| usize::try_from(x).unwrap_or(usize::MAX);
    let mut lines = vec![
        format!("root {root}"),
        format!(
            "snapshot {}: {} checked, under {}",
            c.snapshot,
            count(n(c.packages), "package"),
            count(c.namespaces, "namespace")
        ),
        format!(
            "versions: root {}, targets {}, snapshot {}, timestamp {}",
            c.versions.root, c.versions.targets, c.versions.snapshot, c.versions.timestamp
        ),
        format!("timestamp expires {}", c.timestamp_expires),
    ];
    if c.on_other_bases > 0 {
        lines.push(format!(
            "{}: {} on a base the repository holds, {} on one this snapshot holds",
            count(n(c.updates), "update package"),
            n(c.on_other_bases),
            n(c.updates.saturating_sub(c.on_other_bases))
        ));
    } else if c.updates > 0 {
        lines.push(format!(
            "{}, each on a base the snapshot holds",
            count(n(c.updates), "update package")
        ));
    }
    if let Some(d) = &c.contents {
        lines.push(format!(
            "contents: {} of {} bytes, from {}, under {}",
            count(n(d.files), "file"),
            d.bytes,
            count(n(d.chunks), "chunk"),
            count(n(d.trees), "tree")
        ));
    }
    if let Some(state) = state {
        lines.push(show::safe(&format!(
            "trusted state kept in {}",
            state.display()
        )));
    }
    lines
}

/// The roles whose metadata had expired, as JSON.
pub(crate) fn stale_json(stale: &[Stale]) -> Value {
    let role = |s: &Stale| object([("expired", text(s.expired)), ("role", text(&s.role))]);
    Value::Array(stale.iter().map(role).collect())
}

/// The mirrors passed over, as JSON.
pub(crate) fn passed_over_json(passed_over: &[PassedOver]) -> Value {
    let mirror = |m: &PassedOver| object([("mirror", text(&m.mirror)), ("why", text(&m.why))]);
    Value::Array(passed_over.iter().map(mirror).collect())
}

/// `ordin repo verify`'s result as JSON.
#[must_use]
pub fn verify_json(v: &Verified) -> String {
    let mut all = checked_json(&v.root, &v.checked, v.state.as_deref());
    all.insert("repository".to_owned(), text(v.repository.display()));
    let updates = v.updates.as_ref().map_or(Value::Null, updates_json);
    all.insert("updates_repository".to_owned(), updates);
    json::canonical(&Value::Object(all))
}

/// What was checked of the updates repository, as JSON.
fn updates_json(u: &UpdatesVerified) -> Value {
    let mut all = checked_json(&u.root, &u.checked, u.state.as_deref());
    all.insert("url".to_owned(), text(&u.url));
    Value::Object(all)
}

/// What was checked of one repository, as JSON's members.
fn checked_json(root: &RootPin, c: &Checked, state: Option<&Path>) -> BTreeMap<String, Value> {
    let contents = c.contents.map_or(Value::Null, |d| {
        object([
            ("bytes", int(d.bytes)),
            ("chunks", int(d.chunks)),
            ("files", int(d.files)),
            ("trees", int(d.trees)),
        ])
    });
    let members = [
        ("contents", contents),
        ("namespaces", int(c.namespaces as u64)),
        ("on_other_bases", int(c.on_other_bases)),
        ("packages", int(c.packages)),
        ("passed_over", passed_over_json(&c.passed_over)),
        ("root", text(root)),
        ("snapshot", text(&c.snapshot)),
        ("stale", stale_json(&c.stale)),
        ("updates", int(c.updates)),
        ("state", state.map_or(Value::Null, |s| text(s.display()))),
        ("timestamp_expires", text(c.timestamp_expires)),
        (
            "versions",
            object([
                ("root", int(c.versions.root)),
                ("snapshot", int(c.versions.snapshot)),
                ("targets", int(c.versions.targets)),
                ("timestamp", int(c.versions.timestamp)),
            ]),
        ),
    ];
    members
        .into_iter()
        .map(|(k, v)| (k.to_owned(), v))
        .collect()
}

/// What `draft` says, one line each, each made safe to show: its role,
/// version and expiry, then the keys of a root or the grants of a
/// `targets`, with `grants`' namespaces if given.
fn draft_lines(draft: &Draft, grants: Option<&Grants>) -> Vec<String> {
    let mut lines = vec![format!(
        "{} version {}, expires {}",
        draft.role(),
        draft.version(),
        draft.expires()
    )];
    match draft.contents() {
        Contents::Root(keys) => {
            for (role, signers) in [("root", &keys.root), ("targets", &keys.targets)] {
                lines.push(format!(
                    "{role}: {} of {} must sign",
                    signers.threshold,
                    count(signers.keys.len(), "key")
                ));
                for key in &signers.keys {
                    // Only root keys sign a root.
                    let signed = role == "root" && draft.signed_by(key).unwrap_or(false);
                    let mark = if signed { " (signed)" } else { "" };
                    lines.push(format!("  key {key}{mark}"));
                }
            }
            lines.push(format!("snapshot: key {}", keys.snapshot));
            lines.push(format!("timestamp: key {}", keys.timestamp));
        }
        Contents::Targets(layout) => {
            lines.push(format!("grants: {}", layout.grants.file_name()));
            for ns in grants.map(Grants::namespaces).unwrap_or_default() {
                lines.push(show::safe(&format!(
                    "  namespace {}: may publish {}",
                    ns.name,
                    ns.provides.join(", ")
                )));
                for key in &ns.keys {
                    lines.push(format!("    key {key}"));
                }
                for pin in &ns.identities {
                    lines.push(show::safe(&format!(
                        "    sigstore identity {} (issuer {})",
                        pin.identity, pin.issuer
                    )));
                }
            }
            lines.push(format!("index: key {}", layout.index));
        }
    }
    lines.push(count(draft.signature_count(), "signature"));
    lines
}

/// What `ordin repo sign` shows before it asks: the draft, as text.
#[must_use]
pub fn draft_review(draft: &Draft, grants: Option<&Grants>) -> String {
    let mut lines = draft_lines(draft, grants);
    lines.push(String::new());
    lines.join("\n")
}

/// A role's keys and threshold as JSON.
fn signers_json(s: &Signers) -> Value {
    object([
        ("keys", Value::Array(s.keys.iter().map(text).collect())),
        ("threshold", int(s.threshold.get())),
    ])
}

/// What `draft` says, as JSON fields.
fn draft_fields(draft: &Draft) -> Vec<(&'static str, Value)> {
    let contents = match draft.contents() {
        Contents::Root(keys) => object([
            ("root", signers_json(&keys.root)),
            ("snapshot", text(keys.snapshot)),
            ("targets", signers_json(&keys.targets)),
            ("timestamp", text(keys.timestamp)),
        ]),
        Contents::Targets(layout) => object([
            ("grants", text(layout.grants.file_name())),
            ("index", text(layout.index)),
        ]),
    };
    vec![
        ("contents", contents),
        ("expires", text(draft.expires())),
        ("role", text(draft.role())),
        ("signatures", int(draft.signature_count() as u64)),
        ("version", int(draft.version())),
    ]
}

/// An object of `fields`, in any order.
fn fields(fields: Vec<(&'static str, Value)>) -> Value {
    Value::Object(fields.into_iter().map(|(k, v)| (k.to_owned(), v)).collect())
}

/// `ordin repo root`'s or `ordin repo targets`' result as text.
#[must_use]
pub fn drafted_text(d: &Drafted) -> String {
    let mut lines = vec![show::safe(&format!(
        "drafted {} version {} of {} in {}",
        d.draft.role(),
        d.draft.version(),
        d.dir.display(),
        d.out.display()
    ))];
    lines.extend(draft_lines(&d.draft, None));
    lines.push("sign it with ordin repo sign, then apply it with ordin repo apply".to_owned());
    lines.push(String::new());
    lines.join("\n")
}

/// `ordin repo root`'s or `ordin repo targets`' result as JSON.
#[must_use]
pub fn drafted_json(d: &Drafted) -> String {
    let mut all = draft_fields(&d.draft);
    all.push(("draft", text(d.out.display())));
    all.push(("repository", text(d.dir.display())));
    json::canonical(&fields(all))
}

/// `ordin repo sign`'s result as text.
#[must_use]
pub fn signed_text(s: &SignedDraft) -> String {
    let mut lines = vec![show::safe(&format!(
        "signed {} with {}",
        s.path.display(),
        s.key
    ))];
    lines.extend(draft_lines(&s.draft, s.grants.as_ref()));
    lines.push(String::new());
    lines.join("\n")
}

/// `ordin repo sign`'s result as JSON.
#[must_use]
pub fn signed_json(s: &SignedDraft) -> String {
    let mut all = draft_fields(&s.draft);
    all.push(("draft", text(s.path.display())));
    all.push(("key", text(s.key)));
    json::canonical(&fields(all))
}

/// A role's version before and after, as text.
fn change(role: &str, [before, after]: [u64; 2]) -> String {
    if before == after {
        format!("{role} version {after}, as it was")
    } else {
        format!("{role} version {before} -> {after}")
    }
}

/// `ordin repo apply`'s result as text.
#[must_use]
pub fn applied_text(a: &AppliedDrafts) -> String {
    let p = &a.applied;
    let [index, snapshot, timestamp] = p.versions;
    [
        show::safe(&format!("applied drafts to {}", a.dir.display())),
        change("root", p.root),
        change("targets", p.targets),
        format!("grants {}", p.grants.file_name()),
        format!("metadata: index {index}, snapshot {snapshot}, timestamp {timestamp}"),
        String::new(),
    ]
    .join("\n")
}

/// `ordin repo apply`'s result as JSON.
#[must_use]
pub fn applied_json(a: &AppliedDrafts) -> String {
    let p = &a.applied;
    let [index, snapshot, timestamp] = p.versions;
    let pair = |[before, after]: [u64; 2]| object([("after", int(after)), ("before", int(before))]);
    json::canonical(&object([
        ("grants", text(p.grants.file_name())),
        ("repository", text(a.dir.display())),
        ("root", pair(p.root)),
        ("targets", pair(p.targets)),
        (
            "versions",
            object([
                ("index", int(index)),
                ("snapshot", int(snapshot)),
                ("timestamp", int(timestamp)),
            ]),
        ),
    ]))
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use jiff::Timestamp;
    use ordin_repo::{Checked, ContentCount, RootPin, Versions};

    use super::*;

    fn verified(stale: Vec<Stale>, state: Option<PathBuf>) -> Verified {
        Verified {
            repository: PathBuf::from("repo"),
            root: RootPin::of(b"root"),
            state,
            checked: Checked {
                snapshot: "20261209T120000Z".to_owned(),
                versions: Versions {
                    root: 2,
                    targets: 3,
                    snapshot: 4,
                    timestamp: 5,
                },
                timestamp_expires: "2026-12-16T12:00:00Z".parse::<Timestamp>().unwrap(),
                stale,
                packages: 1,
                updates: 0,
                on_other_bases: 0,
                namespaces: 2,
                contents: None,
                passed_over: Vec::new(),
            },
            updates: None,
        }
    }

    #[test]
    fn a_check_says_what_it_trusted_and_checked() {
        let v = verified(Vec::new(), None);
        assert_eq!(
            verify_text(&v),
            format!(
                "verified repository repo\nroot {}\nsnapshot 20261209T120000Z: 1 package checked, under 2 namespaces\nversions: root 2, targets 3, snapshot 4, timestamp 5\ntimestamp expires 2026-12-16T12:00:00Z\n",
                RootPin::of(b"root")
            )
        );
        assert!(v.warnings().is_empty());
        let json: Value = json::parse(&verify_json(&v)).unwrap();
        let Value::Object(m) = json else {
            panic!("not an object")
        };
        assert_eq!(m["state"], Value::Null);
        assert_eq!(m["contents"], Value::Null);
        assert_eq!(m["stale"], Value::Array(Vec::new()));
        assert_eq!(m["passed_over"], Value::Array(Vec::new()));
        assert_eq!(m["packages"], Value::Int(1));
        assert_eq!(m["updates"], Value::Int(0));
        assert_eq!(m["namespaces"], Value::Int(2));
        assert_eq!(m["root"], text(RootPin::of(b"root")));
        assert_eq!(m["timestamp_expires"], text("2026-12-16T12:00:00Z"));
    }

    #[test]
    fn update_packages_are_counted() {
        let mut v = verified(Vec::new(), None);
        v.checked.packages = 3;
        v.checked.updates = 2;
        assert!(
            verify_text(&v).contains("timestamp expires 2026-12-16T12:00:00Z\n2 update packages, each on a base the snapshot holds\n"),
            "{}",
            verify_text(&v)
        );
        let json: Value = json::parse(&verify_json(&v)).unwrap();
        let Value::Object(m) = json else {
            panic!("not an object")
        };
        assert_eq!(m["updates"], Value::Int(2));
    }

    #[test]
    fn a_mirror_passed_over_is_warned_about_and_listed() {
        let mut v = verified(Vec::new(), None);
        v.checked.passed_over = vec![PassedOver {
            mirror: "https://a.example/".to_owned(),
            why: "it is broken".to_owned(),
        }];
        assert_eq!(
            v.warnings(),
            ["the mirror https://a.example/ was passed over: it is broken"]
        );
        let json: Value = json::parse(&verify_json(&v)).unwrap();
        let Value::Object(m) = json else {
            panic!("not an object")
        };
        assert_eq!(
            m["passed_over"],
            Value::Array(vec![object([
                ("mirror", text("https://a.example/")),
                ("why", text("it is broken")),
            ])])
        );
    }

    #[test]
    fn a_deep_check_says_what_it_read() {
        let mut v = verified(Vec::new(), None);
        v.checked.contents = Some(ContentCount {
            trees: 1,
            files: 3,
            bytes: 12_345,
            chunks: 4,
        });
        assert!(
            verify_text(&v)
                .contains("\ncontents: 3 files of 12345 bytes, from 4 chunks, under 1 tree\n"),
            "{}",
            verify_text(&v)
        );
        let json: Value = json::parse(&verify_json(&v)).unwrap();
        let Value::Object(m) = json else {
            panic!("not an object")
        };
        assert_eq!(
            m["contents"],
            object([
                ("bytes", int(12_345)),
                ("chunks", int(4)),
                ("files", int(3)),
                ("trees", int(1)),
            ])
        );
    }

    #[test]
    fn stale_metadata_accepted_is_warned_about_and_listed() {
        let expired: Timestamp = "2026-12-01T00:00:00Z".parse().unwrap();
        let v = verified(
            vec![Stale {
                role: "timestamp".to_owned(),
                expired,
            }],
            Some(PathBuf::from("/var/lib/ordin/trust")),
        );
        assert_eq!(
            v.warnings(),
            [
                "the timestamp metadata expired at 2026-12-01T00:00:00Z; it was accepted only because --allow-stale was given"
            ]
        );
        assert!(
            verify_text(&v).ends_with("trusted state kept in /var/lib/ordin/trust\n"),
            "{}",
            verify_text(&v)
        );
        assert_eq!(
            verify_json(&v),
            format!(
                r#"{{"contents":null,"namespaces":2,"on_other_bases":0,"packages":1,"passed_over":[],"repository":"repo","root":"{}","snapshot":"20261209T120000Z","stale":[{{"expired":"2026-12-01T00:00:00Z","role":"timestamp"}}],"state":"/var/lib/ordin/trust","timestamp_expires":"2026-12-16T12:00:00Z","updates":0,"updates_repository":null,"versions":{{"root":2,"snapshot":4,"targets":3,"timestamp":5}}}}"#,
                RootPin::of(b"root")
            )
        );
    }
}
