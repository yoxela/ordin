// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! What `ordin repo init` and `ordin repo publish` (ORD-300), `ordin repo
//! grants` (ORD-301), `ordin repo gc` (ORD-302) and `ordin repo verify`
//! (ORD-310) print.

use ordin_core::json::{self, Value};
use ordin_repo::{Count, Swept};

use super::{count, int, object, show, text};
use crate::repo::{Cleaned, Done, Granted, Made, Verified};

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
    lines.push(String::new());
    lines.join("\n")
}

/// `ordin repo init`'s result as JSON.
#[must_use]
pub fn init_json(m: &Made) -> String {
    let keys = m
        .keys
        .iter()
        .map(|(role, key)| ((*role).to_owned(), text(key)))
        .collect();
    json::canonical(&object([
        ("grants", text(m.init.grants.file_name())),
        ("index", text(m.init.index.file_name())),
        ("keys", Value::Object(keys)),
        ("namespaces", int(m.namespaces as u64)),
        ("repository", text(m.dir.display())),
        ("snapshot", text(&m.init.snapshot)),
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
    lines.join("\n")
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
    let c = &v.checked;
    let n = |x: u64| usize::try_from(x).unwrap_or(usize::MAX);
    let mut lines = vec![
        show::safe(&format!("verified repository {}", v.dir.display())),
        format!("root {}", v.root),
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
    if let Some(state) = &v.state {
        lines.push(show::safe(&format!(
            "trusted state kept in {}",
            state.display()
        )));
    }
    lines.push(String::new());
    lines.join("\n")
}

/// `ordin repo verify`'s result as JSON.
#[must_use]
pub fn verify_json(v: &Verified) -> String {
    let c = &v.checked;
    let stale = c
        .stale
        .iter()
        .map(|s| object([("expired", text(s.expired)), ("role", text(&s.role))]))
        .collect();
    json::canonical(&object([
        ("namespaces", int(c.namespaces as u64)),
        ("packages", int(c.packages)),
        ("repository", text(v.dir.display())),
        ("root", text(v.root)),
        ("snapshot", text(&c.snapshot)),
        ("stale", Value::Array(stale)),
        (
            "state",
            v.state.as_ref().map_or(Value::Null, |s| text(s.display())),
        ),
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
    ]))
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use jiff::Timestamp;
    use ordin_repo::{Checked, RootPin, Stale, Versions};

    use super::*;

    fn verified(stale: Vec<Stale>, state: Option<PathBuf>) -> Verified {
        Verified {
            dir: PathBuf::from("repo"),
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
                namespaces: 2,
            },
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
        assert_eq!(m["stale"], Value::Array(Vec::new()));
        assert_eq!(m["packages"], Value::Int(1));
        assert_eq!(m["namespaces"], Value::Int(2));
        assert_eq!(m["root"], text(RootPin::of(b"root")));
        assert_eq!(m["timestamp_expires"], text("2026-12-16T12:00:00Z"));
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
                r#"{{"namespaces":2,"packages":1,"repository":"repo","root":"{}","snapshot":"20261209T120000Z","stale":[{{"expired":"2026-12-01T00:00:00Z","role":"timestamp"}}],"state":"/var/lib/ordin/trust","timestamp_expires":"2026-12-16T12:00:00Z","versions":{{"root":2,"snapshot":4,"targets":3,"timestamp":5}}}}"#,
                RootPin::of(b"root")
            )
        );
    }
}
