// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! What `ordin repo init` and `ordin repo publish` print (ORD-300).

use ordin_core::json::{self, Value};
use ordin_repo::Count;

use super::{count, int, object, show, text};
use crate::repo::{Done, Made};

/// `ordin repo init`'s result as text.
#[must_use]
pub fn init_text(m: &Made) -> String {
    let mut lines = vec![
        show::safe(&format!("made repository {}", m.dir.display())),
        format!("snapshot {} (empty)", m.init.snapshot),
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
        ("index", text(m.init.index.file_name())),
        ("keys", Value::Object(keys)),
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
