// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! What `ordin status`, `ordin list` and `ordin owns` print (ORD-240).

use ordin_core::json::{self, Value};
use ordin_plan::Package;

use super::{count, int, object, show, text};
use crate::query::{Listing, Owned, Status};

/// The refs that point at generation `n`, by name.
fn refs_of(s: &Status, n: u64) -> Vec<&'static str> {
    s.refs
        .iter()
        .filter(|(_, at)| *at == Some(n))
        .map(|(name, _)| name.as_str())
        .collect()
}

/// `ordin status`'s result as text.
#[must_use]
pub fn status_text(s: &Status) -> String {
    let refs: Vec<String> = s
        .refs
        .iter()
        .map(|(name, at)| match at {
            Some(n) => format!("{} {n}", name.as_str()),
            None => format!("{} none", name.as_str()),
        })
        .collect();
    let mut lines = vec![
        show::safe(&format!("system {}", s.root.display())),
        format!("refs: {}", refs.join(", ")),
        format!("{}:", count(s.generations.len(), "generation")),
    ];
    for g in &s.generations {
        let named = refs_of(s, g.number);
        let mut line = format!("  {}", g.number);
        if !named.is_empty() {
            line.push_str(&format!(" ({})", named.join(", ")));
        }
        line.push_str(&format!(": {}", count(g.packages, "package")));
        if let Some(parent) = g.parent {
            line.push_str(&format!(", made from {parent}"));
        }
        lines.push(line);
        let request = if g.request.is_empty() {
            "nothing".to_owned()
        } else {
            g.request.join(", ")
        };
        lines.push(show::safe(&format!("    request: {request}")));
        if let Some(image) = &g.image {
            lines.push(format!("    /usr image: {image}"));
        }
        lines.push(format!("    record: {}", g.record));
    }
    lines.join("\n") + "\n"
}

/// `ordin status`'s result as JSON.
#[must_use]
pub fn status_json(s: &Status) -> String {
    let refs = s
        .refs
        .iter()
        .map(|(name, at)| (name.as_str().to_owned(), at.map_or(Value::Null, int)))
        .collect();
    let generations = s
        .generations
        .iter()
        .map(|g| {
            object([
                ("image", g.image.map_or(Value::Null, text)),
                ("lock", text(g.lock)),
                ("number", int(g.number)),
                ("packages", int(g.packages as u64)),
                ("parent", g.parent.map_or(Value::Null, int)),
                ("record", text(g.record)),
                (
                    "refs",
                    Value::Array(refs_of(s, g.number).into_iter().map(text).collect()),
                ),
                (
                    "request",
                    Value::Array(g.request.iter().map(text).collect()),
                ),
            ])
        })
        .collect();
    json::canonical(&object([
        ("generations", Value::Array(generations)),
        ("refs", Value::Object(refs)),
        ("root", text(s.root.display())),
    ]))
}

/// A package, as `ordin list` shows it.
fn package_line(p: &Package) -> String {
    let facets: Vec<String> = p.facets.iter().map(ToString::to_string).collect();
    show::safe(&format!(
        "  {} {} ({}) [{}]",
        p.name,
        p.version,
        p.arch,
        facets.join(", ")
    ))
}

/// `ordin list`'s result as text.
#[must_use]
pub fn list_text(l: &Listing) -> String {
    let mut lines = vec![show::safe(&format!(
        "generation {} of {}: {}",
        l.generation,
        l.root.display(),
        count(l.lock.packages.len(), "package")
    ))];
    lines.extend(l.lock.packages.iter().map(package_line));
    lines.join("\n") + "\n"
}

/// `ordin list`'s result as JSON: each package as the lock has it.
#[must_use]
pub fn list_json(l: &Listing) -> String {
    let packages = l
        .lock
        .packages
        .iter()
        .map(|p| {
            object([
                ("arch", text(p.arch)),
                ("facets", Value::Array(p.facets.iter().map(text).collect())),
                ("manifest", text(p.manifest)),
                ("name", text(&p.name)),
                ("version", text(&p.version)),
            ])
        })
        .collect();
    json::canonical(&object([
        ("generation", int(l.generation)),
        ("packages", Value::Array(packages)),
        ("root", text(l.root.display())),
    ]))
}

/// `ordin owns`'s result as text: a line for each path.
#[must_use]
pub fn owns_text(o: &Owned) -> String {
    let lines: Vec<String> = o
        .paths
        .iter()
        .map(|(path, found)| {
            let names: Vec<&str> = found.iter().map(|n| n.as_str()).collect();
            let from = if names.is_empty() {
                "no package".to_owned()
            } else {
                names.join(", ")
            };
            show::safe(&format!("{path}: {from}"))
        })
        .collect();
    lines.join("\n") + "\n"
}

/// `ordin owns`'s result as JSON.
#[must_use]
pub fn owns_json(o: &Owned) -> String {
    let paths = o
        .paths
        .iter()
        .map(|(path, found)| {
            object([
                ("packages", Value::Array(found.iter().map(text).collect())),
                ("path", text(path)),
            ])
        })
        .collect();
    json::canonical(&object([
        ("generation", int(o.generation)),
        ("paths", Value::Array(paths)),
        ("root", text(o.root.display())),
    ]))
}

#[cfg(test)]
mod tests;
