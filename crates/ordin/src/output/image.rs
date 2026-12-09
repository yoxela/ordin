// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! What `ordin image` prints (ORD-231): the disk's layout, then the
//! install into its root partition as `ordin install` prints it.

use ordin_core::json::{self, Value};
use ordin_image::{Layout, Partition, Size};

use super::{install_text, install_value, int, object, show, text};
use crate::image::Image;

/// A size or offset, in its largest whole unit.
fn size(bytes: u64) -> String {
    Size::new(bytes).to_string()
}

/// The disk's lines.
fn disk_lines(out: &str, l: &Layout) -> Vec<String> {
    let mut lines = vec![show::safe(&format!(
        "disk image {out}: {}, disk {}",
        size(l.size()),
        l.disk
    ))];
    let root = format!("root for {}, ext4 with fs-verity", l.arch);
    for (number, p, holds) in [
        (1, &l.esp, "EFI system partition, FAT32"),
        (2, &l.root, root.as_str()),
    ] {
        lines.push(format!(
            "  partition {number} ({}): {} from {}, {holds}, {}",
            p.name,
            size(p.size()),
            size(p.offset()),
            p.uuid
        ));
    }
    lines
}

/// `ordin image`'s result as text.
#[must_use]
pub fn image_text(i: &Image) -> String {
    let mut text = String::new();
    if let Some(layout) = &i.layout {
        text = disk_lines(&i.out.display().to_string(), layout).join("\n") + "\n";
    }
    text + &install_text(&i.install)
}

/// A partition as JSON.
fn partition(number: u64, p: &Partition) -> Value {
    object([
        ("name", text(p.name)),
        ("number", int(number)),
        ("offset", int(p.offset())),
        ("size", int(p.size())),
        ("type", text(p.kind)),
        ("uuid", text(p.uuid)),
    ])
}

/// `ordin image`'s result as JSON: the disk, if it was made, and the
/// install as `ordin install --json` has it.
#[must_use]
pub fn image_json(i: &Image) -> String {
    let disk = i.layout.as_ref().map_or(Value::Null, |l| {
        object([
            ("arch", text(l.arch)),
            ("guid", text(l.disk)),
            (
                "partitions",
                Value::Array(vec![partition(1, &l.esp), partition(2, &l.root)]),
            ),
            ("size", int(l.size())),
        ])
    });
    json::canonical(&object([
        ("disk", disk),
        ("install", install_value(&i.install)),
        ("out", text(i.out.display())),
        (
            "warnings",
            Value::Array(i.warnings.iter().map(text).collect()),
        ),
    ]))
}

#[cfg(test)]
mod tests;
