// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! What the program prints: on standard output, the one line a command
//! gives; on standard error, why it failed. Logs go to standard error too,
//! through `tracing`.

use std::fmt::Write as _;
use std::io::Write;
use std::net::SocketAddr;

use ordin_core::json::{self, Value};

/// `text`, safe to print on a terminal: control characters and the
/// bidirectional formatting characters are written as `\u{…}`.
pub fn safe(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        let reorders = matches!(
            c,
            '\u{61c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
        );
        if c.is_control() || reorders {
            let _ = write!(out, "\\u{{{:x}}}", u32::from(c));
        } else {
            out.push(c);
        }
    }
    out
}

/// What `ordin-repo cache serve` says once it serves `names` on
/// `address`.
pub fn serving(address: SocketAddr, names: &[&str], json: bool) -> String {
    if json {
        let fields = [
            ("listening".to_owned(), Value::Str(address.to_string())),
            (
                "repositories".to_owned(),
                Value::Array(names.iter().map(|n| Value::Str((*n).to_owned())).collect()),
            ),
        ];
        let mut line = json::canonical(&Value::Object(fields.into_iter().collect()));
        line.push('\n');
        line
    } else {
        format!("serving {} on https://{address}/\n", names.join(", "))
    }
}

/// The error `e`, as JSON or as a line for a person.
pub fn error_text(e: &anyhow::Error, json: bool) -> String {
    let message = format!("{e:#}");
    if json {
        let mut line = json::canonical(&Value::Object(
            [("error".to_owned(), Value::Str(message))]
                .into_iter()
                .collect(),
        ));
        line.push('\n');
        line
    } else {
        format!("ordin-repo: error: {}\n", safe(&message))
    }
}

/// Prints `text` on standard output, at once.
pub fn print(text: &str) {
    let mut out = std::io::stdout().lock();
    // Nothing useful can be done if standard output is gone.
    let _ = out.write_all(text.as_bytes());
    let _ = out.flush();
}

/// Prints the error `e`: as JSON on standard output, or on standard error.
pub fn error(e: &anyhow::Error, json: bool) {
    let text = error_text(e, json);
    if json {
        print(&text);
    } else {
        let _ = std::io::stderr().lock().write_all(text.as_bytes());
    }
}

#[cfg(test)]
mod tests;
