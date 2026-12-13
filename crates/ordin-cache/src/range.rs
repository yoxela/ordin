// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! Which bytes of a file a request asks for: a `Range` header, of which
//! only a single range of bytes is honoured (RFC 9110, section 14).

/// The bytes a request asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Wanted {
    /// The whole file: no range was asked for, or one this cache doesn't
    /// honour, which RFC 9110 allows it to ignore.
    Whole,
    /// The bytes from `first` to `last`, both included.
    Part {
        /// The first byte.
        first: u64,
        /// The last byte.
        last: u64,
    },
    /// A range of bytes that the file doesn't have.
    Unsatisfiable,
}

/// The most digits a position may have: any `u64`.
const MAX_DIGITS: usize = 20;

fn number(text: &str) -> Option<u64> {
    if text.is_empty() || text.len() > MAX_DIGITS || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

/// What the `Range` header `header` asks for of a file of `len` bytes.
/// Several ranges, a unit other than `bytes`, or anything malformed is
/// ignored, and the whole file is given.
#[must_use]
pub fn wanted(header: Option<&str>, len: u64) -> Wanted {
    let Some(spec) = header.and_then(|h| h.strip_prefix("bytes=")) else {
        return Wanted::Whole;
    };
    let Some((first, last)) = spec.split_once('-') else {
        return Wanted::Whole;
    };
    match (first.is_empty(), last.is_empty()) {
        // `-n`: the last n bytes.
        (true, false) => match number(last) {
            None => Wanted::Whole,
            Some(0) => Wanted::Unsatisfiable,
            Some(_) if len == 0 => Wanted::Unsatisfiable,
            Some(n) => Wanted::Part {
                first: len.saturating_sub(n),
                last: len - 1,
            },
        },
        // `a-`: from a to the end.
        (false, true) => match number(first) {
            None => Wanted::Whole,
            Some(a) if a >= len => Wanted::Unsatisfiable,
            Some(a) => Wanted::Part {
                first: a,
                last: len - 1,
            },
        },
        // `a-b`.
        (false, false) => match (number(first), number(last)) {
            (Some(a), Some(b)) if a <= b => {
                if a >= len {
                    Wanted::Unsatisfiable
                } else {
                    Wanted::Part {
                        first: a,
                        last: b.min(len - 1),
                    }
                }
            }
            _ => Wanted::Whole,
        },
        (true, true) => Wanted::Whole,
    }
}

#[cfg(test)]
mod tests;
