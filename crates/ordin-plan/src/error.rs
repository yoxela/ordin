// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! Why a lock or generation record was refused, and where.

use std::fmt;

/// What is wrong.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ErrorKind {
    /// The text is larger than its format allows.
    TooLarge {
        /// The limit, in bytes.
        max: usize,
        /// Its size, in bytes.
        len: usize,
    },
    /// The bytes aren't UTF-8.
    NotUtf8,
    /// The text isn't acceptable JSON.
    Json(String),
    /// The bytes aren't the canonical encoding: they first differ
    /// at this byte.
    NotCanonical {
        /// The first byte that differs.
        at: usize,
    },
    /// A value has the wrong JSON type.
    WrongType {
        /// What was expected.
        expected: &'static str,
        /// What was found.
        found: &'static str,
    },
    /// A required field is missing.
    Missing(&'static str),
    /// A field the format doesn't have.
    UnknownField(String),
    /// An empty array or object, which must be left out instead.
    Empty,
    /// A value outside its grammar.
    Invalid(String),
    /// A rule of the format is broken.
    Rule(String),
}

impl fmt::Display for ErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge { max, len } => {
                write!(f, "{len} bytes, more than the {max} allowed")
            }
            Self::NotUtf8 => f.write_str("not UTF-8"),
            Self::Json(e) => write!(f, "not acceptable JSON: {e}"),
            Self::NotCanonical { at } => {
                write!(
                    f,
                    "not the canonical encoding (first difference at byte {at})"
                )
            }
            Self::WrongType { expected, found } => write!(f, "expected {expected}, found {found}"),
            Self::Missing(key) => write!(f, "the field {key} is missing"),
            Self::UnknownField(key) => write!(f, "{key} isn't a field of this format"),
            Self::Empty => f.write_str("empty; leave the field out instead"),
            Self::Invalid(why) | Self::Rule(why) => f.write_str(why),
        }
    }
}

/// A lock or generation record that was refused: what is wrong, and at
/// which field.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub struct Error {
    /// Where, as a dotted path with array positions: `packages[3].version`.
    /// Empty for the whole of it.
    pub path: String,
    /// What.
    pub kind: ErrorKind,
}

impl Error {
    pub(crate) fn at(path: &str, kind: ErrorKind) -> Self {
        Self {
            path: path.to_owned(),
            kind,
        }
    }

    pub(crate) fn whole(kind: ErrorKind) -> Self {
        Self::at("", kind)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.path.is_empty() {
            write!(f, "{}", self.kind)
        } else {
            write!(f, "{}: {}", self.path, self.kind)
        }
    }
}
