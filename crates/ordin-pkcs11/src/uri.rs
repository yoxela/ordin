// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! Which key on which token: a PKCS#11 URI (RFC 7512), read strictly.
//!
//! Only the attributes that name a token and a key are taken: `token`,
//! `manufacturer`, `serial` and `model` for the token, `object` (its
//! label) and `id` for the key, each at most once. A query is refused
//! whole, so a URI never carries a PIN (`pin-value`, `pin-source`) or a
//! module (`module-path`, `module-name`): the PIN is asked for or read
//! from a file kept as a secret, and the module is given on its own.

use std::fmt;
use std::str::FromStr;

use crate::Error;

/// The scheme every key URI starts with.
pub const SCHEME: &str = "pkcs11:";

/// The longest URI read.
pub const MAX_URI: usize = 2048;

/// The longest key label or ID, in bytes.
pub const MAX_OBJECT: usize = 256;

/// A key on a token, by the attributes a PKCS#11 URI gives. Every
/// attribute given must match; at least `object` or `id` is given.
#[derive(Clone, Default, PartialEq, Eq, Hash)]
pub struct Uri {
    /// The token's label.
    pub token: Option<String>,
    /// The token's manufacturer.
    pub manufacturer: Option<String>,
    /// The token's serial number.
    pub serial: Option<String>,
    /// The token's model.
    pub model: Option<String>,
    /// The key's label.
    pub object: Option<String>,
    /// The key's ID.
    pub id: Option<Vec<u8>>,
}

impl Uri {
    /// Whether a token with these fields, as its token information gives
    /// them without their padding, is the one this names.
    #[must_use]
    pub fn names_token(&self, label: &str, manufacturer: &str, model: &str, serial: &str) -> bool {
        [
            (&self.token, label),
            (&self.manufacturer, manufacturer),
            (&self.model, model),
            (&self.serial, serial),
        ]
        .iter()
        .all(|(want, have)| want.as_deref().is_none_or(|w| w == *have))
    }
}

/// The attributes read, with the most bytes each may have: the sizes of
/// PKCS#11's token information fields, and [`MAX_OBJECT`].
const ATTRIBUTES: [(&str, usize); 6] = [
    ("token", 32),
    ("manufacturer", 32),
    ("serial", 16),
    ("model", 16),
    ("object", MAX_OBJECT),
    ("id", MAX_OBJECT),
];

fn bad(reason: impl fmt::Display) -> Error {
    Error::Uri(format!("a key's PKCS#11 URI {reason}"))
}

impl FromStr for Uri {
    type Err = Error;

    fn from_str(text: &str) -> Result<Self, Error> {
        if text.len() > MAX_URI {
            return Err(bad(format_args!("is over {MAX_URI} bytes")));
        }
        let path = text
            .strip_prefix(SCHEME)
            .ok_or_else(|| bad(format_args!("starts with {SCHEME:?}")))?;
        if path.contains('?') {
            return Err(bad(
                "takes no query: give the PIN at the prompt or with --pin-file, \
                 and the module with --pkcs11-module",
            ));
        }
        if path.contains('#') {
            return Err(bad("takes no fragment"));
        }
        let mut uri = Self::default();
        for part in path.split(';') {
            let (name, value) = part
                .split_once('=')
                .ok_or_else(|| bad(format_args!("has {part:?}, which isn't name=value")))?;
            let &(_, max) = ATTRIBUTES.iter().find(|(n, _)| *n == name).ok_or_else(|| {
                bad(format_args!(
                    "has the attribute {name:?}; only token, manufacturer, serial, \
                         model, object and id are taken"
                ))
            })?;
            let bytes = decode(value).ok_or_else(|| {
                bad(format_args!(
                    "has {name}={value:?}, which isn't encoded as RFC 7512 says"
                ))
            })?;
            if bytes.is_empty() || bytes.len() > max {
                return Err(bad(format_args!(
                    "gives {name} as {} bytes; it takes 1 to {max}",
                    bytes.len()
                )));
            }
            let slot = match name {
                "id" => {
                    if uri.id.replace(bytes).is_some() {
                        return Err(bad(format_args!("has {name} twice")));
                    }
                    continue;
                }
                "token" => &mut uri.token,
                "manufacturer" => &mut uri.manufacturer,
                "serial" => &mut uri.serial,
                "model" => &mut uri.model,
                _ => &mut uri.object,
            };
            let text = String::from_utf8(bytes)
                .ok()
                .filter(|t| !t.contains(char::is_control))
                .ok_or_else(|| bad(format_args!("gives {name} as bytes that aren't UTF-8 text")))?;
            if slot.replace(text).is_some() {
                return Err(bad(format_args!("has {name} twice")));
            }
        }
        if uri.object.is_none() && uri.id.is_none() {
            return Err(bad(
                "names no key: give its object (label), its id, or both",
            ));
        }
        Ok(uri)
    }
}

/// Whether `b` may stand for itself in a path attribute's value: RFC
/// 7512's unreserved characters and `pk11-res-avail` other than `;`.
fn literal(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"-._~:[]@!$'()*+,=&".contains(&b)
}

fn hex_value(digit: u8) -> Option<u8> {
    char::from(digit)
        .to_digit(16)
        .and_then(|d| u8::try_from(d).ok())
}

/// The bytes a path attribute's value stands for, if it is encoded as RFC
/// 7512 says.
fn decode(value: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(value.len());
    let mut bytes = value.bytes();
    while let Some(b) = bytes.next() {
        if b == b'%' {
            let high = hex_value(bytes.next()?)?;
            let low = hex_value(bytes.next()?)?;
            out.push(high * 16 + low);
        } else if literal(b) {
            out.push(b);
        } else {
            return None;
        }
    }
    Some(out)
}

fn encode(f: &mut fmt::Formatter<'_>, bytes: &[u8]) -> fmt::Result {
    for &b in bytes {
        if literal(b) && b != b'&' && b != b'=' {
            write!(f, "{}", char::from(b))?;
        } else {
            write!(f, "%{b:02X}")?;
        }
    }
    Ok(())
}

/// The URI in one form for each key: the attributes given, in a fixed
/// order, with every byte that may need it percent-encoded.
impl fmt::Display for Uri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(SCHEME)?;
        let mut first = true;
        let text = [
            ("token", &self.token),
            ("manufacturer", &self.manufacturer),
            ("serial", &self.serial),
            ("model", &self.model),
            ("object", &self.object),
        ];
        let parts = text
            .iter()
            .filter_map(|(name, value)| Some((*name, value.as_deref()?.as_bytes())))
            .chain(self.id.as_deref().map(|id| ("id", id)));
        for (name, value) in parts {
            if !first {
                f.write_str(";")?;
            }
            first = false;
            write!(f, "{name}=")?;
            encode(f, value)?;
        }
        Ok(())
    }
}

impl fmt::Debug for Uri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Uri({self})")
    }
}

#[cfg(test)]
mod tests;
