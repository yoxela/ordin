// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! Why a token key couldn't be used.

/// Why a token key couldn't be used. No variant holds a PIN.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// A key's URI isn't one Ordin takes.
    #[error("{0}")]
    Uri(String),
    /// The module couldn't be trusted or loaded.
    #[error("the PKCS#11 module {path}: {reason}")]
    Module {
        /// The path given.
        path: String,
        /// What is wrong.
        reason: String,
    },
    /// No token, or more than one, is the one a URI names.
    #[error("{0}")]
    Token(String),
    /// The PIN was refused, or none was given.
    #[error("{0}")]
    Pin(String),
    /// No key, or more than one, is the one a URI names, or the key is
    /// not one Ordin signs with.
    #[error("{0}")]
    Key(String),
    /// The token failed at something it was asked.
    #[error("the token couldn't {what}: {reason}")]
    Pkcs11 {
        /// What it was asked.
        what: &'static str,
        /// Its answer.
        reason: String,
    },
    /// The token's signature doesn't verify against its public key.
    #[error("the token's signature doesn't verify against the key's public key {0}")]
    Signature(String),
    /// The operating system gave no random bytes.
    #[error("no random bytes from the operating system")]
    Random,
}

impl Error {
    pub(crate) fn pkcs11(what: &'static str) -> impl FnOnce(cryptoki::error::Error) -> Self {
        move |e| Self::Pkcs11 {
            what,
            reason: e.to_string(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_token_failure_says_what_it_was_asked() {
        let e = Error::pkcs11("sign")(cryptoki::error::Error::NotSupported);
        assert_eq!(
            e,
            Error::Pkcs11 {
                what: "sign",
                reason: cryptoki::error::Error::NotSupported.to_string(),
            }
        );
        assert!(e.to_string().starts_with("the token couldn't sign: "));
    }
}
