// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! Keyless signing (ORD-141): a sigstore bundle over a package's message,
//! made with a CI job's OIDC identity.
//!
//! [`sign`] presents the identity token to Fulcio, which issues a
//! certificate for a fresh key that lives only in memory, signs the
//! message with it, and records the signature in Rekor, the public
//! transparency log. The bundle it returns holds the certificate, the
//! signature and the log's proof, as canonical JSON; `ordin-sign` reads and
//! verifies it.
//!
//! **An identity in Rekor is public and permanent.** A token for a CI job
//! names the workflow that ran. A token from a person's login names their
//! email address, so a token with an email claim is refused unless the
//! caller passes [`Email::Publish`]. There is no interactive login here at
//! all: the token comes from the CI environment ([`Token::Ambient`]) or
//! from the caller ([`Token::Jwt`]).
//!
//! This is the only Ordin crate that talks to Fulcio and Rekor. It uses
//! Sigstore's public-good instance, as `sigstore-sign` embeds its
//! addresses, over HTTPS.

use ordin_core::json;
use sigstore_oidc::IdentityToken;
use sigstore_sign::{SigningContext, SigningServices, SigstoreInstance};

/// Where the identity token comes from.
#[derive(Clone, PartialEq, Eq)]
pub enum Token {
    /// The CI environment's own: GitHub Actions' (with `id-token: write`),
    /// GitLab CI's, Buildkite's and others `ambient-id` knows, with the
    /// audience `sigstore`.
    Ambient,
    /// A JWT the caller already has.
    Jwt(String),
}

impl std::fmt::Debug for Token {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Ambient => f.write_str("Ambient"),
            // A token is a credential: it is never shown.
            Self::Jwt(_) => f.write_str("Jwt(..)"),
        }
    }
}

/// Whether a token naming an email address may be used.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Email {
    /// Refuse it: the address would be published in Rekor.
    Refuse,
    /// Use it, publishing the address permanently.
    Publish,
}

/// Why keyless signing failed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// No CI identity token was found.
    #[error(
        "no CI identity token was found; in GitHub Actions, give the job `permissions: id-token: write`, or pass a token"
    )]
    NoAmbientToken,
    /// The token isn't a JWT Ordin can read.
    #[error("the identity token: {0}")]
    BadToken(String),
    /// The token has expired.
    #[error("the identity token for {0} has expired")]
    Expired(String),
    /// The token names an email address, which would be published.
    #[error(
        "the identity token names the email address {0}, which Rekor would publish permanently; sign from CI, or allow it explicitly"
    )]
    Email(String),
    /// The signing services failed.
    #[error("signing with sigstore: {0}")]
    Sigstore(String),
    /// The bundle couldn't be put in canonical JSON.
    #[error("the bundle sigstore returned: {0}")]
    Bundle(String),
}

/// What signing made.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signed {
    /// The bundle, as canonical JSON.
    pub bundle: Vec<u8>,
    /// The identity the token named.
    pub identity: String,
    /// The OIDC issuer the token named.
    pub issuer: String,
}

/// Reads and checks a token: a JWT, not expired, and without an email
/// address unless `email` allows one. Its signature isn't checked here;
/// Fulcio checks it.
///
/// # Errors
///
/// Returns an error saying which of these doesn't hold.
pub fn check_token(jwt: &str, email: Email) -> Result<IdentityToken, Error> {
    let token = IdentityToken::from_jwt(jwt.trim()).map_err(|e| Error::BadToken(e.to_string()))?;
    if token.is_expired() {
        return Err(Error::Expired(token.identity().to_owned()));
    }
    if let (Some(address), Email::Refuse) = (token.email(), email) {
        return Err(Error::Email(address.to_owned()));
    }
    Ok(token)
}

/// Turns `sigstore-sign`'s JSON into canonical JSON (RFC 8785), the form a
/// `.ordin` file holds.
///
/// # Errors
///
/// Returns an error if the text isn't JSON.
pub fn canonical(bundle_json: &str) -> Result<Vec<u8>, Error> {
    let value = json::parse(bundle_json).map_err(|e| Error::Bundle(e.0))?;
    Ok(json::canonical(&value).into_bytes())
}

/// Signs `message` with the identity in `token`: Fulcio issues the
/// certificate and Rekor logs the signature. Blocks until both have
/// answered.
///
/// # Errors
///
/// No token was found or it was refused (see [`check_token`]), or Fulcio
/// or Rekor failed.
pub fn sign(message: &[u8], token: &Token, email: Email) -> Result<Signed, Error> {
    let services = SigningServices::from_embedded(SigstoreInstance::PublicGood)
        .map_err(|e| Error::Sigstore(e.to_string()))?;
    sign_with(message, token, email, services)
}

/// [`sign`], with these Fulcio and Rekor addresses.
fn sign_with(
    message: &[u8],
    token: &Token,
    email: Email,
    services: SigningServices,
) -> Result<Signed, Error> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| Error::Sigstore(e.to_string()))?;
    runtime.block_on(async {
        let jwt = match token {
            Token::Jwt(jwt) => jwt.clone(),
            Token::Ambient => IdentityToken::detect_ambient()
                .await
                .map_err(|e| Error::BadToken(e.to_string()))?
                .ok_or(Error::NoAmbientToken)?
                .expose_secret()
                .to_owned(),
        };
        let token = check_token(&jwt, email)?;
        let identity = token.identity().to_owned();
        let issuer = token.issuer().to_owned();
        online(message, token, services).await.map(|bundle| Signed {
            bundle,
            identity,
            issuer,
        })
    })
}

/// The part that talks to Fulcio and Rekor.
async fn online(
    message: &[u8],
    token: IdentityToken,
    services: SigningServices,
) -> Result<Vec<u8>, Error> {
    let bundle = SigningContext::new(services)
        .signer(token)
        .sign(message)
        .await
        .map_err(|e| Error::Sigstore(e.to_string()))?;
    let text = bundle.to_json().map_err(|e| Error::Bundle(e.to_string()))?;
    canonical(&text)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A JWT with `claims` as its payload. Its signature is nothing:
    /// [`check_token`] never checks one.
    fn jwt(claims: &str) -> String {
        use std::fmt::Write as _;
        // base64url without padding, written out here so the test needs no
        // crate of its own.
        const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut out = String::new();
        for chunk in claims.as_bytes().chunks(3) {
            let b = [
                chunk[0],
                *chunk.get(1).unwrap_or(&0),
                *chunk.get(2).unwrap_or(&0),
            ];
            let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
            for i in 0..=chunk.len() {
                let index = (n >> (18 - 6 * i)) & 63;
                out.write_char(char::from(ALPHABET[index as usize]))
                    .unwrap();
            }
        }
        format!("eyJhbGciOiJSUzI1NiJ9.{out}.c2ln")
    }

    const LATER: i64 = 4_102_444_800; // 2100-01-01

    fn claims(extra: &str, exp: i64) -> String {
        format!(
            r#"{{"iss":"https://token.actions.githubusercontent.com","sub":"repo:org/repo:ref:refs/heads/main","aud":"sigstore","exp":{exp},"iat":0{extra}}}"#
        )
    }

    #[test]
    fn a_ci_token_is_read_and_a_persons_is_refused() {
        let token = check_token(&format!("{}\n", jwt(&claims("", LATER))), Email::Refuse).unwrap();
        assert_eq!(
            token.issuer(),
            "https://token.actions.githubusercontent.com"
        );
        assert_eq!(token.identity(), "repo:org/repo:ref:refs/heads/main");
        let person = jwt(&claims(
            r#","email":"someone@example.org","email_verified":true"#,
            LATER,
        ));
        assert_eq!(
            check_token(&person, Email::Refuse).unwrap_err().to_string(),
            "the identity token names the email address someone@example.org, which Rekor would publish permanently; sign from CI, or allow it explicitly"
        );
        assert!(check_token(&person, Email::Publish).is_ok());
        let expired = jwt(&claims("", 1));
        assert_eq!(
            check_token(&expired, Email::Publish)
                .unwrap_err()
                .to_string(),
            "the identity token for repo:org/repo:ref:refs/heads/main has expired"
        );
        for bad in ["", "a.b", "a.!.c"] {
            assert!(
                check_token(bad, Email::Publish)
                    .unwrap_err()
                    .to_string()
                    .starts_with("the identity token: "),
                "{bad}"
            );
        }
    }

    #[test]
    fn a_token_is_never_shown() {
        assert_eq!(format!("{:?}", Token::Jwt("secret".to_owned())), "Jwt(..)");
        assert_eq!(format!("{:?}", Token::Ambient), "Ambient");
    }

    #[test]
    fn bundles_become_canonical_json() {
        assert_eq!(
            canonical("{ \"b\": 1, \"a\": [true] }").unwrap(),
            br#"{"a":[true],"b":1}"#
        );
        assert!(
            canonical("{")
                .unwrap_err()
                .to_string()
                .starts_with("the bundle sigstore returned: ")
        );
    }

    #[test]
    fn a_service_that_doesnt_answer_is_an_error() {
        // Nothing listens on port 9 here, so this sends nothing anywhere.
        let services = SigningServices::new("https://127.0.0.1:9", "https://127.0.0.1:9");
        let token = Token::Jwt(jwt(&claims("", LATER)));
        let e = sign_with(b"m", &token, Email::Refuse, services).unwrap_err();
        assert!(matches!(e, Error::Sigstore(_)), "{e:?}");
        assert!(e.to_string().starts_with("signing with sigstore: "), "{e}");
    }

    #[test]
    fn ambient_signing_without_a_ci_token_fails() {
        // Tests run where there is no CI token, or one without permission:
        // nothing is signed either way.
        assert!(sign(b"m", &Token::Ambient, Email::Refuse).is_err());
    }

    #[test]
    fn a_refused_token_stops_signing_before_any_request() {
        // Refused before Fulcio is asked, so this needs no network.
        let person = jwt(&claims(r#","email":"someone@example.org""#, LATER));
        let e = sign(b"m", &Token::Jwt(person), Email::Refuse).unwrap_err();
        assert!(matches!(e, Error::Email(_)), "{e:?}");
        let e = sign(b"m", &Token::Jwt(jwt(&claims("", 1))), Email::Refuse).unwrap_err();
        assert!(matches!(e, Error::Expired(_)), "{e:?}");
    }
}
