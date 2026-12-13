// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! A PKCS#11 module, its tokens, and the keys on them.

use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use cryptoki::context::{CInitializeArgs, CInitializeFlags, Pkcs11};
use cryptoki::error::{Error as CkError, RvError};
use cryptoki::mechanism::Mechanism;
use cryptoki::mechanism::eddsa::{EddsaParams, EddsaSignatureScheme};
use cryptoki::object::{Attribute, AttributeType, KeyType, ObjectClass, ObjectHandle};
use cryptoki::session::{Session, SessionState, UserType};
use cryptoki::slot::{Slot, TokenInfo};
use cryptoki::types::AuthPin;
use ordin_sign::{P256PublicKey, PublicKey, RolePublicKey, p256_der_signature, sha256};
use zeroize::Zeroizing;

use crate::public::{Kind, public_of};
use crate::trust::trusted;
use crate::{Error, Uri};

/// How a PIN is asked for: given the token's label, the PIN, or why there
/// is none. It is asked only of a token without its own PIN pad.
pub type AskPin<'a> = &'a mut dyn FnMut(&str) -> Result<Zeroizing<String>, String>;

/// A PKCS#11 module, loaded and initialized. It is finalized when the
/// last of it and the keys opened through it are dropped.
pub struct Module(Arc<Loaded>);

/// A module that is finalized when dropped.
struct Loaded {
    context: Pkcs11,
    path: PathBuf,
}

impl Drop for Loaded {
    fn drop(&mut self) {
        // Nothing is left to use the module, so whether it finalized
        // cleanly changes nothing.
        if let Err(e) = self.context.clone().finalize() {
            drop(e);
        }
    }
}

impl fmt::Debug for Module {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Module({})", self.0.path.display())
    }
}

impl Module {
    /// Loads the module at `path`, which must be absolute and out of
    /// everyone's reach but root's and this user's, as must every
    /// directory above it. Links are followed; the file they lead to is
    /// what is loaded.
    ///
    /// # Errors
    ///
    /// The module isn't kept safely, or doesn't load or initialize.
    pub fn load(path: &Path) -> Result<Self, Error> {
        let me = rustix::process::geteuid().as_raw();
        let real = trusted(path, me)?;
        let fail = |reason: String| Error::Module {
            path: path.display().to_string(),
            reason,
        };
        let context = Pkcs11::new(&real).map_err(|e| fail(e.to_string()))?;
        context
            .initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK))
            .map_err(|e| fail(e.to_string()))?;
        Ok(Self(Arc::new(Loaded {
            context,
            path: real,
        })))
    }

    /// The path the module was loaded from, links followed.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.0.path
    }

    /// The one token `uri` names.
    fn token(&self, uri: &Uri) -> Result<(Slot, TokenInfo), Error> {
        let slots = self
            .0
            .context
            .get_slots_with_initialized_token()
            .map_err(Error::pkcs11("list its tokens"))?;
        let mut found = Vec::new();
        for slot in slots {
            let info = self
                .0
                .context
                .get_token_info(slot)
                .map_err(Error::pkcs11("describe a token"))?;
            if uri.names_token(
                info.label(),
                info.manufacturer_id(),
                info.model(),
                info.serial_number(),
            ) {
                found.push((slot, info));
            }
        }
        if found.len() > 1 {
            return Err(Error::Token(format!(
                "{} tokens could be the one {uri} names; name it with token=, serial= or both",
                found.len()
            )));
        }
        found
            .pop()
            .ok_or_else(|| Error::Token(format!("no token is the one {uri} names")))
    }

    /// A session on the one token `uri` names, logged in as its user.
    fn session(&self, uri: &Uri, write: bool, ask: AskPin<'_>) -> Result<Session, Error> {
        let (slot, info) = self.token(uri)?;
        let session = if write {
            self.0.context.open_rw_session(slot)
        } else {
            self.0.context.open_ro_session(slot)
        }
        .map_err(Error::pkcs11("open a session"))?;
        // A token logged in to already, through another key on it, is
        // logged in to for every session of this module: no PIN again.
        let state = session
            .get_session_info()
            .map_err(Error::pkcs11("describe a session"))?
            .session_state();
        if matches!(state, SessionState::RoUser | SessionState::RwUser) {
            return Ok(session);
        }
        let pin = if info.protected_authentication_path() {
            None
        } else {
            let pin = ask(info.label()).map_err(Error::Pin)?;
            if pin.is_empty() {
                return Err(Error::Pin("a PIN can't be empty".into()));
            }
            Some(AuthPin::from(pin.as_str()))
        };
        match session.login(UserType::User, pin.as_ref()) {
            Ok(()) | Err(CkError::Pkcs11(RvError::UserAlreadyLoggedIn, _)) => Ok(session),
            Err(CkError::Pkcs11(RvError::PinIncorrect, _)) => Err(Error::Pin(format!(
                "the token {:?} refused the PIN",
                info.label()
            ))),
            Err(CkError::Pkcs11(RvError::PinLocked, _)) => Err(Error::Pin(format!(
                "the token {:?} has locked its PIN",
                info.label()
            ))),
            Err(e) => Err(Error::pkcs11("log in")(e)),
        }
    }

    /// The key `uri` names, on the one token it names, after logging in
    /// with the PIN `ask` gives. The key must be a private key that signs,
    /// that the token keeps sensitive and won't let out, and whose public
    /// key, with the same ID, is Ed25519 or ECDSA P-256.
    ///
    /// # Errors
    ///
    /// No token or key, or more than one, is the one `uri` names; the PIN
    /// is refused; or the key isn't one Ordin signs with.
    pub fn key(&self, uri: &Uri, ask: AskPin<'_>) -> Result<TokenKey, Error> {
        let session = self.session(uri, false, ask)?;
        let (handle, public) = found(&session, uri)?;
        Ok(TokenKey {
            session: Mutex::new(session),
            handle,
            public,
            uri: uri.clone(),
            _module: Arc::clone(&self.0),
        })
    }

    /// Makes a key pair of `kind` on the one token `uri` names, labelled
    /// and identified as it says, with a random 16-byte ID if it gives
    /// none. The private key is made sensitive, and so it can never be
    /// let out; the public key is returned.
    ///
    /// # Errors
    ///
    /// `uri` gives no label, the token holds a key with its label or ID
    /// already, the PIN is refused, or the token can't make the key.
    pub fn generate(&self, uri: &Uri, kind: Kind, ask: AskPin<'_>) -> Result<RolePublicKey, Error> {
        let label = uri
            .object
            .as_deref()
            .ok_or_else(|| Error::Key(format!("{uri} gives no object, the new key's label")))?;
        let id = match &uri.id {
            Some(id) => id.clone(),
            None => {
                let mut id = vec![0u8; 16];
                getrandom::fill(&mut id).map_err(|_| Error::Random)?;
                id
            }
        };
        let session = self.session(uri, true, ask)?;
        for template in [
            vec![Attribute::Label(label.as_bytes().to_vec())],
            vec![Attribute::Id(id.clone())],
        ] {
            let held = session
                .find_objects(&template)
                .map_err(Error::pkcs11("look for keys"))?;
            if !held.is_empty() {
                return Err(Error::Key(format!(
                    "the token holds a key with the label or ID {uri} gives already"
                )));
            }
        }
        let (mechanism, params) = match kind {
            Kind::Ed25519 => (Mechanism::EccEdwardsKeyPairGen, crate::public::ED25519_OID),
            Kind::P256 => (Mechanism::EccKeyPairGen, crate::public::P256_OID),
        };
        let public = [
            Attribute::Token(true),
            Attribute::Private(false),
            Attribute::Verify(true),
            Attribute::EcParams(params.to_vec()),
            Attribute::Label(label.as_bytes().to_vec()),
            Attribute::Id(id.clone()),
        ];
        let private = [
            Attribute::Token(true),
            Attribute::Private(true),
            Attribute::Sensitive(true),
            Attribute::Extractable(false),
            Attribute::Sign(true),
            Attribute::Label(label.as_bytes().to_vec()),
            Attribute::Id(id.clone()),
        ];
        let (_, made) = session
            .generate_key_pair(&mechanism, &public, &private)
            .map_err(Error::pkcs11("make a key pair"))?;
        checked(&session, made, uri)
    }
}

/// The one private key `uri` names in `session`, checked, and its public
/// key.
fn found(session: &Session, uri: &Uri) -> Result<(ObjectHandle, RolePublicKey), Error> {
    let mut template = vec![Attribute::Class(ObjectClass::PRIVATE_KEY)];
    if let Some(label) = &uri.object {
        template.push(Attribute::Label(label.as_bytes().to_vec()));
    }
    if let Some(id) = &uri.id {
        template.push(Attribute::Id(id.clone()));
    }
    let handle = one(session, &template, || format!("the one {uri} names"))?;
    Ok((handle, checked(session, handle, uri)?))
}

/// The public key of the private key `handle`, once the key is found to
/// be one Ordin signs with; `uri` names it, for an error.
fn checked(session: &Session, handle: ObjectHandle, uri: &Uri) -> Result<RolePublicKey, Error> {
    let attributes = session
        .get_attributes(
            handle,
            &[
                AttributeType::KeyType,
                AttributeType::Sign,
                AttributeType::Sensitive,
                AttributeType::Extractable,
                AttributeType::Id,
            ],
        )
        .map_err(Error::pkcs11("describe the key"))?;
    let mut key_type = None;
    let (mut sign, mut sensitive, mut extractable) = (false, false, true);
    let mut id = Vec::new();
    for attribute in attributes {
        match attribute {
            Attribute::KeyType(t) => key_type = Some(t),
            Attribute::Sign(b) => sign = b,
            Attribute::Sensitive(b) => sensitive = b,
            Attribute::Extractable(b) => extractable = b,
            Attribute::Id(i) => id = i,
            _ => {}
        }
    }
    let kind = match key_type {
        Some(KeyType::EC_EDWARDS) => Kind::Ed25519,
        Some(KeyType::EC) => Kind::P256,
        other => {
            let shown = other.map_or_else(|| "unknown".to_owned(), |t| t.to_string());
            return Err(Error::Key(format!(
                "{uri} is a key of type {shown}; Ordin signs with Ed25519 or ECDSA P-256 keys"
            )));
        }
    };
    if !sign {
        return Err(Error::Key(format!(
            "{uri} is a key the token won't sign with"
        )));
    }
    if extractable || !sensitive {
        return Err(Error::Key(format!(
            "{uri} is a key the token would let out; Ordin signs only with a key that is \
             sensitive and not extractable"
        )));
    }
    if id.is_empty() {
        return Err(Error::Key(format!(
            "{uri} is a key without an ID, so its public key can't be found"
        )));
    }
    let public = one(
        session,
        &[
            Attribute::Class(ObjectClass::PUBLIC_KEY),
            Attribute::KeyType(match kind {
                Kind::Ed25519 => KeyType::EC_EDWARDS,
                Kind::P256 => KeyType::EC,
            }),
            Attribute::Id(id),
        ],
        || format!("the public key of {uri}"),
    )?;
    let attributes = session
        .get_attributes(public, &[AttributeType::EcParams, AttributeType::EcPoint])
        .map_err(Error::pkcs11("give the public key"))?;
    let (mut params, mut point) = (Vec::new(), Vec::new());
    for attribute in attributes {
        match attribute {
            Attribute::EcParams(p) => params = p,
            Attribute::EcPoint(p) => point = p,
            _ => {}
        }
    }
    public_of(kind, &params, &point).map_err(|why| Error::Key(format!("{uri}: {why}")))
}

/// The one object `template` finds; `what` says what it names, for an
/// error.
fn one(
    session: &Session,
    template: &[Attribute],
    what: impl Fn() -> String,
) -> Result<ObjectHandle, Error> {
    let mut handles = session
        .find_objects(template)
        .map_err(Error::pkcs11("look for keys"))?;
    if handles.len() > 1 {
        return Err(Error::Key(format!(
            "{} keys on the token could be {}; name it with object=, id= or both",
            handles.len(),
            what()
        )));
    }
    handles
        .pop()
        .ok_or_else(|| Error::Key(format!("no key on the token is {}", what())))
}

/// A key on a token, logged in to and ready to sign.
pub struct TokenKey {
    // Fields drop in order: the session is closed before the module may
    // be finalized.
    session: Mutex<Session>,
    handle: ObjectHandle,
    public: RolePublicKey,
    uri: Uri,
    _module: Arc<Loaded>,
}

impl fmt::Debug for TokenKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "TokenKey({}, {})", self.uri, self.public)
    }
}

impl TokenKey {
    /// The public key, as the token gives it.
    #[must_use]
    pub fn public_key(&self) -> RolePublicKey {
        self.public
    }

    /// The URI the key was opened by.
    #[must_use]
    pub fn uri(&self) -> &Uri {
        &self.uri
    }

    /// Signs `message` on the token: with Ed25519, the 64 bytes of the
    /// signature; with ECDSA P-256, of its SHA-256 digest, in DER. Each
    /// signature is checked against the public key before it is returned.
    ///
    /// # Errors
    ///
    /// The token couldn't sign, or its signature doesn't verify.
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        let session = self
            .session
            .lock()
            .map_err(|_| Error::Key(format!("{}'s session failed while signing", self.uri)))?;
        let bad = || Error::Signature(self.public.to_string());
        match self.public {
            RolePublicKey::Ed25519(key) => {
                let mechanism = Mechanism::Eddsa(EddsaParams::new(EddsaSignatureScheme::Pure));
                let sig = session
                    .sign(&mechanism, self.handle, message)
                    .map_err(Error::pkcs11("sign"))?;
                ed25519_checked(&key, message, sig).ok_or_else(bad)
            }
            RolePublicKey::P256(key) => {
                let digest = sha256(message);
                let sig = session
                    .sign(&Mechanism::Ecdsa, self.handle, &digest)
                    .map_err(Error::pkcs11("sign"))?;
                p256_checked(&key, message, &sig).ok_or_else(bad)
            }
        }
    }
}

/// `sig`, if it is `key`'s Ed25519 signature of `message`.
fn ed25519_checked(key: &PublicKey, message: &[u8], sig: Vec<u8>) -> Option<Vec<u8>> {
    key.verifies_tuf(message, &sig).then_some(sig)
}

/// The DER of `sig`, r and s as a token gives them, if it is `key`'s
/// signature of `message`.
fn p256_checked(key: &P256PublicKey, message: &[u8], sig: &[u8]) -> Option<Vec<u8>> {
    let fixed = <[u8; 64]>::try_from(sig).ok()?;
    if !key.verifies_fixed(message, &fixed) {
        return None;
    }
    p256_der_signature(&fixed)
}

#[cfg(test)]
mod tests {
    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
    use ordin_sign::SecretKey;

    use super::*;

    #[test]
    fn a_signature_is_returned_only_if_it_verifies() {
        let secret = SecretKey::generate().unwrap();
        let key = secret.public_key();
        let sig = secret.sign_tuf(b"{}").unwrap().to_vec();
        assert_eq!(ed25519_checked(&key, b"{}", sig.clone()), Some(sig.clone()));
        assert_eq!(ed25519_checked(&key, b"{1}", sig.clone()), None);
        assert_eq!(ed25519_checked(&key, b"{}", sig[..63].to_vec()), None);

        let pair = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
        let key = P256PublicKey::from_sec1(pair.public_key().as_ref()).unwrap();
        let fixed = pair.sign(&SystemRandom::new(), b"{}").unwrap();
        let der = p256_checked(&key, b"{}", fixed.as_ref()).unwrap();
        assert!(key.verifies(b"{}", &der));
        assert_eq!(p256_checked(&key, b"{1}", fixed.as_ref()), None);
        assert_eq!(p256_checked(&key, b"{}", &fixed.as_ref()[..63]), None);
        assert_eq!(p256_checked(&key, b"{}", &der), None);
    }
}
