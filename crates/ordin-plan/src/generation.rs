// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! A generation's record, and the refs that point at generations.
//! `GENERATION.md` is the reference for both.

use std::collections::BTreeMap;

use ordin_core::json::{self, MAX_INT, Value};
use ordin_core::{Algorithm, Digest};

use crate::error::{Error, ErrorKind};
use crate::json::{Obj, R, check_size, rule, s};

/// The record format's major version.
pub const GENERATION_FORMAT: i64 = 1;

/// The largest generation record or ref, in bytes.
pub const MAX_RECORD_SIZE: usize = 64 << 10;

/// A generation: a resolved system, numbered in the order generations
/// were made. Its record never changes; whether it is current, staged,
/// committed or booted is what the refs say.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Generation {
    /// Its number: 1 for the first, one more than the last for each next.
    pub number: u64,
    /// The identity of its lock, which is in the store.
    pub lock: Digest,
    /// The generation it was made from; none for the first.
    pub parent: Option<Parent>,
    /// The composed `/usr`, once it is.
    pub usr: Option<Usr>,
}

/// The generation another was made from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Parent {
    /// Its number.
    pub number: u64,
    /// The identity of its record.
    pub digest: Digest,
}

/// A generation's composed `/usr`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Usr {
    /// The fs-verity digest of its image, which every mount pins.
    pub image: Digest,
}

/// What a ref points at: a generation, by number and by the identity of
/// its record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ref {
    /// The generation's number.
    pub generation: u64,
    /// The identity of its record.
    pub digest: Digest,
}

/// A number's JSON value, if it fits.
fn int(n: u64) -> R<Value> {
    i64::try_from(n)
        .ok()
        .filter(|n| *n <= MAX_INT)
        .map(Value::Int)
        .ok_or_else(|| Error::whole(ErrorKind::Rule(format!("{n} is too large"))))
}

/// A generation number: at least 1.
fn read_number(v: &Value, path: &str) -> R<u64> {
    match v {
        Value::Int(n) if *n >= 1 => Ok(n.unsigned_abs()),
        Value::Int(_) => rule(path, "a generation number is at least 1"),
        other => Err(Error::at(
            path,
            ErrorKind::WrongType {
                expected: "an integer",
                found: other.type_name(),
            },
        )),
    }
}

/// A digest of the kind `algorithm`, in canonical text.
fn digest(v: &Value, path: &str, algorithm: Algorithm) -> R<Digest> {
    let d: Digest = crate::json::canonical(v, path)?;
    if d.algorithm() != algorithm {
        return rule(path, format!("expected a {} digest", algorithm.as_str()));
    }
    Ok(d)
}

/// Reads canonical bytes of at most [`MAX_RECORD_SIZE`]: the value, after
/// checking that encoding it again gives the same bytes.
fn read<T>(bytes: &[u8], decode: impl Fn(&Value) -> R<T>, encode: impl Fn(&T) -> R<Value>) -> R<T> {
    check_size(bytes.len(), MAX_RECORD_SIZE)?;
    let text = std::str::from_utf8(bytes).map_err(|_| Error::whole(ErrorKind::NotUtf8))?;
    let value = json::parse(text).map_err(|e| Error::whole(ErrorKind::Json(e.0)))?;
    let decoded = decode(&value)?;
    let again = json::canonical(&encode(&decoded)?);
    if again != text {
        return Err(Error::whole(ErrorKind::NotCanonical {
            at: json::first_difference(text.as_bytes(), again.as_bytes()),
        }));
    }
    Ok(decoded)
}

/// The canonical bytes of a value, after checking they read back as it.
fn write<T: PartialEq>(
    value: &T,
    decode: impl Fn(&Value) -> R<T>,
    encode: impl Fn(&T) -> R<Value>,
) -> R<Vec<u8>> {
    let encoded = encode(value)?;
    let text = json::canonical(&encoded);
    check_size(text.len(), MAX_RECORD_SIZE)?;
    if decode(&encoded)? != *value {
        return Err(Error::whole(ErrorKind::Rule(
            "it doesn't read back as itself".to_owned(),
        )));
    }
    Ok(text.into_bytes())
}

impl Generation {
    /// The record's canonical bytes, after checking every rule.
    ///
    /// # Errors
    ///
    /// Returns the first rule the record breaks, and where.
    pub fn to_canonical_bytes(&self) -> Result<Vec<u8>, Error> {
        write(self, decode_generation, encode_generation)
    }

    /// The record's identity: the BLAKE3 digest of its canonical bytes.
    ///
    /// # Errors
    ///
    /// Returns the first rule the record breaks, and where.
    pub fn digest(&self) -> Result<Digest, Error> {
        self.to_canonical_bytes().map(|b| Digest::blake3(&b))
    }

    /// Reads a record, which must be its canonical bytes already, and
    /// returns it with its identity.
    ///
    /// # Errors
    ///
    /// Returns the first rule the bytes break, and where.
    pub fn from_bytes(bytes: &[u8]) -> Result<(Self, Digest), Error> {
        let g = read(bytes, decode_generation, encode_generation)?;
        Ok((g, Digest::blake3(bytes)))
    }
}

impl Ref {
    /// The ref's canonical bytes.
    ///
    /// # Errors
    ///
    /// Returns the first rule the ref breaks, and where.
    pub fn to_canonical_bytes(&self) -> Result<Vec<u8>, Error> {
        write(self, decode_ref, encode_ref)
    }

    /// Reads a ref, which must be its canonical bytes already.
    ///
    /// # Errors
    ///
    /// Returns the first rule the bytes break, and where.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        read(bytes, decode_ref, encode_ref)
    }
}

fn encode_generation(g: &Generation) -> R<Value> {
    let mut o = BTreeMap::new();
    o.insert("generation".to_owned(), Value::Int(GENERATION_FORMAT));
    o.insert("number".to_owned(), int(g.number)?);
    o.insert("lock".to_owned(), s(g.lock));
    if let Some(p) = &g.parent {
        let mut parent = BTreeMap::new();
        parent.insert("number".to_owned(), int(p.number)?);
        parent.insert("digest".to_owned(), s(p.digest));
        o.insert("parent".to_owned(), Value::Object(parent));
    }
    if let Some(u) = &g.usr {
        let mut usr = BTreeMap::new();
        usr.insert("image".to_owned(), s(u.image));
        o.insert("usr".to_owned(), Value::Object(usr));
    }
    Ok(Value::Object(o))
}

fn decode_generation(v: &Value) -> R<Generation> {
    let mut o = Obj::new(v, "")?;
    let (format, p) = o.req("generation")?;
    if *format != Value::Int(GENERATION_FORMAT) {
        return rule(
            &p,
            format!("this reader reads generation format {GENERATION_FORMAT} only"),
        );
    }
    let (n, p) = o.req("number")?;
    let number = read_number(n, &p)?;
    let (l, p) = o.req("lock")?;
    let lock = digest(l, &p, Algorithm::Blake3)?;
    let parent = match o.opt("parent") {
        None => None,
        Some((v, p)) => {
            let mut po = Obj::new(v, &p)?;
            let (n, np) = po.req("number")?;
            let parent_number = read_number(n, &np)?;
            if parent_number >= number {
                return rule(&np, "a parent comes before the generation made from it");
            }
            let (d, dp) = po.req("digest")?;
            let digest = digest(d, &dp, Algorithm::Blake3)?;
            po.finish()?;
            Some(Parent {
                number: parent_number,
                digest,
            })
        }
    };
    let usr = match o.opt("usr") {
        None => None,
        Some((v, p)) => {
            let mut uo = Obj::new(v, &p)?;
            let (i, ip) = uo.req("image")?;
            let image = digest(i, &ip, Algorithm::Sha256)?;
            uo.finish()?;
            Some(Usr { image })
        }
    };
    o.finish()?;
    Ok(Generation {
        number,
        lock,
        parent,
        usr,
    })
}

fn encode_ref(r: &Ref) -> R<Value> {
    let mut o = BTreeMap::new();
    o.insert("generation".to_owned(), int(r.generation)?);
    o.insert("digest".to_owned(), s(r.digest));
    Ok(Value::Object(o))
}

fn decode_ref(v: &Value) -> R<Ref> {
    let mut o = Obj::new(v, "")?;
    let (n, p) = o.req("generation")?;
    let generation = read_number(n, &p)?;
    let (d, p) = o.req("digest")?;
    let digest = digest(d, &p, Algorithm::Blake3)?;
    o.finish()?;
    Ok(Ref { generation, digest })
}

#[cfg(test)]
mod tests;
