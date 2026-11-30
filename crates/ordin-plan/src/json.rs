// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! Reading and writing the strict canonical JSON the formats here use:
//! building objects, and reading them field by field, naming the field
//! that breaks a rule.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::str::FromStr;

use ordin_core::json::Value;
use ordin_depexpr::Expr;

use crate::error::{Error, ErrorKind};

/// Refuses text of more than `max` bytes.
pub(crate) fn check_size(len: usize, max: usize) -> R<()> {
    if len > max {
        return Err(Error::whole(ErrorKind::TooLarge { max, len }));
    }
    Ok(())
}

pub(crate) fn s(text: impl fmt::Display) -> Value {
    Value::Str(text.to_string())
}

pub(crate) fn strings(items: Vec<String>) -> Option<Value> {
    list(items.into_iter().map(Value::Str))
}

pub(crate) fn list(items: impl Iterator<Item = Value>) -> Option<Value> {
    let items: Vec<Value> = items.collect();
    (!items.is_empty()).then_some(Value::Array(items))
}

pub(crate) fn put(o: &mut BTreeMap<String, Value>, key: &str, value: Option<Value>) {
    if let Some(v) = value {
        o.insert(key.to_owned(), v);
    }
}

pub(crate) type R<T> = Result<T, Error>;

/// An object being read: which of its keys were used.
pub(crate) struct Obj<'v> {
    path: String,
    map: &'v BTreeMap<String, Value>,
    used: BTreeSet<&'static str>,
}

impl<'v> Obj<'v> {
    pub(crate) fn new(v: &'v Value, path: &str) -> R<Self> {
        match v {
            Value::Object(map) => Ok(Self {
                path: path.to_owned(),
                map,
                used: BTreeSet::new(),
            }),
            other => Err(wrong(path, "an object", other)),
        }
    }

    pub(crate) fn key(&self, key: &str) -> String {
        if self.path.is_empty() {
            key.to_owned()
        } else {
            format!("{}.{key}", self.path)
        }
    }

    pub(crate) fn opt(&mut self, key: &'static str) -> Option<(&'v Value, String)> {
        self.used.insert(key);
        self.map.get(key).map(|v| (v, self.key(key)))
    }

    pub(crate) fn req(&mut self, key: &'static str) -> R<(&'v Value, String)> {
        self.opt(key)
            .ok_or_else(|| Error::at(&self.path, ErrorKind::Missing(key)))
    }

    pub(crate) fn finish(self) -> R<()> {
        match self.map.keys().find(|k| !self.used.contains(k.as_str())) {
            Some(k) => Err(Error::at(&self.key(k), ErrorKind::UnknownField(k.clone()))),
            None => Ok(()),
        }
    }
}

pub(crate) fn wrong(path: &str, expected: &'static str, found: &Value) -> Error {
    Error::at(
        path,
        ErrorKind::WrongType {
            expected,
            found: found.type_name(),
        },
    )
}

pub(crate) fn string<'v>(v: &'v Value, path: &str) -> R<&'v str> {
    match v {
        Value::Str(s) => Ok(s),
        other => Err(wrong(path, "a string", other)),
    }
}

pub(crate) fn parsed<T: FromStr>(v: &Value, path: &str) -> R<T>
where
    T::Err: fmt::Display,
{
    string(v, path)?
        .parse()
        .map_err(|e: T::Err| Error::at(path, ErrorKind::Invalid(e.to_string())))
}

/// A non-empty array.
pub(crate) fn array<'v>(v: &'v Value, path: &str) -> R<&'v [Value]> {
    match v {
        Value::Array(a) if a.is_empty() => Err(Error::at(path, ErrorKind::Empty)),
        Value::Array(a) => Ok(a),
        other => Err(wrong(path, "an array", other)),
    }
}

/// A non-empty object used as a map.
pub(crate) fn map<'v>(v: &'v Value, path: &str) -> R<&'v BTreeMap<String, Value>> {
    match v {
        Value::Object(m) if m.is_empty() => Err(Error::at(path, ErrorKind::Empty)),
        Value::Object(m) => Ok(m),
        other => Err(wrong(path, "an object", other)),
    }
}

pub(crate) fn rule<T>(path: &str, why: impl Into<String>) -> R<T> {
    Err(Error::at(path, ErrorKind::Rule(why.into())))
}

/// An expression, which must be written in its canonical text.
pub(crate) fn expr(v: &Value, path: &str) -> R<Expr> {
    let text = string(v, path)?;
    let e: Expr = text
        .parse()
        .map_err(|e: ordin_depexpr::Error| Error::at(path, ErrorKind::Invalid(e.to_string())))?;
    if e.to_string() != text {
        return rule(path, format!("write the expression as {:?}", e.to_string()));
    }
    Ok(e)
}

/// A value whose text must be its canonical form.
pub(crate) fn canonical<T: FromStr + fmt::Display>(v: &Value, path: &str) -> R<T>
where
    T::Err: fmt::Display,
{
    let value: T = parsed(v, path)?;
    if value.to_string() != string(v, path)? {
        return rule(path, format!("write it as {:?}", value.to_string()));
    }
    Ok(value)
}
