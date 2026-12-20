// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! As much of JSON Schema as `schema.json` uses, to check messages
//! against it. A keyword this doesn't know is a panic, never ignored.

use ordin_core::{Digest, Facet, PackageName};
use serde_json::Value;

use super::{DIGEST, FACET, JOB_ID, NAME};
use crate::JobId;

fn has_type(name: &Value, value: &Value) -> bool {
    match name.as_str().unwrap() {
        "null" => value.is_null(),
        "boolean" => value.is_boolean(),
        "string" => value.is_string(),
        "array" => value.is_array(),
        "object" => value.is_object(),
        "integer" => value.is_i64() || value.is_u64(),
        other => panic!("the type {other}"),
    }
}

/// Whether `text` matches `pattern`, as the type it stands for has it. A
/// test makes texts from each pattern and reads them as that type.
fn matches(pattern: &str, text: &str) -> bool {
    match pattern {
        DIGEST => text.parse::<Digest>().is_ok(),
        FACET => text.parse::<Facet>().is_ok(),
        JOB_ID => text.parse::<JobId>().is_ok(),
        NAME => text.parse::<PackageName>().is_ok(),
        other => panic!("the pattern {other}"),
    }
}

/// Whether `value` is what `schema`, a part of `root`, describes.
pub(super) fn valid(root: &Value, schema: &Value, value: &Value) -> bool {
    let number = |v: &Value| v.as_i64().map(i128::from).or(v.as_u64().map(i128::from));
    let each = |list: &Value| {
        let list = list.as_array().unwrap().iter();
        list.filter(|s| valid(root, s, value)).count()
    };
    schema.as_object().unwrap().iter().all(|(keyword, rule)| {
        match keyword.as_str() {
            // These say nothing about the value.
            "$schema" | "$comment" | "$defs" | "title" | "description" | "default" | "format" => {
                true
            }
            "$ref" => {
                let pointer = rule.as_str().unwrap().strip_prefix('#').unwrap();
                valid(root, root.pointer(pointer).unwrap(), value)
            }
            "type" => match rule {
                Value::Array(any) => any.iter().any(|t| has_type(t, value)),
                one => has_type(one, value),
            },
            "const" => value == rule,
            "enum" => rule.as_array().unwrap().contains(value),
            "anyOf" => each(rule) > 0,
            "oneOf" => each(rule) == 1,
            "minimum" => number(value).is_none_or(|v| v >= number(rule).unwrap()),
            "maximum" => number(value).is_none_or(|v| v <= number(rule).unwrap()),
            "maxLength" => value
                .as_str()
                .is_none_or(|v| v.chars().count() as u64 <= rule.as_u64().unwrap()),
            "pattern" => value
                .as_str()
                .is_none_or(|v| matches(rule.as_str().unwrap(), v)),
            "items" => value
                .as_array()
                .is_none_or(|v| v.iter().all(|item| valid(root, rule, item))),
            "required" => value.as_object().is_none_or(|v| {
                let mut names = rule.as_array().unwrap().iter();
                names.all(|name| v.contains_key(name.as_str().unwrap()))
            }),
            "properties" => value.as_object().is_none_or(|v| {
                let mut known = rule.as_object().unwrap().iter();
                known.all(|(name, s)| v.get(name).is_none_or(|v| valid(root, s, v)))
            }),
            "additionalProperties" => value.as_object().is_none_or(|v| {
                let known = schema.get("properties");
                v.iter()
                    .filter(|(name, _)| known.and_then(|k| k.get(name.as_str())).is_none())
                    .all(|(_, v)| match rule {
                        Value::Bool(allowed) => *allowed,
                        rule => valid(root, rule, v),
                    })
            }),
            other => panic!("the keyword {other}"),
        }
    })
}
