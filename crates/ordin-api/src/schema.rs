// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! The JSON Schema of the protocol, `schema.json` beside this crate's
//! manifest: made from the types here, so that it can't say anything else.
//!
//! Only tests make it. The crate that does is linked by nothing that
//! ships, the daemon least of all. After a change to the protocol, write
//! it again with
//!
//! ```text
//! ORDIN_UPDATE_SCHEMA=1 cargo test -p ordin-api schema
//! ```

use schemars::generate::{SchemaGenerator, SchemaSettings};
use schemars::{JsonSchema, Schema, json_schema};
use serde_json::{Map, Value, json};

use crate::request::Nothing;
use crate::{
    Apply, Call, ErrorKind, Gc, Id, JOB_UPDATE, Job, JobId, Jobs, List, Named, Packages, Plan,
    Planned, RpcError, Status, Version,
};

mod check;
mod tests;

const DIGEST: &str = "^(blake3|sha256):[0-9a-f]{64}$";
const FACET: &str = "^[a-z][a-z0-9-]*(:[A-Za-z0-9_@.+-]+)?$";
const JOB_ID: &str = "^[0-9a-f]{32}$";
const NAME: &str = "^[a-z0-9][a-z0-9+.-]{1,127}$";

pub(crate) fn digest(_: &mut SchemaGenerator) -> Schema {
    json_schema!({"type": "string", "pattern": DIGEST})
}

pub(crate) fn digest_or_null(_: &mut SchemaGenerator) -> Schema {
    json_schema!({"type": ["string", "null"], "pattern": DIGEST})
}

pub(crate) fn arch(_: &mut SchemaGenerator) -> Schema {
    json_schema!({"enum": ["x86_64", "aarch64", "noarch"]})
}

pub(crate) fn facets(_: &mut SchemaGenerator) -> Schema {
    json_schema!({
        "type": "array",
        "items": {"type": "string", "maxLength": 64, "pattern": FACET},
    })
}

pub(crate) fn name(_: &mut SchemaGenerator) -> Schema {
    json_schema!({"type": "string", "pattern": NAME})
}

pub(crate) fn plan(_: &mut SchemaGenerator) -> Schema {
    json_schema!({
        "description": "A plan, as ordin-plan's PLAN.md describes it.",
        "type": "object",
    })
}

pub(crate) fn names(_: &mut SchemaGenerator) -> Schema {
    json_schema!({"type": "array", "items": {"type": "string", "pattern": NAME}})
}

impl JsonSchema for JobId {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "JobId".into()
    }

    fn json_schema(_: &mut SchemaGenerator) -> Schema {
        json_schema!({
            "description": "A job's ID.",
            "type": "string",
            "pattern": JOB_ID,
        })
    }
}

fn to(definition: &str) -> Value {
    json!({"$ref": format!("#/$defs/{definition}")})
}

/// `T`'s schema itself, for parameters.
fn whole<T: JsonSchema>(make: &mut SchemaGenerator) -> Value {
    T::json_schema(make).to_value()
}

/// `T`'s definition, which `make` keeps: a job is one type, whatever
/// method answers with it.
fn shared<T: JsonSchema>(make: &mut SchemaGenerator) -> Value {
    make.subschema_for::<T>().to_value()
}

/// The whole schema.
fn schema() -> Value {
    // What the daemon reads, and what it writes: a field that may be left
    // out of a request is always there in an answer.
    let mut asks = SchemaSettings::draft2020_12()
        .for_deserialize()
        .into_generator();
    let mut says = SchemaSettings::draft2020_12()
        .for_serialize()
        .into_generator();
    let mut defs = Map::new();
    let mut requests = Vec::new();
    let mut results = Vec::new();
    for method in Call::METHODS {
        let (params, result) = match method {
            "v1.version" => (whole::<Nothing>(&mut asks), shared::<Version>(&mut says)),
            "v1.status" => (whole::<Nothing>(&mut asks), shared::<Status>(&mut says)),
            "v1.list" => (whole::<List>(&mut asks), shared::<Packages>(&mut says)),
            "v1.gc" => (whole::<Gc>(&mut asks), shared::<Job>(&mut says)),
            "v1.plan" => (whole::<Plan>(&mut asks), shared::<Planned>(&mut says)),
            "v1.apply" => (whole::<Apply>(&mut asks), shared::<Job>(&mut says)),
            "v1.job.list" => (whole::<Nothing>(&mut asks), shared::<Jobs>(&mut says)),
            "v1.job.watch" | "v1.job.cancel" => {
                (whole::<Named>(&mut asks), shared::<Job>(&mut says))
            }
            _ => panic!("{method} isn't in the schema yet"),
        };
        let mut required = vec!["jsonrpc", "id", "method"];
        // Parameters that must say something, an object with required
        // keys or one of several, must be given.
        if params.get("required").is_some() || params.get("oneOf").is_some() {
            required.push("params");
        }
        requests.push(json!({
            "type": "object",
            "properties": {
                "jsonrpc": {"const": "2.0"},
                "id": to("Id"),
                "method": {"const": method},
                "params": to(&format!("{method}.params")),
            },
            "required": required,
            "additionalProperties": false,
        }));
        results.push(to(&format!("{method}.result")));
        defs.insert(format!("{method}.params"), params);
        defs.insert(format!("{method}.result"), result);
    }
    asks.subschema_for::<Id>();
    let mut error = whole::<RpcError>(&mut says);
    error["oneOf"] = ErrorKind::ALL
        .iter()
        .map(|kind| {
            json!({"properties": {
                "code": {"const": kind.code()},
                "data": {"properties": {"kind": {"const": kind.as_str()}}},
            }})
        })
        .collect();
    defs.insert("Error".to_owned(), error);
    for (definition, schema) in asks
        .take_definitions(true)
        .into_iter()
        .chain(says.take_definitions(true))
    {
        // What both have must be the same in both.
        let known = defs.entry(definition).or_insert_with(|| schema.clone());
        assert_eq!(*known, schema);
    }
    let message = |description: &str, properties: Value, required: Value| {
        json!({
            "description": description,
            "type": "object",
            "properties": properties,
            "required": required,
        })
    };
    defs.insert(
        "Request".to_owned(),
        json!({
            "description": "What a client sends: one of these on each line.",
            "oneOf": requests,
        }),
    );
    defs.insert(
        "Reply".to_owned(),
        message(
            "The answer to the request with the same ID. Its result is the definition named after \
             the request's method, such as `v1.status.result`.",
            json!({"jsonrpc": {"const": "2.0"}, "id": to("Id"), "result": {"anyOf": results}}),
            json!(["jsonrpc", "id", "result"]),
        ),
    );
    defs.insert(
        "Failure".to_owned(),
        message(
            "Why a request is refused. The ID is null if the request was too broken to have one, \
             or the connection itself is refused.",
            json!({
                "jsonrpc": {"const": "2.0"},
                "id": {"anyOf": [to("Id"), {"type": "null"}]},
                "error": to("Error"),
            }),
            json!(["jsonrpc", "id", "error"]),
        ),
    );
    defs.insert(
        "Update".to_owned(),
        message(
            "How a job is now. It answers no request.",
            json!({
                "jsonrpc": {"const": "2.0"},
                "method": {"const": JOB_UPDATE},
                "params": to("Job"),
            }),
            json!(["jsonrpc", "method", "params"]),
        ),
    );
    json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$comment": "SPDX-License-Identifier: MIT OR Apache-2.0. \
                     SPDX-FileCopyrightText: 2026 The Ordin Authors. \
                     Made from ordin-api's types; API.md beside it says what they mean.",
        "title": "The Ordin daemon's API, version 1",
        "description": "Any line on the daemon's socket. Clients must ignore fields and \
                        notifications that aren't here: a newer daemon may send some, and may \
                        have more kinds of error and of job result.",
        "anyOf": [to("Request"), to("Reply"), to("Failure"), to("Update")],
        "$defs": defs,
    })
}
