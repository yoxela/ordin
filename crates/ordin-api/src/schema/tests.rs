// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 The Ordin Authors

use std::collections::BTreeMap;

use proptest::prelude::*;
use proptest::string::string_regex;

use super::check::valid;
use super::*;
use crate::{
    Collected, Generation, JobResult, MAX_ID, Offered, Package, PassedOver, Request, Signer,
    Staged, State, error_line, reply_line, update_line,
};

const FILE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/schema.json");

const JOB: &str = "000102030405060708090a0b0c0d0eff";

/// A plan's digest.
const PLAN: &str = "blake3:0000000000000000000000000000000000000000000000000000000000000001";

/// Every object and array of `value`, itself first.
fn parts(value: &Value) -> Vec<&Value> {
    let mut all = vec![value];
    match value {
        Value::Object(o) => all.extend(o.values().flat_map(parts)),
        Value::Array(a) => all.extend(a.iter().flat_map(parts)),
        _ => {}
    }
    all
}

#[test]
fn the_committed_schema_is_what_the_types_say() {
    let mut text = serde_json::to_string_pretty(&schema()).unwrap();
    text.push('\n');
    if std::env::var_os("ORDIN_UPDATE_SCHEMA").is_some() {
        std::fs::write(FILE, &text).unwrap();
    }
    let committed = std::fs::read_to_string(FILE).unwrap_or_default();
    assert!(
        committed == text,
        "the protocol changed: review it, then write schema.json again with \
         ORDIN_UPDATE_SCHEMA=1 cargo test -p ordin-api schema"
    );
}

#[test]
fn every_definition_is_reached_and_reads_well_without_rust() {
    let all = schema();
    let text = all.to_string();
    for (name, of) in all["$defs"].as_object().unwrap() {
        assert!(text.contains(&format!("\"#/$defs/{name}\"")), "{name}");
        assert!(
            of.get("description").is_some() || name.ends_with(".result"),
            "{name} has no description"
        );
    }
    for part in parts(&all) {
        if let Some(to) = part.get("$ref") {
            let to = to.as_str().unwrap().strip_prefix('#').unwrap();
            assert!(all.pointer(to).is_some(), "{to}");
        }
        if let Some(Value::String(text)) = part.get("description") {
            assert!(!text.contains("[`") && !text.contains("::"), "{text}");
        }
    }
}

/// A client's line is a request to the schema just when it is to the
/// daemon.
#[test]
fn it_takes_the_requests_the_daemon_takes() {
    let root = schema();
    let request = &root["$defs"]["Request"];
    let long = "x".repeat(MAX_ID);
    let mut taken = BTreeMap::new();
    let mut lines = vec![
        json!({}),
        json!([]),
        json!(7),
        json!({"jsonrpc": "2.0", "method": "v1.status"}),
        json!({"jsonrpc": "2.0", "id": 1}),
        json!({"jsonrpc": "1.0", "id": 1, "method": "v1.status"}),
        json!({"jsonrpc": "2.0", "id": 1, "method": "v1.status", "x": 1}),
        json!({"jsonrpc": "2.0", "id": 1, "method": "v1.nothing"}),
    ];
    for id in [
        json!(null),
        json!(true),
        json!(-5),
        json!(9_007_199_254_740_991_i64),
        json!(9_007_199_254_740_992_i64),
        json!(-9_007_199_254_740_992_i64),
        json!(long),
        json!(format!("{long}x")),
    ] {
        lines.push(json!({"jsonrpc": "2.0", "id": id, "method": "v1.status"}));
    }
    for method in Call::METHODS {
        lines.push(json!({"jsonrpc": "2.0", "id": 1, "method": method}));
        for params in [
            json!(null),
            json!([]),
            json!({}),
            json!({"x": 1}),
            json!({"generation": 4}),
            json!({"generation": null}),
            json!({"generation": -1}),
            json!({"generation": "4"}),
            json!({"generation": 9_007_199_254_740_991_i64}),
            json!({"generation": 9_007_199_254_740_992_i64}),
            json!({"keep": 0, "dry_run": true, "interactive": false}),
            json!({"keep": null}),
            json!({"keep": u32::MAX}),
            json!({"keep": i64::from(u32::MAX) + 1}),
            json!({"keep": -1}),
            json!({"dry_run": null}),
            json!({"dry_run": 1}),
            json!({"job": JOB}),
            json!({"job": JOB, "x": 1}),
            json!({"job": &JOB[1..]}),
            json!({"job": JOB.to_uppercase()}),
            json!({"install": ["web", "cap:log >= 2"]}),
            json!({"install": "web"}),
            json!({"remove": ["web"]}),
            json!({"remove": ["Not A Name"]}),
            json!({"update": []}),
            json!({"update": null}),
            json!({"install": [], "remove": []}),
            json!({"upgrade": []}),
            json!({"plan": PLAN}),
            json!({"plan": PLAN, "interactive": true}),
            json!({"plan": PLAN, "interactive": 1}),
            json!({"plan": PLAN, "x": 1}),
            json!({"plan": &PLAN[..PLAN.len() - 1]}),
            json!({"plan": PLAN.to_uppercase()}),
            json!({"plan": null}),
            json!({"interactive": true}),
        ] {
            lines.push(json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}));
        }
    }
    for line in &lines {
        let parsed = Request::parse(line.to_string().as_bytes());
        assert_eq!(valid(&root, request, line), parsed.is_ok(), "{line}");
        if let Ok(r) = parsed {
            let written = serde_json::from_str(&r.line().unwrap()).unwrap();
            assert!(valid(&root, request, &written), "{written}");
            *taken.entry(r.call.method()).or_insert(0) += 1;
        }
    }
    // Each method had some it takes, and some it doesn't.
    assert_eq!(taken.len(), Call::METHODS.len(), "{taken:?}");
    assert!(taken.values().all(|n| *n < 21), "{taken:?}");
}

fn job(result: Option<JobResult>) -> Job {
    Job {
        job: JOB.parse().unwrap(),
        method: "v1.gc".to_owned(),
        owner: 1000,
        state: State::Running,
        stage: Some("reading".to_owned()),
        cancellable: true,
        result,
        error: None,
    }
}

/// What each method answers, as the daemon writes it.
fn results() -> Vec<(&'static str, Value)> {
    let digest = ordin_core::Digest::blake3(b"x");
    let image = ordin_core::Digest::new(ordin_core::Algorithm::Sha256, [1; 32]);
    let generation = |image| Generation {
        image,
        lock: digest,
        number: 2,
        packages: 1,
        parent: None,
        record: digest,
        refs: vec!["current".to_owned()],
        request: vec!["app".to_owned()],
    };
    let status = Status {
        generations: vec![generation(None), generation(Some(image))],
        refs: [("current".to_owned(), Some(2)), ("staged".to_owned(), None)].into(),
        root: "/".to_owned(),
    };
    let packages = Packages {
        generation: 2,
        packages: vec![Package {
            arch: ordin_core::Arch::Noarch,
            facets: vec!["runtime".parse().unwrap(), "locale:pt_BR".parse().unwrap()],
            manifest: digest,
            name: "app".parse().unwrap(),
            version: "1:1.0-1".to_owned(),
        }],
        root: "/".to_owned(),
    };
    let done = job(Some(JobResult::Gc(Collected {
        bytes: u64::MAX,
        dry_run: false,
        files: 1,
        kept: vec![3],
        meta: 2,
        removed: vec![1, 2],
    })));
    let applied = job(Some(JobResult::Apply(Staged {
        plan: digest,
        generation: 3,
        record: digest,
        packages: 2,
        files: 40,
        bytes: u64::MAX,
    })));
    let version = Version {
        version: "1".to_owned(),
        methods: vec!["v1.version".to_owned()],
    };
    let planned = Planned {
        digest,
        plan: json!({"expires": 1, "request": {"install": ["app"]}}),
        signers: vec![Signer {
            manifest: digest,
            signer: "vendor".to_owned(),
        }],
        updates: vec![Offered {
            name: "app".parse().unwrap(),
            version: "1.0-1+u1".to_owned(),
            package: digest,
            from_updates_repository: true,
        }],
        passed_over: vec![PassedOver {
            mirror: "https://cache.example.org/r/".to_owned(),
            why: "it timed out".to_owned(),
        }],
    };
    vec![
        ("v1.version", json!(version)),
        ("v1.status", json!(status)),
        ("v1.list", json!(packages)),
        ("v1.gc", json!(job(None))),
        ("v1.plan", json!(planned)),
        ("v1.apply", json!(job(None))),
        ("v1.job.list", json!({"jobs": [job(None), done, applied]})),
        ("v1.job.watch", json!(done)),
        ("v1.job.cancel", json!(job(None))),
    ]
}

#[test]
fn it_takes_what_the_daemon_sends() {
    let root = schema();
    let is = |definition: &str, value: &Value| valid(&root, &root["$defs"][definition], value);
    let read = |line: String| serde_json::from_str::<Value>(&line).unwrap();
    let results = results();
    assert!(results.iter().map(|(m, _)| *m).eq(Call::METHODS));
    for (method, result) in &results {
        let definition = format!("{method}.result");
        assert!(is(&definition, result), "{method}: {result}");
        let line = read(reply_line(&Id::Number(1), result).unwrap());
        assert!(is("Reply", &line) && valid(&root, &root, &line), "{line}");
        for other in ["Request", "Failure", "Update"] {
            assert!(!is(other, &line), "{other}: {line}");
        }
        // Every field is always there, and no other type will do.
        for field in result.as_object().unwrap().keys() {
            let mut less = result.clone();
            less.as_object_mut().unwrap().remove(field);
            assert!(!is(&definition, &less), "{method} without {field}");
            let mut wrong = result.clone();
            wrong[field] = json!([[]]);
            assert!(!is(&definition, &wrong), "{method}: {wrong}");
        }
        // A newer daemon may add some.
        let mut more = result.clone();
        more["later"] = json!(1);
        assert!(is(&definition, &more), "{method}: {more}");
    }
    let line = read(update_line(&job(None)).unwrap());
    assert!(is("Update", &line) && valid(&root, &root, &line), "{line}");
    assert!(!is("Reply", &line) && !is("Request", &line));
    for kind in ErrorKind::ALL {
        for id in [None, Some(Id::Text("x".to_owned()))] {
            let line = read(error_line(id.as_ref(), &RpcError::new(kind, "no")));
            assert!(is("Failure", &line) && valid(&root, &root, &line), "{line}");
            // A code and a kind that don't belong together.
            let mut wrong = line.clone();
            wrong["error"]["code"] = json!(kind.code() + 100);
            assert!(!is("Failure", &wrong), "{wrong}");
        }
    }
    let busy = read(error_line(None, &RpcError::busy(JOB.parse().unwrap())));
    assert!(is("Failure", &busy), "{busy}");
    let mut wrong = busy;
    wrong["error"]["data"]["job"] = json!("1");
    assert!(!is("Failure", &wrong), "{wrong}");
}

#[test]
fn texts_have_the_form_they_have_in_rust() {
    let root = schema();
    let of = |method: &str| {
        let found = results().into_iter().find(|(m, _)| *m == method);
        (
            root["$defs"][format!("{method}.result")].clone(),
            found.unwrap().1,
        )
    };
    let (schema, good) = of("v1.list");
    for (field, bad) in [
        ("arch", json!("amd64")),
        ("facets", json!(["Runtime"])),
        ("manifest", json!("blake3:12")),
        ("name", json!("Nginx")),
        ("version", json!(1)),
    ] {
        let mut wrong = good.clone();
        wrong["packages"][0][field] = bad;
        assert!(!valid(&root, &schema, &wrong), "{wrong}");
    }
    let (schema, good) = of("v1.status");
    for (field, bad) in [
        ("image", json!("sha1:00")),
        ("record", json!(null)),
        ("number", json!(-1)),
    ] {
        let mut wrong = good.clone();
        wrong["generations"][1][field] = bad;
        assert!(!valid(&root, &schema, &wrong), "{wrong}");
    }
    let mut wrong = good;
    wrong["refs"]["staged"] = json!("2");
    assert!(!valid(&root, &schema, &wrong), "{wrong}");
}

/// Texts that `pattern` matches.
fn made_from(pattern: &str) -> impl Strategy<Value = String> + use<> {
    let inner = pattern.strip_prefix('^').and_then(|p| p.strip_suffix('$'));
    string_regex(inner.unwrap()).unwrap()
}

proptest! {
    /// So the checker may stand a type in for its pattern.
    #[test]
    fn what_a_pattern_matches_is_one_of_the_type(
        digest in made_from(DIGEST),
        facet in made_from(FACET),
        job in made_from(JOB_ID),
        name in made_from(NAME),
    ) {
        prop_assert!(digest.parse::<ordin_core::Digest>().is_ok(), "{digest}");
        prop_assert!(facet.len() > 64 || facet.parse::<ordin_core::Facet>().is_ok(), "{facet}");
        prop_assert!(job.parse::<JobId>().is_ok(), "{job}");
        // A keyword can't be a name, which the schema doesn't say.
        prop_assert!(
            ["or", "if", "and", "not"].contains(&name.as_str())
                || name.parse::<ordin_core::PackageName>().is_ok(),
            "{name}"
        );
    }
}
