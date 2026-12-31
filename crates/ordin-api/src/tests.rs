// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 The Ordin Authors

use proptest::prelude::*;
use serde_json::{Value, json};

use super::*;

const JOB: &str = "000102030405060708090a0b0c0d0eff";

/// A plan's digest.
const PLAN: &str = "blake3:0000000000000000000000000000000000000000000000000000000000000001";

fn job_id() -> JobId {
    JOB.parse().unwrap()
}

fn parse(text: &str) -> Result<Request, Refused> {
    Request::parse(text.as_bytes())
}

/// What a line is refused with: its ID, and the error's name and message.
fn refused(text: &str) -> (Option<Id>, String, String) {
    let r = parse(text).unwrap_err();
    (r.id, r.error.data.kind, r.error.message)
}

fn value(line: &str) -> Value {
    assert!(line.ends_with('\n') && line.matches('\n').count() == 1);
    serde_json::from_str(line).unwrap()
}

#[test]
fn every_method_is_read_with_its_parameters() {
    let named = Named { job: job_id() };
    for (method, params, call) in [
        ("v1.version", json!({}), Call::Version),
        ("v1.status", json!({}), Call::Status),
        ("v1.list", json!({}), Call::List(List::default())),
        (
            "v1.list",
            json!({"generation": 4}),
            Call::List(List {
                generation: Some(4),
            }),
        ),
        ("v1.gc", json!({}), Call::Gc(Gc::default())),
        (
            "v1.gc",
            json!({"keep": 0, "dry_run": true}),
            Call::Gc(Gc {
                keep: Some(0),
                dry_run: true,
                interactive: false,
            }),
        ),
        (
            "v1.gc",
            json!({"interactive": true}),
            Call::Gc(Gc {
                interactive: true,
                ..Gc::default()
            }),
        ),
        (
            "v1.plan",
            json!({"install": ["web", "cap:log >= 2"]}),
            Call::Plan(Plan::Install(vec![
                "web".to_owned(),
                "cap:log >= 2".to_owned(),
            ])),
        ),
        (
            "v1.plan",
            json!({"remove": ["web"]}),
            Call::Plan(Plan::Remove(vec!["web".parse().unwrap()])),
        ),
        (
            "v1.plan",
            json!({"update": []}),
            Call::Plan(Plan::Update(Vec::new())),
        ),
        (
            "v1.apply",
            json!({"plan": PLAN}),
            Call::Apply(Apply {
                plan: PLAN.parse().unwrap(),
                interactive: false,
            }),
        ),
        (
            "v1.apply",
            json!({"plan": PLAN, "interactive": true}),
            Call::Apply(Apply {
                plan: PLAN.parse().unwrap(),
                interactive: true,
            }),
        ),
        ("v1.job.list", json!({}), Call::JobList),
        ("v1.job.watch", json!({"job": JOB}), Call::JobWatch(named)),
        ("v1.job.cancel", json!({"job": JOB}), Call::JobCancel(named)),
    ] {
        let text =
            json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).to_string();
        let request = parse(&text).unwrap();
        assert_eq!(request.id, Id::Number(1));
        assert_eq!(request.call, call);
        assert_eq!(call.method(), method);
        assert!(Call::METHODS.contains(&method));
        // What changes the system needs an action, and the rest has none.
        let action = match method {
            "v1.gc" => Some("com.ordinpm.gc"),
            "v1.apply" => Some("com.ordinpm.apply"),
            _ => None,
        };
        assert_eq!(call.action(), action, "{method}");
        assert!(action.is_none_or(|a| Call::ACTIONS.contains(&a)));
        assert_eq!(call.interactive(), params["interactive"] == json!(true));
        // What a client writes reads back the same.
        let line = request.line().unwrap();
        assert_eq!(parse(line.trim_end()).unwrap(), request);
        assert_eq!(value(&line)["method"], method);
    }
    // Every name in the list is a method.
    for method in Call::METHODS {
        let text = json!({"jsonrpc": "2.0", "id": 1, "method": method}).to_string();
        if let Err(r) = parse(&text) {
            assert_eq!(r.error.data.kind, "invalid_params", "{method}");
        }
    }
}

#[test]
fn parameters_may_be_left_out_when_none_are_needed() {
    let r = parse(r#"{"jsonrpc":"2.0","id":"a b","method":"v1.status"}"#).unwrap();
    assert_eq!(r.id, Id::Text("a b".to_owned()));
    assert_eq!(r.call, Call::Status);
}

#[test]
fn a_line_that_isnt_a_request_is_refused_and_says_why() {
    let one = Some(Id::Number(1));
    let long = "x".repeat(MAX_ID + 1);
    for (text, id, kind, message) in [
        ("", None, "parse", "EOF"),
        ("{", None, "parse", "EOF"),
        ("{} {}", None, "parse", "trailing"),
        (r#"{"id":1,"id":2}"#, None, "parse", "twice"),
        (r#"{"id":1.5}"#, None, "parse", "integers"),
        ("[]", None, "invalid_request", "batches"),
        (
            "7",
            None,
            "invalid_request",
            "a request is an object, not an integer",
        ),
        ("{}", None, "invalid_request", r#""jsonrpc" must be "2.0""#),
        (
            r#"{"jsonrpc":"1.0","id":1,"method":"v1.status"}"#,
            one.clone(),
            "invalid_request",
            r#""jsonrpc" must be "2.0""#,
        ),
        // No ID: a notification, which would get no answer.
        (
            r#"{"jsonrpc":"2.0","method":"v1.status"}"#,
            None,
            "invalid_request",
            r#""id" must be"#,
        ),
        (
            r#"{"jsonrpc":"2.0","id":null,"method":"v1.status"}"#,
            None,
            "invalid_request",
            r#""id" must be"#,
        ),
        (
            &format!(r#"{{"jsonrpc":"2.0","id":"{long}","method":"v1.status"}}"#),
            None,
            "invalid_request",
            r#""id" must be"#,
        ),
        (
            r#"{"jsonrpc":"2.0","id":1}"#,
            one.clone(),
            "invalid_request",
            r#""method" must be"#,
        ),
        (
            r#"{"jsonrpc":"2.0","id":1,"method":"v1.status","x":1}"#,
            one.clone(),
            "invalid_request",
            r#"no field "x""#,
        ),
        (
            r#"{"jsonrpc":"2.0","id":1,"method":"v1.nothing"}"#,
            one.clone(),
            "method_not_found",
            r#"there is no method "v1.nothing""#,
        ),
        (
            r#"{"jsonrpc":"2.0","id":1,"method":"status"}"#,
            one.clone(),
            "method_not_found",
            "there is no method",
        ),
        (
            r#"{"jsonrpc":"2.0","id":1,"method":"v1.list","params":[1]}"#,
            one.clone(),
            "invalid_params",
            "must be an object, not an array",
        ),
        (
            r#"{"jsonrpc":"2.0","id":1,"method":"v1.status","params":{"root":"/"}}"#,
            one.clone(),
            "invalid_params",
            "v1.status: unknown field `root`",
        ),
        (
            r#"{"jsonrpc":"2.0","id":1,"method":"v1.gc","params":{"kept":1}}"#,
            one.clone(),
            "invalid_params",
            "unknown field `kept`",
        ),
        (
            r#"{"jsonrpc":"2.0","id":1,"method":"v1.gc","params":{"keep":-1}}"#,
            one.clone(),
            "invalid_params",
            "v1.gc: invalid value",
        ),
        (
            r#"{"jsonrpc":"2.0","id":1,"method":"v1.job.watch"}"#,
            one.clone(),
            "invalid_params",
            "missing field `job`",
        ),
        (
            r#"{"jsonrpc":"2.0","id":1,"method":"v1.job.watch","params":{"job":"1"}}"#,
            one.clone(),
            "invalid_params",
            "32 lowercase hex digits",
        ),
    ] {
        let (got_id, got_kind, got_message) = refused(text);
        assert_eq!((got_id, got_kind.as_str()), (id, kind), "{text}");
        assert!(got_message.contains(message), "{text}: {got_message}");
        assert!(!got_message.contains("column"), "{got_message}");
    }
    assert_eq!(
        Request::parse(b"\xff").unwrap_err().error.message,
        "the request isn't UTF-8"
    );
}

#[test]
fn requests_have_limits() {
    let pad = |n: usize| {
        let text = r#"{"jsonrpc":"2.0","id":1,"method":"v1.status"}"#;
        format!("{text}{}", " ".repeat(n - text.len()))
    };
    assert!(parse(&pad(MAX_REQUEST)).is_ok());
    let (id, kind, message) = refused(&pad(MAX_REQUEST + 1));
    assert_eq!((id, kind.as_str()), (None, "invalid_request"));
    assert_eq!(message, "a request is at most 65536 bytes");
    // A request of many tiny values.
    let many = format!(
        r#"{{"jsonrpc":"2.0","id":1,"method":"v1.status","params":{{"a":[{}1]}}}}"#,
        "1,".repeat(MAX_REQUEST / 4)
    );
    assert!(refused(&many).2.contains("more than 1024 values"));
    // The longest ID is taken, and its bytes are what count.
    let id = "é".repeat(MAX_ID / 2);
    let text = json!({"jsonrpc": "2.0", "id": id, "method": "v1.status"}).to_string();
    assert_eq!(parse(&text).unwrap().id, Id::Text(id));
}

#[test]
fn an_error_never_repeats_a_long_request() {
    let method = "é".repeat(20_000);
    let text = json!({"jsonrpc": "2.0", "id": 1, "method": method}).to_string();
    let message = refused(&text).2;
    assert!(message.starts_with("there is no method \"éé"));
    assert!(message.ends_with("é…"));
    assert!(message.len() <= 1024 + '…'.len_utf8(), "{}", message.len());
    // A character across the limit is left out whole.
    let e = RpcError::new(ErrorKind::Failed, format!("x{}", "é".repeat(1024)));
    assert_eq!(e.message, format!("x{}…", "é".repeat(511)));
    // Exactly the limit is left alone.
    let e = RpcError::new(ErrorKind::Failed, "x".repeat(1024));
    assert_eq!(e.message.len(), 1024);
}

#[test]
fn error_codes_and_names_are_fixed_and_distinct() {
    let all: Vec<(i64, &str)> = ErrorKind::ALL
        .iter()
        .map(|k| (k.code(), k.as_str()))
        .collect();
    assert_eq!(
        all,
        [
            (-32700, "parse"),
            (-32600, "invalid_request"),
            (-32601, "method_not_found"),
            (-32602, "invalid_params"),
            (-32603, "internal"),
            (1, "forbidden"),
            (2, "busy"),
            (3, "no_such_job"),
            (4, "not_cancellable"),
            (5, "no_such_generation"),
            (6, "failed"),
            (7, "too_large"),
            (8, "too_many_connections"),
            (9, "stopping"),
            (10, "authorization_required"),
            (11, "unsolvable"),
            (12, "not_installed"),
            (13, "still_needed"),
            (14, "misconfigured"),
            (15, "rolled_back"),
            (16, "no_such_plan"),
            (17, "plan_stale"),
            (18, "already_staged"),
        ]
    );
}

fn job() -> Job {
    Job {
        job: job_id(),
        method: "v1.gc".to_owned(),
        owner: 0,
        state: State::Done,
        stage: None,
        cancellable: false,
        result: Some(JobResult::Gc(Collected {
            bytes: 10,
            dry_run: false,
            files: 1,
            kept: vec![3],
            meta: 2,
            removed: vec![1, 2],
        })),
        error: None,
    }
}

#[test]
fn what_the_daemon_sends_is_json_rpc() {
    let id = Id::Text("x\ny".to_owned());
    let line = reply_line(&id, &Jobs { jobs: vec![job()] }).unwrap();
    assert_eq!(
        value(&line),
        json!({"jsonrpc": "2.0", "id": "x\ny", "result": {"jobs": [{
            "job": JOB, "method": "v1.gc", "owner": 0, "state": "done", "stage": null,
            "cancellable": false, "error": null,
            "result": {"gc": {
                "bytes": 10, "dry_run": false, "files": 1, "kept": [3], "meta": 2,
                "removed": [1, 2],
            }},
        }]}})
    );
    let line = update_line(&job()).unwrap();
    let v = value(&line);
    assert_eq!(v["method"], "v1.job.update");
    assert_eq!(v.get("id"), None);
    assert_eq!(
        serde_json::from_value::<Job>(v["params"].clone()).unwrap(),
        job()
    );
    let busy = RpcError::busy(job_id());
    assert_eq!(
        value(&error_line(Some(&Id::Number(4)), &busy)),
        json!({"jsonrpc": "2.0", "id": 4, "error": {
            "code": 2, "message": format!("another change is running: job {JOB}"),
            "data": {"kind": "busy", "job": JOB},
        }})
    );
    let e = RpcError::new(ErrorKind::Parse, "no");
    assert_eq!(
        value(&error_line(None, &e)),
        json!({"jsonrpc": "2.0", "id": null, "error": {
            "code": -32700, "message": "no", "data": {"kind": "parse"},
        }})
    );
}

#[test]
fn a_reply_too_long_for_a_line_is_an_error() {
    let id = Id::Number(1);
    let empty = reply_line(&id, &"").unwrap().len() - 1;
    let fits = "x".repeat(MAX_REPLY - empty);
    assert_eq!(reply_line(&id, &fits).unwrap().len(), MAX_REPLY + 1);
    let e = reply_line(&id, &(fits + "x")).unwrap_err();
    assert_eq!(e.data.kind, "too_large");
    assert_eq!(
        e.message,
        "the reply is 4194305 bytes, more than the 4194304 a line may have"
    );
}

#[test]
fn a_newer_daemon_may_add_fields() {
    let mut v = serde_json::to_value(job()).unwrap();
    v["added"] = json!({"later": true});
    assert_eq!(serde_json::from_value::<Job>(v).unwrap(), job());
}

#[test]
fn a_newer_daemon_may_have_results_and_errors_of_other_kinds() {
    let mut v = serde_json::to_value(job()).unwrap();
    v["result"] = json!({"apply": {"generation": 4}});
    let read: Job = serde_json::from_value(v.clone()).unwrap();
    assert!(matches!(&read.result, Some(JobResult::Other(o)) if o.contains_key("apply")));
    assert_eq!(serde_json::to_value(read).unwrap(), v);
    for kind in ErrorKind::ALL {
        assert_eq!(RpcError::new(kind, "").kind(), Some(kind));
    }
    let mut e = RpcError::new(ErrorKind::Failed, "");
    e.data.kind = "later".to_owned();
    assert_eq!(e.kind(), None);
}

#[test]
fn what_the_daemon_writes_reads_back() {
    let read = |line: &str| Message::parse(line.trim_end().as_bytes()).unwrap();
    let id = Id::Number(3);
    let line = reply_line(&id, &Jobs { jobs: vec![job()] }).unwrap();
    let result = json!({"jobs": [job()]});
    assert_eq!(read(&line), Message::Reply { id, result });
    assert_eq!(
        read(&update_line(&job()).unwrap()),
        Message::Update(Box::new(job()))
    );
    for id in [None, Some(Id::Text("x".to_owned()))] {
        let error = RpcError::busy(job_id());
        let line = error_line(id.as_ref(), &error);
        assert_eq!(read(&line), Message::Failure { id, error });
    }
    // A notification of a newer daemon's, and fields of its own.
    let later = r#"{"jsonrpc":"2.0","method":"v1.later","params":[1.5],"x":1}"#;
    assert_eq!(read(later), Message::Unknown);
}

#[test]
fn a_line_that_isnt_a_message_is_refused_and_says_why() {
    let neither = "neither a reply, an error nor a notification";
    let error = r#"{"code":6,"message":"m","data":{"kind":"failed"}}"#;
    for (line, why) in [
        (String::new(), "EOF"),
        ("[]".to_owned(), "invalid"),
        ("{}".to_owned(), "missing field `jsonrpc`"),
        (
            r#"{"jsonrpc":"1.0","id":1,"result":1}"#.to_owned(),
            "isn't JSON-RPC 2.0",
        ),
        (
            r#"{"jsonrpc":"2.0","id":1,"id":1,"result":1}"#.to_owned(),
            "duplicate field `id`",
        ),
        (r#"{"jsonrpc":"2.0","id":1}"#.to_owned(), neither),
        (r#"{"jsonrpc":"2.0","result":1}"#.to_owned(), neither),
        (
            format!(r#"{{"jsonrpc":"2.0","id":1,"result":1,"error":{error}}}"#),
            neither,
        ),
        (
            r#"{"jsonrpc":"2.0","id":1,"method":"v1.job.update"}"#.to_owned(),
            neither,
        ),
        (
            r#"{"jsonrpc":"2.0","method":"v1.later","result":1}"#.to_owned(),
            neither,
        ),
        (
            format!(r#"{{"jsonrpc":"2.0","method":"v1.later","error":{error}}}"#),
            neither,
        ),
        (
            r#"{"jsonrpc":"2.0","method":"v1.job.update"}"#.to_owned(),
            "v1.job.update: ",
        ),
        (
            r#"{"jsonrpc":"2.0","method":"v1.job.update","params":{}}"#.to_owned(),
            "v1.job.update: missing field",
        ),
    ] {
        let e = Message::parse(line.as_bytes()).unwrap_err().to_string();
        assert!(e.contains(why), "{line}: {e}");
    }
    let line = r#"{"jsonrpc":"2.0","id":1,"result":1}"#;
    let long = |n: usize| line.to_owned() + &" ".repeat(n - line.len());
    assert!(Message::parse(long(MAX_REPLY).as_bytes()).is_ok());
    let e = Message::parse(long(MAX_REPLY + 1).as_bytes()).unwrap_err();
    assert_eq!(e.to_string(), "a message is at most 4194304 bytes");
}

#[test]
fn a_job_id_is_32_lowercase_hex_digits() {
    let mut bytes = [0; 16];
    for (i, b) in (0..).zip(&mut bytes) {
        *b = i;
    }
    bytes[15] = 0xff;
    assert_eq!(JobId::from_bytes(bytes), job_id());
    assert_eq!(job_id().to_string(), JOB);
    assert_eq!(format!("{:?}", job_id()), format!("JobId({JOB})"));
    for bad in [
        "",
        &JOB[1..],
        &JOB[2..],
        &format!("{JOB}0"),
        &format!("{JOB}00"),
        &JOB.to_uppercase(),
        &JOB.replace('a', "g"),
        &JOB.replace('a', "/"),
        &JOB.replace('a', ":"),
        &JOB.replace('a', "`"),
        &"é".repeat(16),
    ] {
        assert_eq!(bad.parse::<JobId>(), Err(NotAJobId), "{bad}");
    }
}

proptest! {
    #[test]
    fn any_bytes_are_read_or_refused(line in prop::collection::vec(any::<u8>(), 0..200)) {
        if let Err(r) = Request::parse(&line) {
            prop_assert!(!error_line(r.id.as_ref(), &r.error).is_empty());
        }
    }

    #[test]
    fn any_bytes_are_a_message_or_refused(line in prop::collection::vec(any::<u8>(), 0..200)) {
        let _ = Message::parse(&line);
    }

    #[test]
    fn job_ids_read_back(bytes in any::<[u8; 16]>()) {
        let id = JobId::from_bytes(bytes);
        prop_assert_eq!(id.to_string().parse::<JobId>(), Ok(id));
    }

    #[test]
    fn gc_requests_read_back(
        keep in any::<Option<u32>>(),
        dry_run in any::<bool>(),
        interactive in any::<bool>(),
        id in "\\PC{0,30}",
    ) {
        let r = Request { id: Id::Text(id), call: Call::Gc(Gc { keep, dry_run, interactive }) };
        let line = r.line().unwrap();
        prop_assert_eq!(Request::parse(line.trim_end_matches('\n').as_bytes()), Ok(r));
    }
}
