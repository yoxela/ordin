// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! What callers other than root may change, by a polkit that answers as
//! each test says.
//!
//! The tests run as an ordinary user, to a daemon that takes itself to be
//! another. Root is never asked about, so as root most have nothing to see.

use ordin_api::MAX_REQUEST;

use super::*;

#[path = "../../../../ordin-polkit/tests/fake/mod.rs"]
mod fake;

use fake::{Asked, Event, Fake, Reply};

const YES: Reply = Reply::Says(true, false);
const NO: Reply = Reply::Says(false, false);
const NEEDS_PASSWORD: Reply = Reply::Says(false, true);

struct Asking {
    d: Daemon,
    polkit: Fake,
    _bus: tempfile::TempDir,
}

/// A daemon that asks a polkit that answers by `script`, or `None` to root.
fn asking(
    script: impl FnMut(&Asked) -> Reply + Send + 'static,
    change: impl FnOnce(&mut Config),
) -> Option<Asking> {
    let bus = tempfile::tempdir().unwrap();
    let polkit = Fake::start(bus.path(), script);
    let d = Daemon::start(|c| {
        c.me = me() + 1;
        c.polkit = Polkit::at(&polkit.address, HANG);
        change(c);
    });
    (me() != 0).then_some(Asking {
        d,
        polkit,
        _bus: bus,
    })
}

/// Asks for a password unless it may prompt, and then does `reply`.
fn prompting(reply: Reply) -> impl FnMut(&Asked) -> Reply {
    move |asked| {
        if asked.prompt { reply } else { NEEDS_PASSWORD }
    }
}

fn kind_and_message(e: &Value) -> (&str, &str) {
    (
        e["data"]["kind"].as_str().unwrap(),
        e["message"].as_str().unwrap(),
    )
}

impl Asking {
    fn untouched(&self) {
        assert_eq!(self.d.store().generations().unwrap(), [1, 2, 3]);
    }

    fn taken_back(&self) {
        assert_eq!(self.polkit.next(), Event::TakenBack("ordin".to_owned()));
    }
}

#[test]
fn whoever_polkit_allows_may_change_the_system() {
    let Some(a) = asking(|_| YES, |_| {}) else {
        return;
    };
    let mut c = a.d.connect();
    let job = c.result("v1.gc", &json!({"keep": 1}));
    assert_eq!(job["owner"], me());
    assert_eq!(c.ending()["state"], "done");
    assert_eq!(a.d.store().generations().unwrap(), [3]);
    let details = |keep: &str, dry_run: &str| {
        [("dry_run", dry_run), ("keep", keep)]
            .map(|(k, v)| (k.to_owned(), v.to_owned()))
            .to_vec()
    };
    let asked = Asked {
        uid: i32::try_from(me()).unwrap(),
        pid: std::process::id(),
        action: "com.ordinpm.gc".to_owned(),
        details: details("1", "false"),
        prompt: false,
    };
    assert_eq!(a.polkit.asked(), asked);
    // Rules see what would be done, not only what was said.
    c.result("v1.gc", &json!({"dry_run": true, "interactive": true}));
    assert_eq!(a.polkit.asked().details, details("3", "true"));
    c.ending();
    // Reading, and one's own jobs, are nobody's business.
    c.result("v1.status", &json!({}));
    c.result("v1.list", &json!({}));
    c.result("v1.job.watch", &json!({"job": job["job"]}));
    assert_eq!(a.polkit.rest(), []);
}

#[test]
fn nobody_is_asked_for_a_password_for_a_plan_that_cant_be_applied() {
    let Some(a) = asking(|_| YES, |_| {}) else {
        return;
    };
    let mut c = a.d.connect();
    let digest = ordin_core::Digest::blake3(b"no plan");
    let e = c.error(
        "v1.apply",
        &json!({"plan": digest.to_string(), "interactive": true}),
    );
    assert_eq!(e["data"]["kind"], "no_such_plan");
    assert_eq!(a.polkit.rest(), []);
    a.untouched();
}

#[test]
fn whatever_isnt_a_yes_is_a_no() {
    for (reply, message) in [
        (NO, "polkit doesn't let you call v1.gc"),
        (
            Reply::Fails,
            "only root may call v1.gc now: polkit failed: ",
        ),
        (
            Reply::Garbage,
            "only root may call v1.gc now: polkit's answer makes no sense: ",
        ),
        (
            Reply::Says(true, true),
            "only root may call v1.gc now: polkit's answer makes no sense: ",
        ),
    ] {
        // The same to a prompt, which is opened only once one is needed.
        for prompt in [false, true] {
            let script = move |asked: &Asked| {
                if prompt && !asked.prompt {
                    NEEDS_PASSWORD
                } else {
                    reply
                }
            };
            let Some(a) = asking(script, |_| {}) else {
                return;
            };
            let mut c = a.d.connect();
            let e = c.error("v1.gc", &json!({"keep": 1, "interactive": prompt}));
            let (kind, said) = kind_and_message(&e);
            assert_eq!(kind, "forbidden", "{e}");
            assert!(said.starts_with(message), "{said}");
            assert_eq!(a.polkit.rest().len(), if prompt { 2 } else { 1 });
            // The connection goes on.
            assert_eq!(c.result("v1.job.list", &json!({}))["jobs"], json!([]));
            a.untouched();
        }
    }
}

#[test]
fn a_polkit_that_says_nothing_allows_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let silent = Fake::start(dir.path(), |_| Reply::Nothing);
    let address = silent.address.clone();
    let patience = Duration::from_millis(100);
    let Some(a) = asking(|_| YES, |c| c.polkit = Polkit::at(address, patience)) else {
        return;
    };
    let e = a.d.connect().error("v1.gc", &json!({}));
    let expected = "only root may call v1.gc now: polkit didn't answer in time";
    assert_eq!(kind_and_message(&e), ("forbidden", expected));
    a.untouched();
}

#[test]
fn a_password_is_asked_for_only_if_the_client_says_so() {
    let Some(a) = asking(prompting(YES), |_| {}) else {
        return;
    };
    let mut c = a.d.connect();
    for params in [json!({}), json!({"interactive": false})] {
        let e = c.error("v1.gc", &params);
        assert_eq!(e["code"], 10);
        let (kind, message) = kind_and_message(&e);
        assert_eq!(kind, "authorization_required");
        assert!(message.contains("ask again with \"interactive\""), "{e}");
        assert!(!a.polkit.asked().prompt);
    }
    assert_eq!(a.polkit.rest(), []);
    a.untouched();
    c.result("v1.gc", &json!({"keep": 1, "interactive": true}));
    assert_eq!(c.ending()["state"], "done");
    let [first, second] = [a.polkit.asked(), a.polkit.asked()];
    assert_eq!((first.prompt, second.prompt), (false, true));
    // It is the same question.
    assert_eq!(
        Asked {
            prompt: true,
            ..first
        },
        second
    );
}

#[test]
fn a_prompt_can_be_dismissed_or_have_nobody_to_show_it() {
    for (reply, kind, message) in [
        (
            Reply::Dismissed,
            "forbidden",
            "v1.gc needs a password, and the prompt was dismissed",
        ),
        (
            NEEDS_PASSWORD,
            "authorization_required",
            "v1.gc needs a password, and no polkit agent is there to ask for it",
        ),
    ] {
        let Some(a) = asking(prompting(reply), |_| {}) else {
            return;
        };
        let e = a.d.connect().error("v1.gc", &json!({"interactive": true}));
        assert_eq!(kind_and_message(&e), (kind, message));
        a.untouched();
    }
}

#[test]
fn nobody_types_a_password_to_hear_that_another_change_runs() {
    let mut first = true;
    let script = move |_: &Asked| {
        if std::mem::take(&mut first) {
            YES
        } else {
            NEEDS_PASSWORD
        }
    };
    let Some(a) = asking(script, |_| {}) else {
        return;
    };
    let held = a.d.hold();
    let mut c = a.d.connect();
    let job = c.result("v1.gc", &json!({}));
    a.polkit.asked();
    let e = a.d.connect().error("v1.gc", &json!({"interactive": true}));
    assert_eq!(e["data"], json!({"kind": "busy", "job": job["job"]}));
    assert!(!a.polkit.asked().prompt);
    assert_eq!(a.polkit.rest(), []);
    drop(held);
}

#[test]
fn a_user_has_one_prompt_at_a_time_and_leaving_closes_it() {
    let Some(a) = asking(prompting(Reply::Nothing), |_| {}) else {
        return;
    };
    let params = json!({"interactive": true});
    let mut first = a.d.connect();
    first.ask(1, "v1.gc", &params);
    assert!(!a.polkit.asked().prompt);
    assert!(a.polkit.asked().prompt);
    let mut second = a.d.connect();
    let e = second.error("v1.gc", &params);
    assert_eq!(
        kind_and_message(&e),
        (
            "authorization_required",
            "v1.gc needs a password, and another request of yours is waiting for one"
        )
    );
    assert!(!a.polkit.asked().prompt);
    assert_eq!(a.polkit.rest(), []);
    // Others are answered meanwhile.
    second.result("v1.status", &json!({}));
    drop(first);
    a.taken_back();
    // So now it is the second's turn, once the first's has quite ended.
    let start = Instant::now();
    loop {
        second.ask(2, "v1.gc", &params);
        assert!(!a.polkit.asked().prompt);
        let short = Some(Duration::from_millis(200));
        second.0.get_ref().set_read_timeout(short).unwrap();
        let mut line = String::new();
        if second.0.read_line(&mut line).is_err() {
            break;
        }
        assert!(line.contains("another request of yours"), "{line}");
        assert!(start.elapsed() < HANG);
    }
    assert!(a.polkit.asked().prompt);
    a.untouched();
}

#[test]
fn a_client_that_says_no_more_isnt_waiting_for_a_person() {
    let Some(a) = asking(prompting(Reply::Nothing), |_| {}) else {
        return;
    };
    let mut c = a.d.connect();
    c.ask(1, "v1.gc", &json!({"interactive": true}));
    c.0.get_ref().shutdown(Shutdown::Write).unwrap();
    let e = c.next().unwrap();
    let expected = "v1.gc needs a password, and the client stopped waiting for it";
    assert_eq!(
        kind_and_message(&e["error"]),
        ("authorization_required", expected)
    );
    assert!(c.next().is_none());
    a.untouched();
}

#[test]
fn a_person_has_only_so_long_and_what_was_sent_meanwhile_is_answered_after() {
    let limit = Duration::from_millis(300);
    let Some(a) = asking(prompting(Reply::Nothing), |c| c.limits.prompt = limit) else {
        return;
    };
    let mut c = a.d.connect();
    let start = Instant::now();
    c.ask(1, "v1.gc", &json!({"interactive": true}));
    a.polkit.asked();
    assert!(a.polkit.asked().prompt);
    c.ask(2, "v1.version", &json!({}));
    c.ask(3, "v1.status", &json!({}));
    // More than the daemon takes in while it waits: the rest stays put.
    let long = "x".repeat(MAX_REQUEST + 3 * 4096);
    c.ask(4, &long, &json!({}));
    let e = c.next().unwrap();
    assert!(start.elapsed() >= limit, "{:?}", start.elapsed());
    assert_eq!(e["id"], 1);
    assert_eq!(
        kind_and_message(&e["error"]),
        (
            "authorization_required",
            "v1.gc needs a password, and nobody gave it in time"
        )
    );
    a.taken_back();
    assert_eq!(c.next().unwrap()["id"], 2);
    assert_eq!(c.next().unwrap()["id"], 3);
    let e = c.next().unwrap();
    assert_eq!(e["error"]["data"]["kind"], "invalid_request", "{e}");
    a.untouched();
}

#[test]
fn a_client_cant_fill_the_daemon_while_a_person_is_asked() {
    let Some(a) = asking(prompting(Reply::Nothing), |_| {}) else {
        return;
    };
    let mut c = a.d.connect();
    c.ask(1, "v1.gc", &json!({"interactive": true}));
    a.polkit.asked();
    assert!(a.polkit.asked().prompt);
    // Far more than a request and the socket's buffer hold.
    let most = 16 * 1024 * 1024;
    let stream = c.0.get_mut();
    stream.set_nonblocking(true).unwrap();
    let (mut sent, mut stuck) = (0, 0);
    while stuck < 50 {
        match stream.write(&[b'x'; 4096]) {
            Ok(n) => (sent, stuck) = (sent + n, 0),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                stuck += 1;
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(e) => panic!("{e}"),
        }
        assert!(sent < most, "the daemon took {sent} bytes");
    }
    // It did take what it has room for.
    assert!(sent > MAX_REQUEST, "{sent}");
    a.untouched();
}

#[test]
fn stopping_waits_for_neither_polkit_nor_a_person() {
    for interactive in [false, true] {
        let script = move |asked: &Asked| {
            if interactive && !asked.prompt {
                NEEDS_PASSWORD
            } else {
                Reply::Nothing
            }
        };
        let Some(mut a) = asking(script, |_| {}) else {
            return;
        };
        let mut c = a.d.connect();
        c.ask(1, "v1.gc", &json!({"interactive": interactive}));
        for _ in 0..=usize::from(interactive) {
            a.polkit.asked();
        }
        let start = Instant::now();
        a.d.stop();
        let e = c.next().unwrap();
        assert_eq!(e["error"]["data"]["kind"], "stopping", "{e}");
        a.taken_back();
        a.d.ended();
        assert!(start.elapsed() < HANG / 2, "{:?}", start.elapsed());
        a.untouched();
    }
}

#[test]
fn an_admin_is_never_asked_about() {
    let bus = tempfile::tempdir().unwrap();
    let polkit = Fake::start(bus.path(), |_| NO);
    let address = polkit.address.clone();
    let d = Daemon::start(|c| c.polkit = Polkit::at(address, HANG));
    let mut c = d.connect();
    c.result("v1.gc", &json!({"keep": 1, "interactive": true}));
    assert_eq!(c.ending()["state"], "done");
    assert_eq!(polkit.rest(), []);
}
