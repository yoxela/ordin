// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! A line that a client of the daemon gets (ORD-412). What is read as an
//! update or an error is written and read back the same. A reply read as
//! `v1.plan`'s result (ORD-430), as `ordin plan` reads it, is written and
//! read back the same too, and its plan is checked as `ordin plan` checks
//! it: as canonical JSON it is a plan or is refused, and never panics.

#![no_main]

use libfuzzer_sys::fuzz_target;
use ordin_api::{MAX_REPLY, Message, Planned, error_line, reply_line, update_line};
use ordin_plan::Plan;

fuzz_target!(|data: &[u8]| {
    let Ok(message) = Message::parse(data) else {
        return;
    };
    assert!(data.len() <= MAX_REPLY);
    let line = match &message {
        Message::Update(job) => update_line(job),
        Message::Failure { id, error } => {
            let _ = error.kind();
            Ok(error_line(id.as_ref(), error))
        }
        Message::Reply { id, result } => {
            planned(id, result);
            return;
        }
        Message::Unknown => return,
    };
    let Ok(line) = line else {
        panic!("{message:?} can't be written");
    };
    assert_eq!(line.find('\n'), Some(line.len() - 1));
    assert_eq!(Message::parse(line.trim_end().as_bytes()), Ok(message));
});

/// A reply's result read as `v1.plan`'s, as `ordin_api::Client::plan` does.
fn planned(id: &ordin_api::Id, result: &serde_json::Value) {
    let Ok(planned) = serde_json::from_value::<Planned>(result.clone()) else {
        return;
    };
    // Written again it may not fit a line (a number such as 1e2 is written
    // as 100.0), but what does fit must be read back the same.
    if let Ok(line) = reply_line(id, &planned) {
        assert_eq!(line.find('\n'), Some(line.len() - 1));
        let Ok(Message::Reply { id: again, result }) = Message::parse(line.trim_end().as_bytes())
        else {
            panic!("{line:?} isn't read back as a reply");
        };
        assert_eq!(&again, id);
        assert_eq!(
            serde_json::from_value::<Planned>(result).ok(),
            Some(planned.clone())
        );
    }
    // The plan, as `ordin plan` checks it.
    let Ok(text) = serde_json::to_string(&planned.plan) else {
        return;
    };
    let Ok(value) = ordin_core::json::parse(&text) else {
        return;
    };
    let canonical = ordin_core::json::canonical(&value);
    if let Ok((plan, digest)) = Plan::from_bytes(canonical.as_bytes()) {
        assert_eq!(plan.digest().ok(), Some(digest));
        assert_eq!(
            plan.to_canonical_bytes().ok().as_deref(),
            Some(canonical.as_bytes())
        );
    }
}
