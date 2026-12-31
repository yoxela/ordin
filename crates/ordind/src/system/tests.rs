// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

use ordin_api::{Apply, Gc, List, Named, Plan};
use ordin_core::Digest;

use super::*;

#[test]
fn polkit_is_told_what_a_change_would_do_and_nothing_of_the_rest() {
    let plan = Digest::blake3(b"a plan");
    let apply = Call::Apply(Apply {
        plan,
        interactive: true,
    });
    assert_eq!(details(&apply), [("plan", plan.to_string())]);
    assert_eq!(
        details(&Call::Gc(Gc::default())),
        [("keep", "3".to_owned()), ("dry_run", "false".to_owned())]
    );
    let job = Named {
        job: "000102030405060708090a0b0c0d0eff".parse().unwrap(),
    };
    for call in [
        Call::Version,
        Call::Status,
        Call::List(List::default()),
        Call::Plan(Plan::Update(Vec::new())),
        Call::JobList,
        Call::JobWatch(job),
        Call::JobCancel(job),
    ] {
        assert!(details(&call).is_empty(), "{call:?}");
    }
}
