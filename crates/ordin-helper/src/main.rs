// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! The unprivileged, sandboxed helper that does Ordin's risky work.
//!
//! `ordind` starts it as `ordin-helper --role NAME`, as the `ordin-helper`
//! user, with its socket as standard input. It reads its start, confines
//! itself, and only then does its role's work: see `ordin-helper-api`.
//!
//! Its roles come with the stories that use them: `fetch` (the transport),
//! `verify` (a repository checked without the network) and `solve` (a
//! request resolved against the candidates `verify` found), with plans
//! (ORD-430); `unpack` (a plan's packages read for applying it) with
//! apply (ORD-431); the `/etc` merge with ORD-530,
//! and payload identification with ORD-841. It refuses a start for any
//! other role.

use std::process::ExitCode;

use ordin_helper_api::{Kinds, Role};

mod fetch;
mod memfd;
mod relay;
mod solve;
mod unpack;
mod verify;

#[cfg(test)]
#[path = "../../ordin-fetch/tests/client/mod.rs"]
mod client;
#[cfg(test)]
#[path = "../tests/fixture/mod.rs"]
mod fixture;
#[cfg(test)]
#[path = "../../ordin-fetch/tests/server/mod.rs"]
mod server;
#[cfg(test)]
mod serving;

/// The roles this helper serves.
const ROLES: &[Role] = &[
    Role {
        name: ordin_helper_api::fetch::ROLE,
        kind: Kinds::Network,
        run: fetch::run,
    },
    Role {
        name: ordin_helper_api::solve::ROLE,
        kind: Kinds::Compute,
        run: solve::run,
    },
    Role {
        name: ordin_helper_api::unpack::ROLE,
        kind: Kinds::WriteInto,
        run: unpack::run,
    },
    Role {
        name: ordin_helper_api::verify::ROLE,
        kind: Kinds::WriteInto,
        run: verify::run,
    },
];

fn main() -> ExitCode {
    ordin_helper_api::main(ROLES)
}
