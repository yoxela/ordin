// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! The unprivileged, sandboxed helper that does Ordin's risky work.
//!
//! `ordind` starts it as `ordin-helper --role NAME`, as the `ordin-helper`
//! user, with its socket as standard input. It reads its start, confines
//! itself, and only then does its role's work: see `ordin-helper-api`.
//!
//! It has no roles yet. They come with the stories that use them: solve and
//! fetch with plans (ORD-430), unpack with apply (ORD-431), the `/etc`
//! merge with ORD-530, and payload identification with ORD-841. Until then
//! it refuses every start, saying it has no such role.

use std::process::ExitCode;

use ordin_helper_api::Role;

/// The roles this helper serves.
const ROLES: &[Role] = &[];

fn main() -> ExitCode {
    ordin_helper_api::main(ROLES)
}
