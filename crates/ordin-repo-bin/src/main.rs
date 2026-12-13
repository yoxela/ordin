// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! `ordin-repo`, the program a repository's people run beside the `ordin`
//! CLI. Its one command is `ordin-repo cache serve`, the site cache
//! (ORD-330); publishing is `ordin repo` in the CLI.
//!
//! Exit codes: 0 when the command did what it was asked (a cache stopped
//! by `SIGTERM` or `SIGINT` did), 1 when it couldn't (the error says why),
//! and 2 when the command line itself is wrong.

mod cli;
mod output;
mod serve;

use std::process::ExitCode;

use clap::Parser;

use crate::cli::{CacheCommand, Cli, Command};

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Command::Cache {
            command: CacheCommand::Serve(args),
        } => match serve::run(&args) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                output::error(&e, args.json);
                ExitCode::FAILURE
            }
        },
    }
}
