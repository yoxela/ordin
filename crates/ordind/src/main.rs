// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! `ordind`, the privileged Ordin daemon (ORD-410).
//!
//! systemd listens on `/run/ordin/ordind.sock` and starts the daemon when
//! someone connects, with the listening socket as its standard input
//! (`systemd/ordind.socket` and `systemd/ordind.service`). Taking it from
//! there, not from `LISTEN_FDS`' descriptor 3, needs no `unsafe`. The
//! daemon exits once nobody has needed it for a while, and systemd, which
//! keeps the socket, starts it again for the next client.
//!
//! The protocol is `ordin-api`'s, described in its `API.md`. Whoever
//! connects is known by the kernel's word (`SO_PEERCRED`), never by what
//! they say. Anyone may read. Root may change the system, and so may
//! whoever polkit allows to (`ordin-polkit`, ORD-411), by the actions in
//! `polkit/com.ordinpm.policy`.
//!
//! - `socket` takes the listening socket.
//! - `server` accepts connections, within limits, and decides when to stop.
//! - `connection` reads requests and writes replies and updates.
//! - `jobs` holds the changes: one runs at a time, and none depends on the
//!   connection that asked for it.
//! - `system` does the work, on the store.
//!
//! Exit codes: 0 when it stopped because it was idle or asked to, 1 when it
//! couldn't run (the log says why), and 2 when the command line is wrong.

mod apply;
mod asked;
mod beneath;
mod cli;
mod config;
mod connection;
mod helpers;
mod jobs;
mod limits;
mod plan;
mod server;
mod socket;
mod system;
mod trusted;

use std::os::fd::AsFd;
use std::process::ExitCode;

use anyhow::{Context, Result};
use clap::Parser;

use crate::cli::Cli;

fn main() -> ExitCode {
    let cli = Cli::parse();
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .with_target(false)
        // The journal has the time.
        .without_time()
        .with_max_level(tracing::Level::INFO)
        .init();
    match run(&cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            tracing::error!("{e:#}");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: &Cli) -> Result<()> {
    // Whatever was inherited without close-on-exec would reach every
    // helper, and a helper refuses a descriptor it wasn't handed. The
    // listening socket is standard input, which stays as it is.
    ordin_sandbox::close_on_exec_above_stdio().context("the inherited descriptors")?;
    let listener = socket::take(std::io::stdin().as_fd())?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("the runtime")?;
    runtime.block_on(server::run(listener, cli.config()))
}
