// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! The command line. systemd writes it, from `ordind.service`.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use clap::Parser;
use ordin_polkit::Polkit;
use ordin_store::Verity;

use crate::helpers::{self, Launched};
use crate::server::Config;

/// The Ordin daemon. systemd starts it, through ordind.socket, with the
/// listening socket as standard input.
#[derive(Debug, Parser)]
#[command(name = "ordind", version, about)]
pub struct Cli {
    /// The root of the system to serve.
    #[arg(long, value_name = "DIR", default_value = "/")]
    pub root: PathBuf,
    /// Exit after this many seconds without a connection, a running job or
    /// a finished one still remembered.
    #[arg(long, value_name = "SECONDS", default_value_t = 30)]
    pub idle: u32,
    /// Remember finished jobs for this many seconds.
    #[arg(long, value_name = "SECONDS", default_value_t = 600)]
    pub keep_jobs: u32,
    /// The helpers' program, an absolute path.
    #[arg(long, value_name = "PATH", default_value = helpers::PROGRAM)]
    pub helper: PathBuf,
    /// Whether every file object added, and every image, must have
    /// fs-verity: `require`, which a system whose /usr is mounted from the
    /// store needs, or `where-supported`, for test roots on file systems
    /// without it.
    #[arg(long, value_name = "MODE", value_enum, default_value_t = VerityMode::Require)]
    pub verity: VerityMode,
}

/// Whether the store must have fs-verity.
#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum VerityMode {
    /// On every file object and image, or adding it fails.
    Require,
    /// Where the file system supports it; others are checked by reading
    /// them.
    WhereSupported,
}

impl Cli {
    /// What the server is to do.
    pub fn config(&self) -> Config {
        Config {
            root: self.root.clone(),
            idle: Duration::from_secs(self.idle.into()),
            keep_jobs: Duration::from_secs(self.keep_jobs.into()),
            // Root, or in tests the user they run as, who can do no more
            // through the daemon than without it.
            me: rustix::process::geteuid().as_raw(),
            verity: match self.verity {
                VerityMode::Require => Verity::Require,
                VerityMode::WhereSupported => Verity::WhereSupported,
            },
            limits: crate::limits::Limits::default(),
            polkit: Polkit::system(),
            roles: Arc::new(Launched::new(self.helper.clone())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_defaults_are_the_systems_root_and_ten_minutes() {
        let c = Cli::parse_from(["ordind"]).config();
        assert_eq!(c.root, PathBuf::from("/"));
        assert_eq!(c.idle, Duration::from_secs(30));
        assert_eq!(c.keep_jobs, Duration::from_secs(600));
        assert_eq!(c.me, rustix::process::geteuid().as_raw());
        assert_eq!(c.verity, Verity::Require);
        assert!(
            format!("{:?}", c.roles).contains("\"/usr/libexec/ordin/ordin-helper\""),
            "{:?}",
            c.roles
        );
        let c = Cli::parse_from([
            "ordind",
            "--root",
            "/x",
            "--idle",
            "1",
            "--keep-jobs",
            "2",
            "--helper",
            "/opt/ordin-helper",
            "--verity",
            "where-supported",
        ])
        .config();
        assert_eq!(c.verity, Verity::WhereSupported);
        assert!(format!("{:?}", c.roles).contains("\"/opt/ordin-helper\""));
        assert_eq!(c.root, PathBuf::from("/x"));
        assert_eq!(
            (c.idle, c.keep_jobs),
            (Duration::from_secs(1), Duration::from_secs(2))
        );
    }
}
