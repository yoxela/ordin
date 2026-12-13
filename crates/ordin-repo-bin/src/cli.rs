// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! The command line.

use std::net::SocketAddr;
use std::path::PathBuf;

use clap::{Args, Parser, Subcommand};
use ordin_cache::Upstream;
use ordin_fetch::Url;

/// The repository program: a site cache of repositories.
#[derive(Debug, Parser)]
#[command(name = "ordin-repo", version)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// A site cache: one host keeps the repositories' files that many
    /// hosts fetch.
    Cache {
        #[command(subcommand)]
        command: CacheCommand,
    },
}

#[derive(Debug, Subcommand)]
pub enum CacheCommand {
    /// Serve repositories over HTTPS, fetching each file from its
    /// repository once. Hosts list https://HOST:PORT/NAME/ as a mirror of
    /// the repository served as NAME, and check what it gives them as
    /// they check any mirror. It runs until SIGTERM or SIGINT, and never
    /// as root.
    Serve(ServeArgs),
}

/// `ordin-repo cache serve`.
#[derive(Debug, Args)]
pub struct ServeArgs {
    /// The directory it keeps files in, made if it isn't there. It, and
    /// every directory above it, must belong to root or to the user it
    /// runs as, and be closed to others' writing.
    #[arg(long, value_name = "DIR")]
    pub dir: PathBuf,
    /// The address and port to serve on, such as 0.0.0.0:8443 or
    /// [::]:8443.
    #[arg(long, value_name = "ADDRESS:PORT")]
    pub listen: SocketAddr,
    /// The server's certificate, then any intermediate certificates, as
    /// PEM.
    #[arg(long, value_name = "FILE")]
    pub tls_cert: PathBuf,
    /// The certificate's key, as PEM. It must be readable by the user it
    /// runs as alone (mode 0600), or belong to root and be readable by
    /// root's group at most (mode 0640).
    #[arg(long, value_name = "FILE")]
    pub tls_key: PathBuf,
    /// A repository to serve, as NAME=URL: a public https:// repository,
    /// served at /NAME/. NAME is lowercase letters, digits and -. Give it
    /// once for each repository, up to 64.
    #[arg(long, value_name = "NAME=URL", required = true, value_parser = upstream)]
    pub upstream: Vec<Upstream>,
    /// The most it keeps, as a whole number of M, G or T, at least 64M
    /// (the largest file a repository holds); the files used longest ago
    /// go first. With none, it keeps all it fetches.
    #[arg(long, value_name = "SIZE", value_parser = size)]
    pub max_size: Option<u64>,
    /// Print the address it serves on as JSON, and errors as JSON.
    #[arg(long)]
    pub json: bool,
}

/// A repository to serve, from `NAME=URL`.
fn upstream(text: &str) -> Result<Upstream, String> {
    let (name, url) = text
        .split_once('=')
        .ok_or_else(|| "give a repository as NAME=URL".to_owned())?;
    let url = Url::parse(url).map_err(|e| format!("{url}: {e}"))?;
    Ok(Upstream {
        name: name.to_owned(),
        url,
    })
}

/// The smallest cache: [`ordin_repo`]'s largest file.
pub const MIN_SIZE: u64 = 64 << 20;

/// A size, from a whole number of M, G or T, at least [`MIN_SIZE`].
fn size(text: &str) -> Result<u64, String> {
    let wrong = || format!("{text:?} isn't a size: give a whole number of M, G or T, such as 50G");
    let (digits, shift) = match text.as_bytes().last() {
        Some(b'M') => (&text[..text.len() - 1], 20),
        Some(b'G') => (&text[..text.len() - 1], 30),
        Some(b'T') => (&text[..text.len() - 1], 40),
        _ => return Err(wrong()),
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(wrong());
    }
    let n: u64 = digits.parse().map_err(|_| wrong())?;
    let bytes = n
        .checked_mul(1 << shift)
        .ok_or_else(|| format!("{text} is too large"))?;
    if bytes < MIN_SIZE {
        return Err(format!(
            "a cache keeps at least 64M, the largest file a repository holds, not {text}"
        ));
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests;
