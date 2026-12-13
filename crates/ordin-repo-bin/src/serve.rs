// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! `ordin-repo cache serve`.

use std::future::poll_fn;
use std::sync::Arc;
use std::task::Poll;

use anyhow::{Context, Result, bail};
use ordin_cache::{Cache, Config, Limits};
use tokio::net::TcpListener;
use tokio::signal::unix::{SignalKind, signal};

use crate::cli::ServeArgs;
use crate::output;

/// Runs the cache as `args` say, until `SIGTERM` or `SIGINT`.
///
/// # Errors
///
/// It runs as root, its files or directory can't be used, a repository
/// can't be served, or its address can't be listened on.
pub fn run(args: &ServeArgs) -> Result<()> {
    refuse_root(rustix::process::geteuid().is_root())?;
    let tls = ordin_cache::tls_files(&args.tls_cert, &args.tls_key)?;
    let dir = std::path::absolute(&args.dir).with_context(|| args.dir.display().to_string())?;
    let mut config = Config::new(dir, args.upstream.clone());
    config.max_size = args.max_size;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("the runtime")?;
    runtime.block_on(async {
        let cache = Arc::new(Cache::open(config)?);
        let listener = TcpListener::bind(args.listen)
            .await
            .with_context(|| format!("listening on {}", args.listen))?;
        let address = listener.local_addr().context("the address listened on")?;
        let mut terminate = signal(SignalKind::terminate()).context("SIGTERM")?;
        let mut interrupt = signal(SignalKind::interrupt()).context("SIGINT")?;
        tracing_subscriber::fmt()
            .with_writer(std::io::stderr)
            .with_target(false)
            .with_max_level(tracing::Level::INFO)
            .init();
        let names: Vec<&str> = args.upstream.iter().map(|u| u.name.as_str()).collect();
        tracing::info!(
            address = %address,
            repositories = names.join(","),
            kept = cache.kept_bytes(),
            "serving"
        );
        output::print(&output::serving(address, &names, args.json));
        let stop = poll_fn(|cx| {
            if terminate.poll_recv(cx).is_ready() || interrupt.poll_recv(cx).is_ready() {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        });
        ordin_cache::serve(cache, listener, tls, Limits::default(), stop).await?;
        tracing::info!("stopped");
        Ok(())
    })
}

/// Refuses to run as root: the cache reads what anyone sends it, and
/// writes what repositories send it.
fn refuse_root(root: bool) -> Result<()> {
    if root {
        bail!("the cache runs as a user of its own, never as root");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn root_is_refused() {
        assert_eq!(
            refuse_root(true).unwrap_err().to_string(),
            "the cache runs as a user of its own, never as root"
        );
        assert!(refuse_root(false).is_ok());
    }
}
