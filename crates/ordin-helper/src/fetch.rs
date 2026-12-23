// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! The `fetch` role: a repository's files from its mirrors, each written
//! into the descriptor handed for it. See `ordin_helper_api::fetch`.
//!
//! The helper is confined before this runs, with a single thread, so the
//! runtime is made here, after: on this thread, with the threads name
//! lookups need beside it.

use std::fs::File;
use std::io::{Seek, SeekFrom, Write};
use std::os::fd::OwnedFd;
use std::sync::Arc;

use ordin_fetch::{Item, Options, Place, Remote, Url, Want};
use ordin_helper_api::fetch::{self, Answer, Request, Setup, Size};
use ordin_helper_api::{MAX_FDS, Session};

/// Serves one session: its setup, then each request until `ordind` stops
/// asking.
pub(crate) fn run(session: &mut Session) -> Result<(), String> {
    let (setup, _): (Setup, _) = session.recv(0).map_err(|e| e.to_string())?;
    let remote = remote(&setup)?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("no runtime: {e}"))?;
    loop {
        let (request, fds): (Request, Vec<OwnedFd>) = match session.recv(MAX_FDS) {
            Ok(next) => next,
            Err(ordin_helper_api::Error::Closed) => return Ok(()),
            Err(e) => return Err(e.to_string()),
        };
        let answer = match request {
            Request::Files(files) => Answer::Files(runtime.block_on(get(&remote, files, fds))?),
        };
        session.send(&answer, &[]).map_err(|e| e.to_string())?;
    }
}

/// The remote `setup` names.
fn remote(setup: &Setup) -> Result<Remote, String> {
    let mirrors = setup
        .mirrors
        .iter()
        .map(|m| Url::parse(m).map_err(|e| format!("the mirror {m:?}: {e}")))
        .collect::<Result<Vec<_>, _>>()?;
    let options = Options {
        roots: setup.roots.clone(),
        ..Options::default()
    };
    Remote::new(&mirrors, options).map_err(|e| e.to_string())
}

/// Fetches `files`, each into the descriptor in its place in `fds`, and
/// returns their lengths.
async fn get(
    remote: &Remote,
    files: Vec<fetch::File>,
    fds: Vec<OwnedFd>,
) -> Result<Vec<u64>, String> {
    if files.len() != fds.len() {
        return Err(format!(
            "{} files were asked for, with {} descriptors to write them into",
            files.len(),
            fds.len()
        ));
    }
    let mut outs: Vec<File> = fds.into_iter().map(File::from).collect();
    let mut lengths = vec![0; files.len()];
    let wants = files.into_iter().map(want).collect();
    remote
        .files(wants, |n, bytes| -> Result<(), Stop> {
            if let (Some(out), Some(length)) = (outs.get_mut(n), lengths.get_mut(n)) {
                write(out, &bytes).map_err(Stop::Write)?;
                *length = bytes.len() as u64;
            }
            Ok(())
        })
        .await
        .map_err(|e| e.to_string())?;
    Ok(lengths)
}

/// Why fetching files stopped.
#[derive(Debug, thiserror::Error)]
enum Stop {
    /// No mirror had the file as asked for.
    #[error("{0}")]
    Fetch(#[from] ordin_fetch::Error),
    /// A file couldn't be written into its descriptor.
    #[error("writing a file into its descriptor: {0}")]
    Write(std::io::Error),
}

/// Writes `bytes` as the whole of `out`.
fn write(out: &mut File, bytes: &[u8]) -> std::io::Result<()> {
    out.set_len(0)?;
    out.seek(SeekFrom::Start(0))?;
    out.write_all(bytes)?;
    out.flush()
}

/// What `ordin-fetch` is asked for `file`: it passes over a mirror whose
/// bytes aren't the digest and size asked for.
fn want(file: fetch::File) -> Want {
    let (digest, size) = (file.digest, file.size);
    Want {
        path: file.path,
        place: Place {
            tag: file.tag,
            item: Item::Blob(digest),
        },
        max: size.max(),
        check: Arc::new(move |bytes: &[u8]| {
            let length = bytes.len() as u64;
            match size {
                Size::Exactly(n) if length != n => {
                    return Err(format!("is {length} bytes, not {n}"));
                }
                Size::AtMost(n) if length > n => {
                    return Err(format!("is {length} bytes, more than {n}"));
                }
                _ => {}
            }
            if ordin_core::Digest::blake3(bytes) != digest {
                return Err(format!("isn't {digest}"));
            }
            Ok(())
        }),
    }
}
