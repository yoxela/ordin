// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! The `fetch` role: a repository's files from its mirrors, each written
//! into the descriptor handed for it. See `ordin_helper_api::fetch`.
//!
//! The helper is confined before this runs, with a single thread, so the
//! runtime is made here, after: on this thread, with the threads name
//! lookups need beside it.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{Seek, SeekFrom, Write};
use std::os::fd::OwnedFd;
use std::sync::Arc;

use ordin_fetch::{
    ClientCertificate, ClientKey, Credentials, Item, Login as Entitled, LoginError, Metadata,
    Options, Place, Remote, Token, Url, Want,
};
use ordin_helper_api::fetch::{self, Answer, Login, Request, Setup, is_metadata_path};
use ordin_helper_api::{MAX_FDS, Session};
use ordin_tuf::Fetch;
use tokio::runtime::Runtime;

/// The most descriptors a [`Setup`] comes with: a token, a certificate
/// and its key.
const SETUP_FDS: usize = 3;

/// Serves one session: its setup, then each request until `ordind` stops
/// asking. A request that fails is answered so; a malformed one ends it.
pub(crate) fn run(session: &Arc<Session>) -> Result<(), String> {
    let (setup, fds): (Setup, Vec<OwnedFd>) = session.recv(SETUP_FDS).map_err(|e| e.to_string())?;
    let remote = remote(&setup, fds)?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("no runtime: {e}"))?;
    let mut serving = Serving {
        remote,
        runtime,
        metadata: BTreeMap::new(),
    };
    loop {
        let (request, fds): (Request, Vec<OwnedFd>) = match session.recv(MAX_FDS) {
            Ok(next) => next,
            Err(ordin_helper_api::Error::Closed) => return Ok(()),
            Err(e) => return Err(e.to_string()),
        };
        let answer = serving.answer(request, fds)?;
        session.send(&answer, &[]).map_err(|e| e.to_string())?;
    }
}

/// The remote `setup` names, told the login its descriptors `fds` hold.
fn remote(setup: &Setup, fds: Vec<OwnedFd>) -> Result<Remote, String> {
    let mirrors = setup
        .mirrors
        .iter()
        .map(|m| Url::parse(m).map_err(|e| format!("the mirror {m:?}: {e}")))
        .collect::<Result<Vec<_>, _>>()?;
    let expected = setup.login.as_ref().map_or(0, Login::descriptors);
    if fds.len() != expected {
        return Err(format!(
            "the setup came with {} descriptors, and its login needs {expected}",
            fds.len()
        ));
    }
    let options = Options {
        roots: setup.roots.clone(),
        ..Options::default()
    };
    let made = match &setup.login {
        None => Remote::new(&mirrors, options),
        Some(login) => Remote::entitled(&mirrors, entitled(login, fds)?, options),
    };
    made.map_err(|e| e.to_string())
}

/// What `login` says the repository's own URL is told, from the files
/// `fds` hold, in its order.
fn entitled(login: &Login, fds: Vec<OwnedFd>) -> Result<Entitled, String> {
    let mut files = fds.into_iter().map(File::from);
    let mut next = |what: &str| {
        files
            .next()
            .ok_or_else(|| format!("the setup came without {what}"))
    };
    let failed = |what: &'static str| move |e: LoginError| format!("{what}: {e}");
    match login {
        Login::Web {
            token: false,
            client: false,
        } => Err("a login to a web server needs a token, a certificate or both".to_owned()),
        Login::Web { token, client } => {
            let token = if *token {
                Some(Token::handed(&next("a token")?).map_err(failed("the token"))?)
            } else {
                None
            };
            let certificate = if *client {
                let certificate = next("a certificate")?;
                let key = ClientKey::handed(&next("a private key")?)
                    .map_err(failed("the private key"))?;
                Some(
                    ClientCertificate::read(&certificate, &key)
                        .map_err(failed("the certificate"))?,
                )
            } else {
                None
            };
            Ok(Entitled::Web { token, certificate })
        }
        Login::Registry { user } => Credentials::handed(user.clone(), &next("a password")?)
            .map(Entitled::Registry)
            .map_err(failed("the password")),
    }
}

/// What a session serves from.
struct Serving {
    remote: Remote,
    runtime: Runtime,
    /// Each mirror's metadata: one time limit for all a session asks of
    /// it.
    metadata: BTreeMap<Url, Metadata>,
}

impl Serving {
    /// The answer to `request`, which came with `fds`; or why the session
    /// ends, if it is malformed.
    fn answer(&mut self, request: Request, fds: Vec<OwnedFd>) -> Result<Answer, String> {
        match request {
            Request::Files(files) => {
                if files.len() != fds.len() {
                    return Err(format!(
                        "{} files were asked for, with {} descriptors to write them into",
                        files.len(),
                        fds.len()
                    ));
                }
                Ok(match self.runtime.block_on(get(&self.remote, files, fds)) {
                    Ok(lengths) => Answer::Files(lengths),
                    Err(e) => Answer::Failed(e),
                })
            }
            Request::Mirrors => {
                none(&fds, "listing the mirrors")?;
                Ok(self.mirrors())
            }
            Request::Rank => {
                none(&fds, "ranking the mirrors")?;
                self.runtime.block_on(self.remote.rank());
                Ok(self.mirrors())
            }
            Request::Distrust { mirror } => {
                none(&fds, "distrusting a mirror")?;
                Ok(match self.mirror(&mirror) {
                    Ok(url) => {
                        self.remote.distrust(&url);
                        self.mirrors()
                    }
                    Err(why) => Answer::Failed(why),
                })
            }
            Request::Metadata { mirror, path } => {
                let [out]: [OwnedFd; 1] = fds.try_into().map_err(|fds: Vec<OwnedFd>| {
                    format!(
                        "metadata is written into one descriptor, and came with {}",
                        fds.len()
                    )
                })?;
                Ok(self
                    .metadata(&mirror, &path, File::from(out))
                    .unwrap_or_else(Answer::Failed))
            }
        }
    }

    /// The mirrors, in the order they are tried now.
    fn mirrors(&self) -> Answer {
        Answer::Mirrors(
            self.remote
                .mirrors()
                .iter()
                .map(ToString::to_string)
                .collect(),
        )
    }

    /// The mirror `text` names, which must be one of the remote's.
    fn mirror(&self, text: &str) -> Result<Url, String> {
        self.remote
            .mirrors()
            .into_iter()
            .find(|m| m.as_str() == text)
            .ok_or_else(|| format!("{text:?} isn't one of the repository's mirrors"))
    }

    /// The file `path` of `mirror`'s metadata, written into `out`.
    fn metadata(&mut self, mirror: &str, path: &str, mut out: File) -> Result<Answer, String> {
        if !is_metadata_path(path) {
            return Err(format!("{path:?} isn't a file of a repository's metadata"));
        }
        let base = self.mirror(mirror)?;
        let url = base
            .join(path)
            .map_err(|e| format!("{mirror}{path}: {e}"))?;
        let remote = &self.remote;
        let fetcher = self
            .metadata
            .entry(base)
            .or_insert_with_key(|base| remote.metadata(base))
            .clone();
        match self.runtime.block_on(fetcher.fetch(&url))? {
            None => Ok(Answer::Metadata(None)),
            Some(bytes) => {
                write(&mut out, &bytes).map_err(|e| format!("writing {path}: {e}"))?;
                Ok(Answer::Metadata(Some(bytes.len() as u64)))
            }
        }
    }
}

/// Refuses descriptors with a request that takes none.
fn none(fds: &[OwnedFd], what: &str) -> Result<(), String> {
    if fds.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "{what} takes no descriptors, and came with {}",
            fds.len()
        ))
    }
}

/// Fetches `files`, each into the descriptor in its place in `fds`, and
/// returns their lengths.
async fn get(
    remote: &Remote,
    files: Vec<fetch::File>,
    fds: Vec<OwnedFd>,
) -> Result<Vec<u64>, String> {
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

/// What `ordin-fetch` is asked for `file`: it reads no more than the file
/// may be, and passes over a mirror whose bytes aren't what the digest
/// asked for names. An object must be those bytes; a chunk must be a zstd
/// frame that holds them (ORD-431), as `ordin_repo::index::open_chunk`
/// checks, so a mirror that serves another chunk is passed over too.
fn want(file: fetch::File) -> Want {
    let digest = file.digest;
    let (item, check): (Item, ordin_fetch::Check) = match file.kind {
        fetch::Kind::Object => (
            Item::Blob(digest),
            Arc::new(move |bytes: &[u8]| {
                if ordin_core::Digest::blake3(bytes) == digest {
                    Ok(())
                } else {
                    Err(format!("isn't {digest}"))
                }
            }),
        ),
        fetch::Kind::Chunk => (
            Item::Chunk(digest),
            Arc::new(move |bytes: &[u8]| {
                ordin_repo::index::open_chunk(bytes, &digest)
                    .map(|_| ())
                    .map_err(|why| format!("{why}: it isn't the chunk {digest}"))
            }),
        ),
    };
    Want {
        path: file.path,
        place: Place {
            tag: file.tag,
            item,
        },
        max: file.max,
        check,
    }
}

#[cfg(test)]
mod tests;
