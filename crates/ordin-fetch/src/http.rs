// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! One request to one server: what is asked for, and how much of what
//! comes back is taken.

use std::error::Error as _;
use std::fmt;
use std::time::Duration;

use reqwest::header::{ACCEPT_ENCODING, CONTENT_ENCODING, CONTENT_RANGE, RANGE};
use reqwest::{Client, ClientBuilder, Response, StatusCode};
use url::Url;

use crate::login::{ClientCertificate, Token};
use crate::range::ContentRange;
use crate::{Error, Options};

/// What has arrived of a file so far.
#[derive(Debug, Default)]
pub(crate) struct Part {
    /// Its first bytes.
    pub(crate) bytes: Vec<u8>,
    /// Whether they came in more than one response, which may be of
    /// different files.
    pub(crate) joined: bool,
}

/// Why a request didn't finish a file.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Failure {
    /// The server says it doesn't have the file.
    Missing(String),
    /// The server won't give the file, which may mean that it doesn't have
    /// it: an object store that hides its listing doesn't say.
    Forbidden(String),
    /// What the server answers is no use, and asking again won't help.
    Refused(String),
    /// The answer stopped, or never came. What arrived of it is kept.
    Broken(String),
}

impl Failure {
    pub(crate) fn why(self) -> String {
        match self {
            Self::Missing(why) | Self::Forbidden(why) | Self::Refused(why) | Self::Broken(why) => {
                why
            }
        }
    }
}

/// The client every request is made with: HTTPS only, no redirect
/// followed, no proxy from the environment, and nothing decompressed. A
/// response is the file's own bytes or it is refused, so that a range
/// means what it says and a small answer can't become a large one.
pub(crate) fn client(options: &Options) -> Result<Client, Error> {
    build(builder(options)?.read_timeout(options.stall))
}

/// As [`client`], but a server may be silent for as long as a request may
/// take: it is while it is sent something.
pub(crate) fn sender(options: &Options) -> Result<Client, Error> {
    build(builder(options)?)
}

/// Who asks a web server, and the client that asks.
pub(crate) struct Asker {
    pub(crate) client: Client,
    token: Option<Token>,
    /// Whether the server is told who asks.
    known: bool,
}

impl fmt::Debug for Asker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Asker")
            .field("known", &self.known)
            .finish_non_exhaustive()
    }
}

impl Asker {
    /// Nobody in particular, asking with `client`.
    pub(crate) fn anyone(client: Client) -> Self {
        Self {
            client,
            token: None,
            known: false,
        }
    }

    /// The holder of `token` and `certificate`. A certificate belongs to
    /// the connection, so this asks with a client of its own, and no
    /// other server is ever shown it.
    pub(crate) fn holder(
        token: Option<Token>,
        certificate: Option<ClientCertificate>,
        options: &Options,
    ) -> Result<Self, Error> {
        let known = token.is_some() || certificate.is_some();
        let client = match certificate {
            None => client(options)?,
            Some(ClientCertificate(identity)) => builder(options)?
                .read_timeout(options.stall)
                .identity(identity)
                .build()
                // A key that is another certificate's is found here.
                .map_err(|e| {
                    Error::Client(format!(
                        "the client certificate and its key can't be used together: {}",
                        reason(&e)
                    ))
                })?,
        };
        Ok(Self {
            client,
            token,
            known,
        })
    }

    /// What a server that won't answer wants.
    fn unwelcome(&self) -> &'static str {
        if self.known {
            "refuses the credentials it was given"
        } else {
            "wants credentials"
        }
    }
}

fn build(builder: ClientBuilder) -> Result<Client, Error> {
    builder.build().map_err(|e| Error::Client(reason(&e)))
}

/// What every client has in common.
fn builder(options: &Options) -> Result<ClientBuilder, Error> {
    let mut builder = Client::builder()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .no_gzip()
        .no_deflate()
        .no_brotli()
        .no_zstd()
        .referer(false)
        .user_agent(concat!("ordin/", env!("CARGO_PKG_VERSION")))
        .connect_timeout(options.connect);
    if let Some(roots) = &options.roots {
        let roots = roots
            .iter()
            .map(|der| reqwest::Certificate::from_der(der))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| Error::Client(reason(&e)))?;
        builder = builder.tls_certs_only(roots);
    }
    Ok(builder)
}

/// `e` and everything that caused it, without the URL, which the caller
/// gives.
pub(crate) fn reason(e: &reqwest::Error) -> String {
    let mut parts: Vec<String> = Vec::new();
    let mut next = e.source();
    while let Some(cause) = next {
        let text = cause.to_string();
        // Some errors repeat the one that caused them.
        if !parts.iter().any(|p| p.contains(&text)) {
            parts.push(text);
        }
        next = cause.source();
    }
    let what = if e.is_timeout() {
        "timed out"
    } else if e.is_connect() {
        "couldn't connect"
    } else if e.is_builder() {
        "no HTTPS client"
    } else {
        "the connection failed"
    };
    if parts.is_empty() {
        what.to_owned()
    } else {
        format!("{what}: {}", parts.join(": "))
    }
}

/// Whether asking again later may get another answer.
pub(crate) fn may_pass(status: StatusCode) -> bool {
    matches!(status.as_u16(), 408 | 429 | 500 | 502 | 503 | 504)
}

/// Fetches the file at `url` as `who` into `part`, asking only for what
/// `part` doesn't hold yet, and no more than `max` bytes in all, within
/// `time`. `part` then holds the whole file as this server ended it, which
/// the caller must check.
pub(crate) async fn transfer(
    who: &Asker,
    url: &Url,
    part: &mut Part,
    max: u64,
    time: Duration,
) -> Result<(), Failure> {
    let mut request = who
        .client
        .get(url.clone())
        .header(ACCEPT_ENCODING, "identity")
        .timeout(time);
    if let Some(range) = range(part, None) {
        request = request.header(RANGE, range);
    }
    if let Some(token) = &who.token {
        request = request.bearer_auth(token.as_str());
    }
    let response = request
        .send()
        .await
        .map_err(|e| Failure::Broken(reason(&e)))?;
    match response.status() {
        status @ (StatusCode::NOT_FOUND | StatusCode::GONE) => {
            Err(Failure::Missing(format!("HTTP {status}")))
        }
        status @ StatusCode::FORBIDDEN => Err(Failure::Forbidden(format!(
            "HTTP {status}: the server doesn't have it, or {}",
            who.unwelcome()
        ))),
        status @ StatusCode::UNAUTHORIZED => Err(Failure::Refused(format!(
            "HTTP {status}: the server {}",
            who.unwelcome()
        ))),
        status if status.is_redirection() => Err(Failure::Refused(format!(
            "HTTP {status}: redirects aren't followed"
        ))),
        _ => receive(response, part, None, max).await,
    }
}

/// Where a file is inside a larger one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Window {
    /// Where it starts.
    pub(crate) offset: u64,
    /// How long it is, at least 1.
    pub(crate) length: u64,
}

/// The most bytes read and dropped to reach a [`Window`], from a server
/// that sends the whole file although asked for a range.
pub(crate) const MAX_SKIPPED: u64 = 64 << 20;

/// The `Range` header that asks for what `part` lacks, if it isn't all.
pub(crate) fn range(part: &Part, window: Option<Window>) -> Option<String> {
    let have = part.bytes.len() as u64;
    match window {
        Some(w) => {
            let last = w.offset.saturating_add(w.length).saturating_sub(1);
            Some(format!("bytes={}-{last}", w.offset.saturating_add(have)))
        }
        None if have > 0 => Some(format!("bytes={have}-")),
        None => None,
    }
}

/// Takes the answer to a request for what `part` lacked, as [`range`] asks
/// for it, of a file of at most `max` bytes.
pub(crate) async fn receive(
    mut response: Response,
    part: &mut Part,
    window: Option<Window>,
    max: u64,
) -> Result<(), Failure> {
    if window.is_some_and(|w| w.length > max) {
        return Err(too_large(max));
    }
    let have = part.bytes.len() as u64;
    let ranged = have > 0 || window.is_some();
    let start = window.map_or(0, |w| w.offset);
    // The length the whole file must have, if it is known, and how many
    // bytes come before it.
    let (total, mut skip) = match response.status() {
        StatusCode::OK => {
            // The whole file, whether or not a range was asked for.
            *part = Part::default();
            if start > MAX_SKIPPED {
                return Err(Failure::Refused(
                    "the server doesn't send part of a file, and the whole is too large".into(),
                ));
            }
            (window.map(|w| w.length), start)
        }
        StatusCode::PARTIAL_CONTENT if ranged => {
            let other =
                || Failure::Refused("the server sent another range than the one asked for".into());
            let range = content_range(&response)
                .filter(|r| r.first == start.saturating_add(have))
                .ok_or_else(other)?;
            let total = match window {
                Some(w) if range.last >= w.offset.saturating_add(w.length) => return Err(other()),
                Some(w) => w.length,
                // Without a total, the range must reach the end.
                None => range.total.unwrap_or(range.last.saturating_add(1)),
            };
            if total > max {
                return Err(too_large(max));
            }
            part.joined = have > 0;
            (Some(total), 0)
        }
        StatusCode::RANGE_NOT_SATISFIABLE if ranged => {
            // Its file ends before what is asked for: start again, if
            // that asks for something else.
            *part = Part::default();
            let why = "its file is shorter than expected".to_owned();
            return Err(if have > 0 {
                Failure::Broken(why)
            } else {
                Failure::Refused(why)
            });
        }
        status if may_pass(status) => return Err(Failure::Broken(format!("HTTP {status}"))),
        status => return Err(Failure::Refused(format!("HTTP {status}"))),
    };
    if response
        .headers()
        .get(CONTENT_ENCODING)
        .is_some_and(|v| !v.as_bytes().eq_ignore_ascii_case(b"identity"))
    {
        return Err(Failure::Refused(
            "the server encoded the file, which wasn't asked for".into(),
        ));
    }
    let left = max.saturating_sub(part.bytes.len() as u64);
    if window.is_none() && response.content_length().is_some_and(|n| n > left) {
        return Err(too_large(max));
    }
    while window.is_none_or(|w| w.length > part.bytes.len() as u64)
        && let Some(bytes) = response
            .chunk()
            .await
            .map_err(|e| Failure::Broken(reason(&e)))?
    {
        let dropped = usize::try_from(skip).unwrap_or(usize::MAX).min(bytes.len());
        skip = skip.saturating_sub(dropped as u64);
        let mut bytes = bytes.get(dropped..).unwrap_or_default();
        if let Some(w) = window {
            // What follows the part asked for is left unread.
            let wanted = w.length.saturating_sub(part.bytes.len() as u64);
            let wanted = usize::try_from(wanted).unwrap_or(usize::MAX);
            bytes = bytes.get(..wanted).unwrap_or(bytes);
        }
        if bytes.len() as u64 > max.saturating_sub(part.bytes.len() as u64) {
            return Err(too_large(max));
        }
        part.bytes.extend_from_slice(bytes);
    }
    if total.is_some_and(|t| part.bytes.len() as u64 != t) {
        return Err(Failure::Broken(
            "the server didn't send the rest of the file as it said".into(),
        ));
    }
    Ok(())
}

fn too_large(max: u64) -> Failure {
    Failure::Refused(format!("is over {max} bytes"))
}

fn content_range(response: &Response) -> Option<ContentRange> {
    ContentRange::parse(response.headers().get(CONTENT_RANGE)?.to_str().ok()?)
}
