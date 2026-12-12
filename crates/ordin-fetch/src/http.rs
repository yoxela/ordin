// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! One request to one server: what is asked for, and how much of what
//! comes back is taken.

use std::error::Error as _;
use std::time::Duration;

use reqwest::header::{ACCEPT_ENCODING, CONTENT_ENCODING, CONTENT_RANGE, RANGE};
use reqwest::{Client, Response, StatusCode};
use url::Url;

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
    /// What the server answers is no use, and asking again won't help.
    Refused(String),
    /// The answer stopped, or never came. What arrived of it is kept.
    Broken(String),
}

impl Failure {
    pub(crate) fn why(self) -> String {
        match self {
            Self::Missing(why) | Self::Refused(why) | Self::Broken(why) => why,
        }
    }
}

/// The client every request is made with: HTTPS only, no redirect
/// followed, no proxy from the environment, and nothing decompressed. A
/// response is the file's own bytes or it is refused, so that a range
/// means what it says and a small answer can't become a large one.
pub(crate) fn client(options: &Options) -> Result<Client, Error> {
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
        .connect_timeout(options.connect)
        .read_timeout(options.stall);
    if let Some(roots) = &options.roots {
        let roots = roots
            .iter()
            .map(|der| reqwest::Certificate::from_der(der))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| Error::Client(reason(&e)))?;
        builder = builder.tls_certs_only(roots);
    }
    builder.build().map_err(|e| Error::Client(reason(&e)))
}

/// `e` and everything that caused it, without the URL, which the caller
/// gives.
fn reason(e: &reqwest::Error) -> String {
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
fn may_pass(status: StatusCode) -> bool {
    matches!(status.as_u16(), 408 | 429 | 500 | 502 | 503 | 504)
}

/// Fetches the file at `url` into `part`, asking only for what `part`
/// doesn't hold yet, and no more than `max` bytes in all, within `time`.
/// `part` then holds the whole file as this server ended it, which the
/// caller must check.
pub(crate) async fn transfer(
    client: &Client,
    url: &Url,
    part: &mut Part,
    max: u64,
    time: Duration,
) -> Result<(), Failure> {
    let have = part.bytes.len() as u64;
    let mut request = client
        .get(url.clone())
        .header(ACCEPT_ENCODING, "identity")
        .timeout(time);
    if have > 0 {
        request = request.header(RANGE, format!("bytes={have}-"));
    }
    let mut response = request
        .send()
        .await
        .map_err(|e| Failure::Broken(reason(&e)))?;
    // The length the whole file must have, if the server gives it.
    let total = match response.status() {
        StatusCode::OK => {
            // The whole file, whether or not a range was asked for.
            *part = Part::default();
            None
        }
        StatusCode::PARTIAL_CONTENT if have > 0 => {
            let range = content_range(&response)
                .filter(|r| r.first == have)
                .ok_or_else(|| {
                    Failure::Refused("the server sent another range than the one asked for".into())
                })?;
            // Without a total, the range must reach the end.
            let total = range.total.unwrap_or(range.last.saturating_add(1));
            if total > max {
                return Err(too_large(max));
            }
            part.joined = true;
            Some(total)
        }
        StatusCode::RANGE_NOT_SATISFIABLE if have > 0 => {
            // Its file ends before what is held: start again.
            *part = Part::default();
            return Err(Failure::Broken("its file is shorter than expected".into()));
        }
        // An object store that hides its listing answers 403 for a file
        // it doesn't have.
        status @ (StatusCode::NOT_FOUND | StatusCode::FORBIDDEN | StatusCode::GONE) => {
            return Err(Failure::Missing(format!("HTTP {status}")));
        }
        status if may_pass(status) => return Err(Failure::Broken(format!("HTTP {status}"))),
        status if status.is_redirection() => {
            return Err(Failure::Refused(format!(
                "HTTP {status}: redirects aren't followed"
            )));
        }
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
    if response.content_length().is_some_and(|n| n > left) {
        return Err(too_large(max));
    }
    while let Some(bytes) = response
        .chunk()
        .await
        .map_err(|e| Failure::Broken(reason(&e)))?
    {
        if bytes.len() as u64 > max.saturating_sub(part.bytes.len() as u64) {
            return Err(too_large(max));
        }
        part.bytes.extend_from_slice(&bytes);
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
