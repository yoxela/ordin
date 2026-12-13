// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! The HTTPS server: TLS 1.3, HTTP/1.1 and HTTP/2, GET and HEAD only, with
//! a limit on connections and on how long a client may take over its
//! request's head.

use std::convert::Infallible;
use std::future::{Future, poll_fn};
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use hyper::header::{self, HeaderValue};
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto;
use rustls::ServerConfig;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio_rustls::TlsAcceptor;

use crate::Error;
use crate::body::Body;
use crate::cache::{Answer, Cache, Content};
use crate::range::{Wanted, wanted};

/// The most bytes of a request's head.
const MAX_HEAD: usize = 16 << 10;

/// What a client may take of the server.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Limits {
    /// How many connections may be open at once: 1,024. Others wait to
    /// be accepted.
    pub connections: usize,
    /// How long a client may take over the TLS handshake: 10 seconds.
    pub handshake: Duration,
    /// How long a client may take to send a request's head: 10 seconds.
    pub head: Duration,
    /// How many requests at once one HTTP/2 connection may make: 32.
    pub streams: u32,
    /// How long a connection may stay open: an hour.
    pub lifetime: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            connections: 1024,
            handshake: Duration::from_secs(10),
            head: Duration::from_secs(10),
            streams: 32,
            lifetime: Duration::from_secs(3600),
        }
    }
}

/// TLS for the server: the certificate chain in `certificates` and its
/// key in `key`, both PEM. TLS 1.3 only, offering HTTP/2 and HTTP/1.1.
///
/// # Errors
///
/// Either can't be read, or the key isn't the certificate's.
pub fn tls(certificates: &[u8], key: &[u8]) -> Result<Arc<ServerConfig>, Error> {
    let chain = CertificateDer::pem_slice_iter(certificates)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| Error::Tls(format!("the certificate file: {e}")))?;
    if chain.is_empty() {
        return Err(Error::Tls(
            "the certificate file holds no certificate".to_owned(),
        ));
    }
    let key =
        PrivateKeyDer::from_pem_slice(key).map_err(|e| Error::Tls(format!("the key file: {e}")))?;
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| Error::Tls(e.to_string()))?
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .map_err(|e| Error::Tls(e.to_string()))?;
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}

enum First<A, B> {
    A(A),
    B(B),
}

/// Whichever of `a` and `b` is ready first.
async fn first<A: Future + Unpin, B: Future>(a: &mut A, b: B) -> First<A::Output, B::Output> {
    let mut b = pin!(b);
    poll_fn(|cx| {
        if let Poll::Ready(out) = Pin::new(&mut *a).poll(cx) {
            return Poll::Ready(First::A(out));
        }
        b.as_mut().poll(cx).map(First::B)
    })
    .await
}

/// Serves `cache` on `listener` with `tls`, until `stop` is ready.
/// Connections already accepted are served to their end.
///
/// # Errors
///
/// Connections can no longer be accepted.
pub async fn serve(
    cache: Arc<Cache>,
    listener: TcpListener,
    tls: Arc<ServerConfig>,
    limits: Limits,
    stop: impl Future<Output = ()>,
) -> Result<(), Error> {
    let acceptor = TlsAcceptor::from(tls);
    let open = Arc::new(Semaphore::new(limits.connections.max(1)));
    let mut stop = pin!(stop);
    loop {
        let permit = match first(&mut stop, Arc::clone(&open).acquire_owned()).await {
            First::A(()) => return Ok(()),
            First::B(permit) => permit.map_err(|e| Error::Config(e.to_string()))?,
        };
        let tcp = match first(&mut stop, listener.accept()).await {
            First::A(()) => return Ok(()),
            First::B(Ok((tcp, _))) => tcp,
            // Out of descriptors, or a connection reset before it was
            // accepted: wait a little, and go on.
            First::B(Err(_)) => {
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        tokio::spawn(connection(
            Arc::clone(&cache),
            acceptor.clone(),
            tcp,
            limits.clone(),
            permit,
        ));
    }
}

async fn connection(
    cache: Arc<Cache>,
    acceptor: TlsAcceptor,
    tcp: TcpStream,
    limits: Limits,
    _open: OwnedSemaphorePermit,
) {
    let Ok(Ok(stream)) = tokio::time::timeout(limits.handshake, acceptor.accept(tcp)).await else {
        return;
    };
    let mut builder = auto::Builder::new(TokioExecutor::new());
    builder
        .http1()
        .timer(TokioTimer::new())
        .header_read_timeout(limits.head)
        .max_buf_size(MAX_HEAD);
    builder
        .http2()
        .timer(TokioTimer::new())
        .max_concurrent_streams(limits.streams)
        .max_header_list_size(u32::try_from(MAX_HEAD).unwrap_or(u32::MAX))
        .keep_alive_interval(Some(Duration::from_secs(30)))
        .keep_alive_timeout(Duration::from_secs(20));
    let service = service_fn(move |request: Request<hyper::body::Incoming>| {
        let cache = Arc::clone(&cache);
        async move { Ok::<_, Infallible>(answer(&cache, &request).await) }
    });
    let served = builder.serve_connection(TokioIo::new(stream), service);
    let _ = tokio::time::timeout(limits.lifetime, served).await;
}

fn status(code: StatusCode) -> Response<Body> {
    let mut response = Response::new(Body::empty());
    *response.status_mut() = code;
    response
        .headers_mut()
        .insert(header::CONTENT_LENGTH, HeaderValue::from(0u64));
    response
}

/// Answers `request`: `/NAME/PATH` is the file `PATH` of the repository
/// served as `NAME`.
async fn answer<B>(cache: &Arc<Cache>, request: &Request<B>) -> Response<Body> {
    let head = request.method() == Method::HEAD;
    if request.method() != Method::GET && !head {
        let mut response = status(StatusCode::METHOD_NOT_ALLOWED);
        response
            .headers_mut()
            .insert(header::ALLOW, HeaderValue::from_static("GET, HEAD"));
        return response;
    }
    let headers = request.headers();
    let empty = headers
        .get(header::CONTENT_LENGTH)
        .is_none_or(|n| n.as_bytes() == b"0");
    if !empty || headers.contains_key(header::TRANSFER_ENCODING) {
        return status(StatusCode::BAD_REQUEST);
    }
    if request.uri().query().is_some() {
        return status(StatusCode::NOT_FOUND);
    }
    let Some((name, path)) = request
        .uri()
        .path()
        .strip_prefix('/')
        .and_then(|p| p.split_once('/'))
    else {
        return status(StatusCode::NOT_FOUND);
    };
    let (content, lasting) = match cache.get(name, path).await {
        Answer::Found { content, lasting } => (content, lasting),
        Answer::Missing => return status(StatusCode::NOT_FOUND),
        Answer::Failed(_) => return status(StatusCode::BAD_GATEWAY),
    };
    let len = content.len();
    // A range is honoured only when nothing makes it depend on which
    // version of the file it is: this cache doesn't compare validators.
    let range = if headers.contains_key(header::IF_RANGE) {
        None
    } else {
        headers.get(header::RANGE).and_then(|r| r.to_str().ok())
    };
    let (code, first, count) = match wanted(range, len) {
        Wanted::Whole => (StatusCode::OK, 0, len),
        Wanted::Part { first, last } => (StatusCode::PARTIAL_CONTENT, first, last - first + 1),
        Wanted::Unsatisfiable => {
            let mut response = status(StatusCode::RANGE_NOT_SATISFIABLE);
            if let Ok(value) = HeaderValue::from_str(&format!("bytes */{len}")) {
                response.headers_mut().insert(header::CONTENT_RANGE, value);
            }
            return response;
        }
    };
    let body = if head {
        Body::empty()
    } else {
        match content {
            Content::Bytes(bytes) => {
                let (from, to) = (usize::try_from(first), usize::try_from(first + count));
                match (from, to) {
                    (Ok(from), Ok(to)) => Body::bytes(bytes.slice(from..to)),
                    _ => return status(StatusCode::INTERNAL_SERVER_ERROR),
                }
            }
            Content::File(file, _) => Body::file(file, first, count),
        }
    };
    let mut response = Response::new(body);
    *response.status_mut() = code;
    let out = response.headers_mut();
    out.insert(header::CONTENT_LENGTH, HeaderValue::from(count));
    out.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    out.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    out.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static(if lasting {
            "public, max-age=31536000, immutable"
        } else {
            "no-store"
        }),
    );
    if code == StatusCode::PARTIAL_CONTENT
        && let Ok(value) =
            HeaderValue::from_str(&format!("bytes {first}-{}/{len}", first + count - 1))
    {
        out.insert(header::CONTENT_RANGE, value);
    }
    response
}
