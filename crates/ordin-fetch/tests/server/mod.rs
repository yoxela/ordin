// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! An HTTPS server for tests that can misbehave, with a CA of its own.
//! Other crates' tests include this file by its path.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair, KeyUsagePurpose};
use rustls::pki_types::PrivateKeyDer;
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig, ServerConnection, StreamOwned};

/// A certificate authority that exists only for one test.
pub struct Ca {
    der: Vec<u8>,
    /// What it signs with.
    pub issuer: Issuer<'static, KeyPair>,
}

impl Ca {
    pub fn new() -> Self {
        let mut params = CertificateParams::new(Vec::new()).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        let key = KeyPair::generate().unwrap();
        let der = params.self_signed(&key).unwrap().der().to_vec();
        Self {
            der,
            issuer: Issuer::new(params, key),
        }
    }

    /// The CA's certificate, to be trusted.
    pub fn der(&self) -> Vec<u8> {
        self.der.clone()
    }

    /// TLS for a server that is `localhost`. It asks every client for a
    /// certificate of this CA's, and ends the connection without one if it
    /// is `strict`.
    fn tls(&self, strict: bool) -> Arc<ServerConfig> {
        let key = KeyPair::generate().unwrap();
        let cert = CertificateParams::new(vec!["localhost".to_owned()])
            .unwrap()
            .signed_by(&key, &self.issuer)
            .unwrap();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut roots = RootCertStore::empty();
        roots.add(self.der().into()).unwrap();
        let clients =
            WebPkiClientVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider));
        let clients = if strict {
            clients
        } else {
            clients.allow_unauthenticated()
        };
        let clients = clients.build().unwrap();
        Arc::new(
            ServerConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_client_cert_verifier(clients)
                .with_single_cert(
                    vec![cert.der().clone()],
                    PrivateKeyDer::Pkcs8(key.serialize_der().into()),
                )
                .unwrap(),
        )
    }
}

/// What a client asked for.
#[derive(Clone, Debug)]
pub struct Request {
    /// `GET`, `HEAD`, `POST` or `PUT`.
    pub method: String,
    /// Who was asked: a host and port.
    pub host: String,
    /// The path and query, without the first `/`.
    pub path: String,
    /// The first byte of the range asked for.
    pub from: Option<usize>,
    /// The last one, if the range has an end.
    pub to: Option<usize>,
    /// The `Authorization` header.
    pub authorization: Option<String>,
    /// Whether the client showed a certificate, which every one is asked
    /// for.
    pub certificate: bool,
    /// What was sent.
    pub body: Vec<u8>,
    /// How many requests for this path came before.
    pub before: usize,
}

/// What the server answers.
#[derive(Clone, Debug, Default)]
pub struct Reply {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    /// Close the connection after this many bytes of the body.
    pub cut: Option<usize>,
    /// Send nothing more after `cut`, but keep the connection open.
    pub stall: bool,
    /// Wait this long before every byte of the body.
    pub pace: Option<Duration>,
}

impl Reply {
    /// A 200 with a whole file, or a 206 with the part of it asked for, or
    /// a 416.
    pub fn file(bytes: &[u8], request: &Request) -> Self {
        let (status, first) = match request.from {
            None => (200, 0),
            Some(from) if from < bytes.len() => (206, from),
            Some(_) => return Self::status(416),
        };
        let end = request.to.map_or(bytes.len(), |to| bytes.len().min(to + 1));
        let mut reply = Self {
            status,
            body: bytes[first..end].to_vec(),
            ..Self::default()
        };
        if status == 206 {
            let range = format!("bytes {first}-{}/{}", end - 1, bytes.len());
            reply.headers.push(("Content-Range".to_owned(), range));
        }
        reply
    }

    pub fn status(status: u16) -> Self {
        Self {
            status,
            ..Self::default()
        }
    }
}

type Handler = dyn Fn(&Request) -> Reply + Send + Sync;

/// A running server, stopped when dropped.
pub struct Server {
    address: SocketAddr,
    stopped: Arc<AtomicBool>,
    log: Arc<Mutex<Vec<Request>>>,
}

impl Server {
    /// Answers every request as `handler` says.
    pub fn start(ca: &Ca, handler: impl Fn(&Request) -> Reply + Send + Sync + 'static) -> Self {
        Self::with(ca, false, handler)
    }

    /// As [`Server::start`]. If it is `strict`, a client without a
    /// certificate has its connection ended before it can ask.
    pub fn with(
        ca: &Ca,
        strict: bool,
        handler: impl Fn(&Request) -> Reply + Send + Sync + 'static,
    ) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let stopped = Arc::new(AtomicBool::new(false));
        let log = Arc::new(Mutex::new(Vec::new()));
        let tls = ca.tls(strict);
        let handler: Arc<Handler> = Arc::new(handler);
        let (stop, requests) = (Arc::clone(&stopped), Arc::clone(&log));
        thread::spawn(move || {
            for stream in listener.incoming() {
                if stop.load(Ordering::SeqCst) {
                    return;
                }
                let (tls, handler) = (Arc::clone(&tls), Arc::clone(&handler));
                let (stop, requests) = (Arc::clone(&stop), Arc::clone(&requests));
                // A client that goes away ends its own thread only.
                thread::spawn(move || {
                    stream.and_then(|s| answer(s, tls, &*handler, &stop, &requests))
                });
            }
        });
        Self {
            address,
            stopped,
            log,
        }
    }

    /// Serves the files below `dir`, as a mirror does.
    pub fn directory(ca: &Ca, dir: impl Into<PathBuf>) -> Self {
        let dir = dir.into();
        Self::start(ca, move |request| {
            assert_eq!(request.method, "GET");
            match std::fs::read(dir.join(&request.path)) {
                Ok(bytes) => Reply::file(&bytes, request),
                Err(_) => Reply::status(404),
            }
        })
    }

    /// The server's URL, ending in `/`.
    pub fn url(&self) -> String {
        format!("https://localhost:{}/", self.address.port())
    }

    /// Every request so far, in order.
    pub fn requests(&self) -> Vec<Request> {
        self.log.lock().unwrap().clone()
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stopped.store(true, Ordering::SeqCst);
        // Wakes the listener, which then sees that it is stopped.
        let _ = TcpStream::connect(self.address);
    }
}

/// Answers one request on `stream` and closes it.
fn answer(
    stream: TcpStream,
    tls: Arc<ServerConfig>,
    handler: &Handler,
    stop: &AtomicBool,
    log: &Mutex<Vec<Request>>,
) -> std::io::Result<()> {
    let connection = ServerConnection::new(tls).map_err(std::io::Error::other)?;
    let mut reader = BufReader::new(StreamOwned::new(connection, stream));
    let mut lines = Vec::new();
    loop {
        let mut line = String::new();
        reader.by_ref().take(8192).read_line(&mut line)?;
        if line.trim_end().is_empty() {
            break;
        }
        lines.push(line.trim_end().to_owned());
    }
    let Some(first) = lines.first() else {
        return Ok(());
    };
    let mut words = first.split(' ');
    let method = words.next().unwrap_or_default().to_owned();
    let path = words.next().unwrap_or("/");
    let headers: BTreeMap<String, &str> = lines
        .iter()
        .skip(1)
        .filter_map(|l| l.split_once(": "))
        .map(|(name, value)| (name.to_ascii_lowercase(), value))
        .collect();
    let range = headers
        .get("range")
        .and_then(|r| r.strip_prefix("bytes=")?.split_once('-'));
    let length = headers
        .get("content-length")
        .map_or(0, |n| n.parse().unwrap());
    let mut request = Request {
        method,
        host: headers.get("host").map_or("", |&h| h).to_owned(),
        path: path.trim_start_matches('/').to_owned(),
        from: range.and_then(|(from, _)| from.parse().ok()),
        to: range.and_then(|(_, to)| to.parse().ok()),
        authorization: headers.get("authorization").map(|&a| a.to_owned()),
        certificate: reader.get_ref().conn.peer_certificates().is_some(),
        body: vec![0; length],
        before: 0,
    };
    // A client that stops halfway never asked.
    reader.read_exact(&mut request.body)?;
    {
        let mut log = log.lock().unwrap();
        request.before = log
            .iter()
            .filter(|r| r.path == request.path && r.method == request.method)
            .count();
        log.push(request.clone());
    }
    let reply = handler(&request);
    let stream = reader.get_mut();
    let mut head = format!("HTTP/1.1 {} Test\r\nConnection: close\r\n", reply.status);
    if !reply
        .headers
        .iter()
        .any(|(n, _)| n == "Content-Length" || n == "Transfer-Encoding")
    {
        head += &format!("Content-Length: {}\r\n", reply.body.len());
    }
    for (name, value) in &reply.headers {
        head += &format!("{name}: {value}\r\n");
    }
    stream.write_all(format!("{head}\r\n").as_bytes())?;
    if request.method == "HEAD" {
        stream.conn.send_close_notify();
        return stream.flush();
    }
    let sent = &reply.body[..reply.cut.unwrap_or(reply.body.len()).min(reply.body.len())];
    match reply.pace {
        None => stream.write_all(sent)?,
        Some(pace) => {
            for byte in sent {
                thread::sleep(pace);
                stream.write_all(&[*byte])?;
                stream.flush()?;
            }
        }
    }
    stream.flush()?;
    while reply.stall && !stop.load(Ordering::SeqCst) {
        thread::sleep(Duration::from_millis(10));
    }
    if reply.cut.is_none() {
        stream.conn.send_close_notify();
        stream.flush()?;
    }
    Ok(())
}
