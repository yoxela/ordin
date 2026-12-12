// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! An OCI registry for tests, on the test server, that can misbehave.
//! Other crates' tests include this file by its path, beside the server.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use crate::server::{Ca, Reply, Request, Server};

/// What a registry holds.
#[derive(Default)]
pub struct Store {
    /// Each blob, by its digest: `sha256:` and hex.
    pub blobs: BTreeMap<String, Vec<u8>>,
    /// Each image manifest, by its tag.
    pub tags: BTreeMap<String, Vec<u8>>,
    /// The `Authorization` every request must have, if any.
    pub authorization: Option<String>,
}

/// A registry with one repository, `acme/repo`.
pub struct Fake {
    pub server: Server,
    pub store: Arc<Mutex<Store>>,
}

/// A digest as hex, given by whoever includes this: the crates differ in
/// what they hash with.
pub type Sha256 = fn(&[u8]) -> String;

impl Fake {
    /// A registry that answers as one does, except where `odd` gives
    /// another answer.
    pub fn start(
        ca: &Ca,
        sha256: Sha256,
        odd: impl Fn(&Request) -> Option<Reply> + Send + Sync + 'static,
    ) -> Self {
        let store = Arc::new(Mutex::new(Store::default()));
        let held = Arc::clone(&store);
        let server = Server::start(ca, move |request| {
            odd(request).unwrap_or_else(|| answer(request, &mut held.lock().unwrap(), sha256))
        });
        Self { server, store }
    }

    /// The repository's URL.
    pub fn url(&self) -> String {
        format!("{}acme/repo", self.server.url().replace("https", "oci"))
    }

    /// Each request so far: its method, and its path below the
    /// repository's.
    pub fn asked(&self) -> Vec<(String, String)> {
        let requests = self.server.requests();
        let below = |path: &str| path.trim_start_matches("v2/acme/repo/").to_owned();
        requests
            .iter()
            .map(|r| (r.method.clone(), below(&r.path)))
            .collect()
    }
}

/// What a registry that does as the OCI distribution specification says
/// answers.
fn answer(request: &Request, store: &mut Store, sha256: Sha256) -> Reply {
    let Some(path) = request.path.strip_prefix("v2/acme/repo/") else {
        return Reply::status(404);
    };
    if store.authorization.is_some() && request.authorization != store.authorization {
        let mut reply = Reply::status(401);
        let challenge = "Basic realm=\"a test\"".to_owned();
        reply
            .headers
            .push(("WWW-Authenticate".to_owned(), challenge));
        return reply;
    }
    let found = |bytes: Option<&Vec<u8>>| match bytes {
        Some(bytes) => Reply::file(bytes, request),
        None => Reply::status(404),
    };
    let reading = matches!(request.method.as_str(), "GET" | "HEAD");
    if request.method == "POST" && path == "blobs/uploads/" {
        let mut reply = Reply::status(202);
        let to = format!(
            "https://{}/v2/acme/repo/blobs/uploads/1?state=a%2Fb",
            request.host
        );
        reply.headers.push(("Location".to_owned(), to));
        reply
    } else if request.method == "PUT"
        && let Some(digest) = path.strip_prefix("blobs/uploads/1?state=a%2Fb&digest=sha256%3A")
    {
        if sha256(&request.body) != digest {
            return Reply::status(400);
        }
        store
            .blobs
            .insert(format!("sha256:{digest}"), request.body.clone());
        Reply::status(201)
    } else if let Some(digest) = path.strip_prefix("blobs/")
        && reading
    {
        found(store.blobs.get(digest))
    } else if let Some(tag) = path.strip_prefix("manifests/") {
        if reading {
            return found(store.tags.get(tag));
        }
        // It takes no image before its blobs.
        let text = String::from_utf8(request.body.clone()).unwrap();
        let mut named = text.split("\"digest\":\"").skip(1);
        if named.any(|rest| !store.blobs.contains_key(&rest[..71])) {
            return Reply::status(400);
        }
        store.tags.insert(tag.to_owned(), request.body.clone());
        Reply::status(201)
    } else {
        Reply::status(405)
    }
}
