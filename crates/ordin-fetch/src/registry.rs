// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! A repository in an OCI registry (ORD-321): how each request to it is
//! made, and how its files are found. `ordin-repo`'s `FORMAT.md` says
//! what it holds under which tag.
//!
//! **Nothing it says is trusted.** An image manifest and a pack table only
//! say where bytes may be, and the bytes must pass the same check as from
//! any mirror.
//!
//! **Who is told what.** Credentials go to the registry itself and to the
//! token service it names, and a token to the registry alone: never where
//! a redirect or an upload's location leads. Everything is HTTPS.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Arc, Mutex as StdMutex, MutexGuard, PoisonError};
use std::time::Duration;

use ordin_archive::{
    BlobId, Image, MAX_IMAGE_MANIFEST_SIZE, MAX_PACK_TABLE_SIZE, PackTable, media,
};
use ordin_core::Digest;
use reqwest::header::{ACCEPT, ACCEPT_ENCODING, LOCATION, RANGE, WWW_AUTHENTICATE};
use reqwest::{Client, Method, RequestBuilder, Response, StatusCode};
use tokio::sync::{Mutex, OnceCell};
use url::Url;
use zeroize::Zeroizing;

use crate::challenge::Challenge;
use crate::http::{Failure, Part, Window, may_pass, range, reason, receive};

/// The scheme of a registry's URL.
pub(crate) const SCHEME: &str = "oci";

/// How many redirects are followed to a blob.
const MAX_REDIRECTS: usize = 3;

/// The most bytes read of a token service's answer.
const MAX_TOKEN_ANSWER: u64 = 1 << 20;

/// The most bytes of image manifests and pack tables kept, as they are
/// fetched, in each of two generations.
const MAX_KEPT: usize = 32 << 20;

/// The most characters a registry's host and a repository's name may have
/// together, the `/` between them included: what the OCI distribution
/// specification says clients take.
const MAX_REFERENCE: usize = 255;

/// The name and password, or token, a person has for a registry.
#[derive(Clone)]
pub struct Credentials {
    /// The name.
    pub user: String,
    /// The password.
    pub password: Zeroizing<String>,
}

impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Credentials(..)")
    }
}

/// Where a file is in a registry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Place {
    /// The tag of the image it is in.
    pub tag: String,
    /// What it is there.
    pub item: Item,
}

/// What a file of a repository is in an image.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Item {
    /// The blob with this BLAKE3 digest.
    Blob(Digest),
    /// The frame, in one of a package's chunk packs, of the chunk with
    /// this BLAKE3 digest.
    Chunk(Digest),
}

/// What a request may do to the repository.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Access {
    /// Read it.
    Pull,
    /// Read and write it.
    Push,
}

/// What [`Registry::get`] asks for.
#[derive(Clone, Copy)]
enum Asked {
    /// An image manifest.
    Manifest,
    /// A blob, or the part of one in a window.
    Blob(Option<Window>),
}

/// What proves who asks.
enum Proof {
    /// The credentials themselves.
    Basic,
    /// A token made for this repository.
    Token(Zeroizing<String>),
}

/// An image or a pack table that was fetched, and how long it was.
#[derive(Debug)]
enum Kept {
    Image(Image),
    Table(PackTable),
}

/// Something kept once it has been fetched.
type Slot = Arc<OnceCell<(Arc<Kept>, usize)>>;

/// What was fetched lately: when the newer generation is full it becomes
/// the older one, which is dropped.
#[derive(Debug, Default)]
struct Cache {
    newer: BTreeMap<String, Slot>,
    older: BTreeMap<String, Slot>,
    size: usize,
}

impl Cache {
    /// The place of `key`, new if it has none.
    fn slot(&mut self, key: &str) -> Slot {
        if let Some(slot) = self.newer.get(key) {
            return Arc::clone(slot);
        }
        let slot = self.older.remove(key).unwrap_or_default();
        let size = slot.get().map_or(0, |(_, size)| *size);
        self.newer.insert(key.to_owned(), Arc::clone(&slot));
        self.add(size);
        slot
    }

    /// Counts `size` bytes that are kept now.
    fn add(&mut self, size: usize) {
        self.size = self.size.saturating_add(size);
        if self.size > MAX_KEPT {
            self.older = std::mem::take(&mut self.newer);
            self.size = 0;
        }
    }
}

/// A repository in a registry.
pub(crate) struct Registry {
    /// `https://HOST/v2/NAME/`.
    api: Url,
    name: String,
    access: Access,
    credentials: Option<Credentials>,
    /// How long its token service may take to answer.
    time: Duration,
    /// What the registry accepted last.
    proof: Mutex<Option<Arc<Proof>>>,
    cache: StdMutex<Cache>,
}

impl fmt::Debug for Registry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Registry")
            .field("api", &self.api.as_str())
            .field("access", &self.access)
            .finish_non_exhaustive()
    }
}

/// Whether `name` is a repository's name, as the OCI distribution
/// specification has it: parts of lowercase letters and digits, joined by
/// `.`, `_`, `__` or any number of `-`, separated by `/`.
fn name_ok(name: &str) -> bool {
    let alnum = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    name.split('/').all(|part| {
        let ends = part.as_bytes().first().zip(part.as_bytes().last());
        ends.is_some_and(|(a, b)| alnum(*a) && alnum(*b))
            && part
                .split(|c: char| alnum(u8::try_from(c).unwrap_or(b' ')))
                .all(|joint| {
                    matches!(joint, "" | "." | "_" | "__") || joint.bytes().all(|b| b == b'-')
                })
    })
}

/// Whether `tag` is a tag, as the same specification has it.
fn tag_ok(tag: &str) -> bool {
    (1..=128).contains(&tag.len())
        && !tag.starts_with(['.', '-'])
        && tag
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

/// The status `status` as a failure: a registry says 404 for what it
/// doesn't have, and 401 or 403 when it wants someone else to ask.
pub(crate) fn failure(status: StatusCode) -> Failure {
    match status {
        StatusCode::NOT_FOUND => Failure::Missing(format!("HTTP {status}")),
        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => Failure::Refused(format!(
            "HTTP {status}: the registry wants credentials that allow this"
        )),
        status if may_pass(status) => Failure::Broken(format!("HTTP {status}")),
        status => Failure::Refused(format!("HTTP {status}")),
    }
}

impl Registry {
    /// The repository at `url`, `oci://HOST/NAME/`, which has no user,
    /// password, `?` or `#` part, or what is wrong with it. Its token
    /// service may take `time` to answer.
    pub(crate) fn new(
        url: &Url,
        access: Access,
        credentials: Option<Credentials>,
        time: Duration,
    ) -> Result<Self, String> {
        let host = url.host_str().unwrap_or_default();
        let name = url.path().trim_start_matches('/').trim_end_matches('/');
        if host.is_empty() || !name_ok(name) {
            return Err(
                "a registry's URL is oci://HOST/NAME, where NAME has lowercase letters, digits and single . _ or - between them"
                    .to_owned(),
            );
        }
        if host.len() + 1 + name.len() > MAX_REFERENCE {
            return Err(format!(
                "its host and name are over {MAX_REFERENCE} characters"
            ));
        }
        if credentials.as_ref().is_some_and(|c| c.user.contains(':')) {
            return Err("a registry's user name can't have a :".to_owned());
        }
        // What everyone calls docker.io answers under another name.
        let host = if host == "docker.io" {
            "registry-1.docker.io"
        } else {
            host
        };
        let port = url.port().map(|p| format!(":{p}")).unwrap_or_default();
        let api = format!("https://{host}{port}/v2/{name}/")
            .parse()
            .map_err(|e| format!("its host: {e}"))?;
        Ok(Self {
            api,
            name: name.to_owned(),
            access,
            credentials,
            time,
            proof: Mutex::new(None),
            cache: StdMutex::default(),
        })
    }

    /// The URL of `path`, below the repository's.
    pub(crate) fn url(&self, path: &str) -> Result<Url, Failure> {
        // A digest has a `:`, which must not read as a scheme's.
        format!("{}{path}", self.api)
            .parse()
            .map_err(|e: url::ParseError| Failure::Refused(e.to_string()))
    }

    /// The URL of the image tagged `tag`.
    pub(crate) fn tag_url(&self, tag: &str) -> Result<Url, Failure> {
        if !tag_ok(tag) {
            return Err(Failure::Refused(format!("{tag:?} isn't a tag")));
        }
        self.url(&format!("manifests/{tag}"))
    }

    /// Sends the request `with` completes and returns the answer, whatever
    /// its status but 401: then the registry is told who asks, if it can
    /// be, and the request is sent again, once.
    ///
    /// A `url` elsewhere than at the registry is asked without proof.
    pub(crate) async fn send(
        &self,
        client: &Client,
        method: Method,
        url: &Url,
        with: &(dyn Fn(RequestBuilder) -> RequestBuilder + Sync),
    ) -> Result<Response, Failure> {
        let ours = url.origin() == self.api.origin();
        let mut again = false;
        loop {
            let proof = if ours {
                self.proof.lock().await.clone()
            } else {
                None
            };
            let request = with(client.request(method.clone(), url.clone()));
            let request = match (proof.as_deref(), &self.credentials) {
                (Some(Proof::Token(token)), _) => request.bearer_auth(token.as_str()),
                (Some(Proof::Basic), Some(c)) => {
                    request.basic_auth(&c.user, Some(c.password.as_str()))
                }
                _ => request,
            };
            let response = request
                .send()
                .await
                .map_err(|e| Failure::Broken(reason(&e)))?;
            if response.status() != StatusCode::UNAUTHORIZED || !ours || again {
                return Ok(response);
            }
            self.prove(client, &response, proof.as_ref()).await?;
            again = true;
        }
    }

    /// Gets what the registry asks for in `response`, its answer to a
    /// request that had `used`, unless another request did meanwhile.
    async fn prove(
        &self,
        client: &Client,
        response: &Response,
        used: Option<&Arc<Proof>>,
    ) -> Result<(), Failure> {
        let mut proof = self.proof.lock().await;
        let same = match (proof.as_ref(), used) {
            (Some(now), Some(used)) => Arc::ptr_eq(now, used),
            (None, None) => true,
            _ => false,
        };
        if !same {
            return Ok(());
        }
        let challenges: Vec<Challenge> = response
            .headers()
            .get_all(WWW_AUTHENTICATE)
            .iter()
            .filter_map(|v| Challenge::parse_all(v.to_str().ok()?))
            .flatten()
            .collect();
        let of = |scheme: &str| challenges.iter().find(|c| c.scheme == scheme);
        *proof = Some(Arc::new(if let Some(bearer) = of("bearer") {
            Proof::Token(self.token(client, bearer).await?)
        } else if of("basic").is_some() && self.credentials.is_some() && used.is_none() {
            Proof::Basic
        } else {
            return Err(failure(StatusCode::UNAUTHORIZED));
        }));
        Ok(())
    }

    /// Asks the token service `challenge` names for a token for this
    /// repository: for the access this needs, not what the registry says.
    async fn token(
        &self,
        client: &Client,
        challenge: &Challenge,
    ) -> Result<Zeroizing<String>, Failure> {
        let refused = |why: &str| Failure::Refused(format!("its token service {why}"));
        let mut realm: Url = challenge
            .parameter("realm")
            .and_then(|r| r.parse().ok())
            .filter(|r: &Url| {
                r.scheme() == "https" && r.username().is_empty() && r.password().is_none()
            })
            .ok_or_else(|| refused("isn't at an https:// URL"))?;
        let actions = match self.access {
            Access::Pull => "pull",
            Access::Push => "pull,push",
        };
        {
            let mut query = realm.query_pairs_mut();
            if let Some(service) = challenge.parameter("service") {
                query.append_pair("service", service);
            }
            query.append_pair("scope", &format!("repository:{}:{actions}", self.name));
        }
        let mut request = client.get(realm).timeout(self.time);
        if let Some(c) = &self.credentials {
            request = request.basic_auth(&c.user, Some(c.password.as_str()));
        }
        let response = request
            .send()
            .await
            .map_err(|e| Failure::Broken(format!("its token service: {}", reason(&e))))?;
        match response.status() {
            StatusCode::OK => {}
            status if may_pass(status) => {
                return Err(Failure::Broken(format!("its token service: HTTP {status}")));
            }
            status => return Err(refused(&format!("refuses to give a token: HTTP {status}"))),
        }
        let mut part = Part::default();
        receive(response, &mut part, None, MAX_TOKEN_ANSWER).await?;
        let answer = Zeroizing::new(part.bytes);
        let token =
            match serde_json::from_slice(&answer) {
                Ok(serde_json::Value::Object(mut o)) => ["token", "access_token"]
                    .into_iter()
                    .find_map(|name| match o.remove(name) {
                        Some(serde_json::Value::String(token)) => Some(Zeroizing::new(token)),
                        _ => None,
                    }),
                _ => None,
            };
        // Anything else can't be in a header.
        token
            .filter(|t| !t.is_empty() && t.bytes().all(|b| b.is_ascii_graphic()))
            .ok_or_else(|| refused("gave no token"))
    }

    /// Gets `url`, which is the registry's, asking for what `part`
    /// lacks of it, and takes the answer. A blob may be elsewhere, where
    /// the registry says; anything else is only at the registry.
    async fn get(
        &self,
        client: &Client,
        url: Url,
        asked: Asked,
        part: &mut Part,
        max: u64,
        time: Duration,
    ) -> Result<(), Failure> {
        let window = match asked {
            Asked::Manifest => None,
            Asked::Blob(window) => window,
        };
        let range = range(part, window);
        let with = |request: RequestBuilder| {
            let request = request
                .header(ACCEPT, media::OCI_MANIFEST)
                .header(ACCEPT_ENCODING, "identity")
                .timeout(time);
            match &range {
                Some(range) => request.header(RANGE, range),
                None => request,
            }
        };
        let mut response = self.send(client, Method::GET, &url, &with).await?;
        let mut followed = 0;
        while response.status().is_redirection() {
            if matches!(asked, Asked::Manifest) {
                return Err(Failure::Refused(format!(
                    "HTTP {}: redirects are followed only for blobs",
                    response.status()
                )));
            }
            if followed == MAX_REDIRECTS {
                return Err(Failure::Refused(format!(
                    "it redirects more than {MAX_REDIRECTS} times"
                )));
            }
            followed += 1;
            let to = location(&response)
                .filter(|to| to.scheme() == "https")
                .ok_or_else(|| {
                    Failure::Refused("it redirects elsewhere than to an https:// URL".to_owned())
                })?;
            // Without proof of who asks, even back to the registry.
            response = with(client.get(to))
                .send()
                .await
                .map_err(|e| Failure::Broken(reason(&e)))?;
        }
        match response.status() {
            StatusCode::OK | StatusCode::PARTIAL_CONTENT | StatusCode::RANGE_NOT_SATISFIABLE => {
                receive(response, part, window, max).await
            }
            // Where a redirect leads is only good for a while.
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN if followed > 0 => Err(
                Failure::Broken(format!("HTTP {} after a redirect", response.status())),
            ),
            status => Err(failure(status)),
        }
    }

    /// The bytes of the image manifest tagged `tag`.
    pub(crate) async fn manifest(
        &self,
        client: &Client,
        tag: &str,
        time: Duration,
    ) -> Result<Vec<u8>, Failure> {
        let mut part = Part::default();
        let url = self.tag_url(tag)?;
        self.get(
            client,
            url,
            Asked::Manifest,
            &mut part,
            MAX_IMAGE_MANIFEST_SIZE,
            time,
        )
        .await?;
        Ok(part.bytes)
    }

    /// The whole blob `id`, of at most `max` bytes.
    async fn blob(
        &self,
        client: &Client,
        id: &BlobId,
        max: u64,
        time: Duration,
    ) -> Result<Vec<u8>, Failure> {
        let mut part = Part::default();
        self.get(
            client,
            self.url(&blob(id))?,
            Asked::Blob(None),
            &mut part,
            max,
            time,
        )
        .await?;
        if BlobId::of(&part.bytes) != *id {
            return Err(Failure::Refused("a blob isn't what its name says".into()));
        }
        Ok(part.bytes)
    }

    /// The file of the repository tagged `tag`, of at most `max` bytes, or
    /// a snapshot's index file.
    pub(crate) async fn named(
        &self,
        client: &Client,
        tag: &str,
        max: u64,
        time: Duration,
    ) -> Result<Vec<u8>, Failure> {
        let image = image(&self.manifest(client, tag, time).await?)?;
        match self.blob(client, image.main(), max, time).await {
            // Only a tag that isn't there says that the file isn't.
            Err(Failure::Missing(why)) => Err(Failure::Refused(format!(
                "it has the image but not its blob: {why}"
            ))),
            other => other,
        }
    }

    fn cache(&self) -> MutexGuard<'_, Cache> {
        // Nothing panics while it holds this.
        self.cache.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// What is kept for `key`, fetched with `fetch` if nothing is: once,
    /// however many ask at the same time.
    async fn kept(
        &self,
        key: &str,
        fetch: impl Future<Output = Result<(Kept, usize), Failure>>,
    ) -> Result<Arc<Kept>, Failure> {
        let slot = self.cache().slot(key);
        let (kept, _) = slot
            .get_or_try_init(|| async {
                let (kept, size) = fetch.await?;
                self.cache().add(size);
                Ok((Arc::new(kept), size))
            })
            .await?;
        Ok(Arc::clone(kept))
    }

    /// Where `place` is: a blob, and where in it.
    async fn locate(
        &self,
        client: &Client,
        place: &Place,
        time: Duration,
    ) -> Result<(BlobId, Option<Window>), Failure> {
        let missing = || Failure::Missing(format!("the image {} doesn't list it", place.tag));
        let fetch = async {
            let bytes = self.manifest(client, &place.tag, time).await?;
            Ok((Kept::Image(image(&bytes)?), bytes.len()))
        };
        let kept = self.kept(&place.tag, fetch).await?;
        let Kept::Image(image) = &*kept else {
            return Err(missing());
        };
        let digest = match &place.item {
            Item::Blob(digest) => {
                let id = image.find(digest).ok_or_else(missing)?;
                return Ok((*id, None));
            }
            Item::Chunk(digest) => digest,
        };
        for (table, pack) in image.packs() {
            let fetch = async {
                let bytes = self
                    .blob(client, &table, MAX_PACK_TABLE_SIZE as u64, time)
                    .await?;
                let read = PackTable::from_canonical_bytes(&bytes, pack.size)
                    .map_err(|e| Failure::Refused(format!("a pack table: {e}")))?;
                Ok((Kept::Table(read), bytes.len()))
            };
            // A tag has no `/`, so no tag is a table's key. Two packs may
            // have the same table, but then they have the same size.
            let key = format!("{}/{}", table.sha256, pack.size);
            let kept = self.kept(&key, fetch).await?;
            let Kept::Table(table) = &*kept else {
                return Err(missing());
            };
            if let Some(at) = table.find(digest) {
                let window = Window {
                    offset: at.offset,
                    length: at.length,
                };
                return Ok((pack, Some(window)));
            }
        }
        Err(missing())
    }

    /// Fetches what `part` lacks of the file at `place`, of at most `max`
    /// bytes. Each request may take `time`.
    pub(crate) async fn transfer(
        &self,
        client: &Client,
        place: &Place,
        part: &mut Part,
        max: u64,
        time: Duration,
    ) -> Result<(), Failure> {
        let (id, window) = self.locate(client, place, time).await?;
        self.get(
            client,
            self.url(&blob(&id))?,
            Asked::Blob(window),
            part,
            max,
            time,
        )
        .await
    }
}

/// The path of the blob `id` below a repository's URL.
pub(crate) fn blob(id: &BlobId) -> String {
    format!("blobs/{}", id.sha256)
}

/// Where the answer `response` says to go next.
pub(crate) fn location(response: &Response) -> Option<Url> {
    let to = response.headers().get(LOCATION)?.to_str().ok()?;
    response.url().join(to).ok()
}

fn image(bytes: &[u8]) -> Result<Image, Failure> {
    Image::from_bytes(bytes).map_err(|e| Failure::Refused(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn registry(url: &str) -> Result<Registry, String> {
        Registry::new(&url.parse().unwrap(), Access::Pull, None, Duration::MAX)
    }

    #[test]
    fn a_registrys_url_names_a_host_and_a_repository() {
        for (url, api) in [
            ("oci://ghcr.io/acme/repo", "https://ghcr.io/v2/acme/repo/"),
            ("oci://GHCR.io/acme/repo/", "https://ghcr.io/v2/acme/repo/"),
            ("oci://localhost:5000/r", "https://localhost:5000/v2/r/"),
            ("oci://[::1]:5000/r", "https://[::1]:5000/v2/r/"),
            (
                "oci://docker.io/acme/repo",
                "https://registry-1.docker.io/v2/acme/repo/",
            ),
            ("oci://a/b.c_d__e---f/0", "https://a/v2/b.c_d__e---f/0/"),
        ] {
            assert_eq!(registry(url).unwrap().api.as_str(), api, "{url}");
        }
        for url in [
            "oci://ghcr.io",
            "oci://ghcr.io/",
            "oci:///acme",
            "oci:acme",
            "oci://a/Acme",
            "oci://a/b//c",
            "oci://a/.b",
            "oci://a/b-",
            "oci://a/b..c",
            "oci://a/b._c",
            "oci://a/b___c",
            "oci://a/b c",
            "oci://a/b%20c",
            "oci://a/é",
        ] {
            let why = registry(url).unwrap_err();
            assert!(why.contains("oci://HOST/NAME"), "{url}: {why}");
        }
        let long = format!("oci://a/{}", "b".repeat(MAX_REFERENCE - 2));
        assert!(registry(&long).is_ok());
        assert!(registry(&format!("{long}b")).unwrap_err().contains("255"));
        assert!(registry("oci://a%20b/c").unwrap_err().contains("its host"));
    }

    #[test]
    fn a_user_name_cant_have_a_colon() {
        let with = |user: &str| {
            let credentials = Credentials {
                user: user.to_owned(),
                password: Zeroizing::new("secret".to_owned()),
            };
            assert_eq!(format!("{credentials:?}"), "Credentials(..)");
            Registry::new(
                &"oci://a/b".parse().unwrap(),
                Access::Push,
                Some(credentials),
                Duration::MAX,
            )
        };
        assert!(with("a:b").unwrap_err().contains("can't have a :"));
        let shown = format!("{:?}", with("someone").unwrap());
        assert!(shown.contains("https://a/v2/b/"), "{shown}");
        assert!(!shown.contains("secret") && !shown.contains("someone"));
    }

    #[test]
    fn tags_are_what_the_specification_allows() {
        let max = "x".repeat(128);
        for tag in ["timestamp.json", "_a", "A-b_c.d", "0", &max] {
            assert!(tag_ok(tag), "{tag}");
        }
        let over = "x".repeat(129);
        for tag in ["", ".a", "-a", "a/b", "a:b", "a b", "é", &over] {
            assert!(!tag_ok(tag), "{tag}");
        }
    }

    #[test]
    fn the_cache_keeps_two_generations() {
        let mut cache = Cache::default();
        let table = || Arc::new(Kept::Table(PackTable::of_frames(1, []).unwrap()));
        let fill = |cache: &mut Cache, key: &str, size: usize| {
            cache.slot(key).set((table(), size)).unwrap();
            cache.add(size);
        };
        let held = |cache: &mut Cache, key: &str| cache.slot(key).get().is_some();
        fill(&mut cache, "a", MAX_KEPT);
        assert!(cache.newer.contains_key("a"), "at the limit, not over it");
        fill(&mut cache, "b", 1);
        assert!(cache.newer.is_empty(), "a new generation");
        // One that is used again moves to the newer, and counts there.
        assert!(held(&mut cache, "b"));
        assert_eq!((cache.size, cache.older.len()), (1, 1));
        fill(&mut cache, "c", MAX_KEPT);
        assert!(held(&mut cache, "b") && held(&mut cache, "c"));
        assert!(!held(&mut cache, "a"));
    }
}
