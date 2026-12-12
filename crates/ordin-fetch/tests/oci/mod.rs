// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! ORD-321: a repository read from and written to OCI registries, over
//! real TLS, some of which misbehave.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use crate::fake::Fake;
use crate::server::{Ca, Reply, Request, Server};
use ordin_archive::{BlobId, EMPTY_CONFIG, Image, PackTable, Part};
use ordin_core::Digest;
use ordin_fetch::{
    Content, Credentials, Error, Item, Options, Pieces, Place, Remote, Target, Want,
};
use ordin_tuf::Fetch;
use url::Url;
use zeroize::Zeroizing;

fn run<T>(test: impl Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(test)
}

/// Options that fail quickly and trust only `ca`.
fn options(ca: &Ca) -> Options {
    Options {
        pause: Duration::from_millis(1),
        stall: Duration::from_secs(20),
        roots: Some(vec![ca.der()]),
        ..Options::default()
    }
}

fn remote(ca: &Ca, urls: &[&str]) -> Remote {
    let urls: Vec<Url> = urls.iter().map(|u| u.parse().unwrap()).collect();
    Remote::new(&urls, options(ca)).unwrap()
}

fn target(ca: &Ca, fake: &Fake, credentials: Option<Credentials>) -> Target {
    Target::new(&fake.url().parse().unwrap(), credentials, options(ca)).unwrap()
}

fn someone() -> Option<Credentials> {
    Some(Credentials {
        user: "someone".to_owned(),
        password: Zeroizing::new("secret".to_owned()),
    })
}

/// `someone` and `secret`, as Basic has them.
const BASIC: &str = "Basic c29tZW9uZTpzZWNyZXQ=";

fn sha256(bytes: &[u8]) -> String {
    BlobId::of(bytes).sha256.to_string()[7..].to_owned()
}

fn registry(ca: &Ca, odd: impl Fn(&Request) -> Option<Reply> + Send + Sync + 'static) -> Fake {
    Fake::start(ca, sha256, odd)
}

/// `n` bytes, different for each `of`.
fn noise(of: u8, n: usize) -> Vec<u8> {
    let mut bytes = vec![0; n];
    blake3::Hasher::new()
        .update(&[of])
        .finalize_xof()
        .fill(&mut bytes);
    bytes
}

/// What stands for the frame of each chunk of the package in
/// [`stocked`]. Its chunk's digest is the frame's own here: whoever
/// asks for a file says how it is checked.
fn chunk(n: u8) -> Vec<u8> {
    noise(n, 10_000 + usize::from(n))
}

const MANIFEST: &[u8] = b"the manifest";

/// The package that the chunks 0 to 5 are in, in two packs.
fn package() -> (Image, Vec<Vec<u8>>) {
    let facet = |name: &str| name.parse::<ordin_core::Facet>().unwrap();
    let pack = |range: std::ops::Range<u8>| {
        let table = PackTable::of_frames(
            19,
            range
                .clone()
                .map(|n| (Digest::blake3(&chunk(n)), chunk(n).len() as u64)),
        );
        (
            table.unwrap().to_canonical_bytes(),
            range.flat_map(chunk).collect::<Vec<u8>>(),
        )
    };
    let (doc_table, doc) = pack(0..2);
    let (runtime_table, runtime) = pack(2..6);
    let parts = vec![
        (Part::Manifest, MANIFEST.to_vec()),
        (Part::Tree(facet("doc")), b"doc tree".to_vec()),
        (Part::Tree(facet("runtime")), b"runtime tree".to_vec()),
        (Part::ChunkIndex, b"index".to_vec()),
        (Part::PackTable(facet("doc")), doc_table),
        (Part::PackTable(facet("runtime")), runtime_table),
        (Part::ChunkPack(facet("doc")), doc),
        (Part::ChunkPack(facet("runtime")), runtime),
    ];
    let image = parts
        .iter()
        .map(|(part, bytes)| (part.clone(), BlobId::of(bytes)))
        .collect();
    let blobs = parts.into_iter().map(|(_, bytes)| bytes).collect();
    (Image::package(image).unwrap(), blobs)
}

fn keep(fake: &Fake, tag: &str, image: &Image, blobs: &[Vec<u8>]) {
    let mut store = fake.store.lock().unwrap();
    for blob in blobs {
        store
            .blobs
            .insert(BlobId::of(blob).sha256.to_string(), blob.clone());
    }
    store.tags.insert(tag.to_owned(), image.to_bytes());
}

/// A registry with the package tagged `package`, and the file `a file`
/// tagged `timestamp.json`.
fn stocked(ca: &Ca, odd: impl Fn(&Request) -> Option<Reply> + Send + Sync + 'static) -> Fake {
    let fake = registry(ca, odd);
    let (image, blobs) = package();
    keep(&fake, "package", &image, &blobs);
    let file = b"a file".to_vec();
    keep(
        &fake,
        "timestamp.json",
        &Image::file(BlobId::of(&file)),
        &[file],
    );
    fake
}

/// A wish for `bytes`, which are `item` in the image tagged `tag`.
fn want(tag: &str, item: fn(Digest) -> Item, bytes: &[u8]) -> Want {
    let digest = Digest::blake3(bytes);
    Want {
        path: "objects/x".to_owned(),
        place: Place {
            tag: tag.to_owned(),
            item: item(digest),
        },
        max: bytes.len() as u64,
        check: Arc::new(move |got| {
            if Digest::blake3(got) == digest {
                Ok(())
            } else {
                Err("its digest is wrong".to_owned())
            }
        }),
    }
}

fn want_chunk(n: u8) -> Want {
    want("package", Item::Chunk, &chunk(n))
}

fn why(error: Error) -> String {
    match error {
        Error::Failed { tried, .. } => {
            let whys: Vec<String> = tried.into_iter().map(|(_, why)| why).collect();
            whys.join("; ")
        }
        other => panic!("{other}"),
    }
}

fn header(name: &str, value: &str) -> Vec<(String, String)> {
    vec![(name.to_owned(), value.to_owned())]
}

fn redirect(status: u16, to: &str) -> Reply {
    Reply {
        status,
        headers: header("Location", to),
        ..Reply::default()
    }
}

fn unauthorized(challenge: &str) -> Reply {
    Reply {
        status: 401,
        headers: header("WWW-Authenticate", challenge),
        ..Reply::default()
    }
}

fn text(body: &str) -> Reply {
    Reply {
        status: 200,
        body: body.as_bytes().to_vec(),
        ..Reply::default()
    }
}

/// Whether `request` is for the larger pack.
fn for_pack(request: &Request) -> bool {
    let (_, blobs) = package();
    request.path.ends_with(&sha256(&blobs[7]))
}

#[test]
fn a_blob_and_a_chunk_are_found_through_their_image() {
    run(async {
        let ca = Ca::new();
        let fake = stocked(&ca, |_| None);
        let remote = remote(&ca, &[&fake.url()]);
        let got = remote.file(&want("package", Item::Blob, MANIFEST)).await;
        assert_eq!(got.unwrap(), MANIFEST);
        for n in [0, 1, 2, 5] {
            assert_eq!(remote.file(&want_chunk(n)).await.unwrap(), chunk(n), "{n}");
        }
        let packs: Vec<_> = fake
            .server
            .requests()
            .into_iter()
            .filter(for_pack)
            .map(|r| (r.from, r.to))
            .collect();
        let at = |n: u8| (2..n).map(|n| chunk(n).len()).sum::<usize>();
        assert_eq!(
            packs,
            [(Some(0), Some(at(3) - 1)), (Some(at(5)), Some(at(6) - 1))]
        );
        // The image and each table were fetched once.
        let asked = fake.asked();
        let times = |path: &str| asked.iter().filter(|(_, p)| p == path).count();
        assert_eq!(times("manifests/package"), 1);
        assert_eq!(asked.len(), 1 + 1 + 2 + 4);
    });
}

#[test]
fn many_chunks_at_once_need_their_table_once() {
    run(async {
        let ca = Ca::new();
        let fake = stocked(&ca, |_| None);
        let remote = remote(&ca, &[&fake.url()]);
        let mut got = vec![Vec::new(); 6];
        remote
            .files::<Error>((0..6).map(want_chunk).collect(), |n, bytes| {
                got[n] = bytes;
                Ok(())
            })
            .await
            .unwrap();
        assert_eq!(got, (0..6).map(chunk).collect::<Vec<_>>());
        assert_eq!(fake.asked().len(), 1 + 2 + 6);
    });
}

#[test]
fn metadata_is_found_by_its_name() {
    run(async {
        let ca = Ca::new();
        let fake = stocked(&ca, |_| None);
        let remote = remote(&ca, &[&fake.url()]);
        let base = remote.mirrors().pop().unwrap();
        assert_eq!(base.as_str(), format!("{}/", fake.url()));
        let metadata = remote.metadata(&base);
        let at = |path: &str| base.join(path).unwrap();
        let got = metadata.fetch(&at("metadata/timestamp.json")).await;
        assert_eq!(got.unwrap().unwrap(), b"a file");
        let got = metadata.fetch(&at("metadata/2.root.json")).await;
        assert_eq!(got, Ok(None));
        // An image without its blob isn't a file that isn't there.
        fake.store.lock().unwrap().blobs.clear();
        let got = metadata.fetch(&at("metadata/timestamp.json")).await;
        assert!(got.unwrap_err().contains("has the image but not its blob"));
        let got = metadata.fetch(&at("metadata/-x")).await;
        assert!(got.unwrap_err().contains("isn't a tag"));
    });
}

#[test]
fn what_the_image_says_isnt_trusted() {
    run(async {
        let ca = Ca::new();
        // Not an image Ordin writes.
        let fake = stocked(&ca, |r| r.path.ends_with("package").then(|| text("{}")));
        let got = remote(&ca, &[&fake.url()]).file(&want_chunk(0)).await;
        assert!(why(got.unwrap_err()).contains("artifactType"));
        // A table, or a frame, that is something else.
        let (_, blobs) = package();
        for (n, says) in [
            (4, "a blob isn't what its name says"),
            (7, "digest is wrong"),
        ] {
            let odd = sha256(&blobs[n]);
            let other = noise(9, blobs[n].len());
            let fake = stocked(&ca, move |r| {
                r.path.ends_with(&odd).then(|| Reply::file(&other, r))
            });
            let got = remote(&ca, &[&fake.url()]).file(&want_chunk(3)).await;
            let why = why(got.unwrap_err());
            assert!(why.contains(says), "{why}");
        }
        // An image that names a blob as what it isn't.
        let fake = stocked(&ca, |_| None);
        let mut wrong = BlobId::of(b"a file");
        wrong.blake3 = Digest::blake3(b"wanted");
        keep(&fake, "wrong", &Image::file(wrong), &[]);
        let got = remote(&ca, &[&fake.url()])
            .file(&want("wrong", Item::Blob, b"wanted"))
            .await;
        assert!(why(got.unwrap_err()).contains("its digest is wrong"));
        // A table that isn't one.
        let (mut parts, facet) = (Vec::new(), "doc".parse::<ordin_core::Facet>().unwrap());
        for (part, bytes) in [
            (Part::Manifest, "m"),
            (Part::Tree(facet.clone()), "t"),
            (Part::ChunkIndex, "i"),
            (Part::PackTable(facet.clone()), "not a table"),
            (Part::ChunkPack(facet), "p"),
        ] {
            parts.push((part, BlobId::of(bytes.as_bytes())));
        }
        let image = Image::package(parts).unwrap();
        keep(&fake, "package", &image, &[b"not a table".to_vec()]);
        let got = remote(&ca, &[&fake.url()]).file(&want_chunk(0)).await;
        assert!(why(got.unwrap_err()).contains("a pack table"));
    });
}

#[test]
fn what_an_image_doesnt_list_is_missing() {
    run(async {
        let ca = Ca::new();
        let (behind, other) = (stocked(&ca, |_| None), stocked(&ca, |_| None));
        let extra = b"extra".to_vec();
        keep(
            &other,
            "package",
            &Image::file(BlobId::of(&extra)),
            &[extra],
        );
        let remote = remote(&ca, &[&behind.url(), &other.url()]);
        let wanted = want("package", Item::Blob, b"extra");
        assert_eq!(remote.file(&wanted).await.unwrap(), b"extra");
        // The first is only behind, so it is still asked first.
        assert!(remote.mirrors()[0].as_str().starts_with(&behind.url()));
        let got = remote.file(&want("package", Item::Chunk, b"none")).await;
        let why = why(got.unwrap_err());
        assert_eq!(why.matches("the image package doesn't list it").count(), 2);
    });
}

#[test]
fn a_registry_and_a_web_server_stand_in_for_each_other() {
    run(async {
        let ca = Ca::new();
        let fake = stocked(&ca, |r| for_pack(r).then(|| Reply::status(404)));
        let web = Server::start(&ca, |r| match r.path.as_str() {
            "objects/x" => Reply::file(&chunk(3), r),
            _ => Reply::status(404),
        });
        let remote = remote(&ca, &[&fake.url(), &web.url()]);
        assert_eq!(remote.file(&want_chunk(3)).await.unwrap(), chunk(3));
        let manifest = want("package", Item::Blob, b"index");
        web.requests();
        assert_eq!(remote.file(&manifest).await.unwrap(), b"index");
        assert_eq!(web.requests().len(), 1, "only for the chunk");
    });
}

#[test]
fn a_registry_is_timed_as_a_mirror() {
    run(async {
        let ca = Ca::new();
        let slow = stocked(&ca, |r| {
            std::thread::sleep(Duration::from_millis(300));
            (r.path == "never").then(Reply::default)
        });
        let (fast, none) = (stocked(&ca, |_| None), registry(&ca, |_| None));
        let remote = remote(&ca, &[&none.url(), &slow.url(), &fast.url()]);
        remote.rank().await;
        let order: Vec<String> = remote.mirrors().iter().map(Url::to_string).collect();
        let slash = |fake: &Fake| format!("{}/", fake.url());
        assert_eq!(order, [slash(&fast), slash(&slow), slash(&none)]);
    });
}

#[test]
fn a_chunk_that_stops_is_continued_in_its_pack() {
    run(async {
        let ca = Ca::new();
        let fake = stocked(&ca, |r| {
            let (_, blobs) = package();
            (for_pack(r) && r.before == 0).then(|| Reply {
                cut: Some(4_000),
                ..Reply::file(&blobs[7], r)
            })
        });
        let got = remote(&ca, &[&fake.url()]).file(&want_chunk(3)).await;
        assert_eq!(got.unwrap(), chunk(3));
        let (start, end) = (chunk(2).len(), chunk(2).len() + chunk(3).len() - 1);
        let froms: Vec<_> = fake
            .server
            .requests()
            .into_iter()
            .filter(for_pack)
            .map(|r| (r.from, r.to))
            .collect();
        assert_eq!(
            froms,
            [(Some(start), Some(end)), (Some(start + 4_000), Some(end))]
        );
    });
}

#[test]
fn a_registry_that_ignores_ranges_is_read_up_to_the_chunk() {
    run(async {
        let ca = Ca::new();
        let fake = stocked(&ca, |r| {
            let (_, blobs) = package();
            for_pack(r).then(|| Reply {
                status: 200,
                body: blobs[7].clone(),
                ..Reply::default()
            })
        });
        let remote = remote(&ca, &[&fake.url()]);
        for n in 2..6 {
            assert_eq!(remote.file(&want_chunk(n)).await.unwrap(), chunk(n), "{n}");
        }
    });
}

#[test]
fn nothing_after_the_chunk_is_waited_for() {
    run(async {
        let ca = Ca::new();
        // It sends the whole pack, and stops for good after the chunk.
        let fake = stocked(&ca, |r| {
            let (_, blobs) = package();
            for_pack(r).then(|| Reply {
                status: 200,
                body: blobs[7].clone(),
                cut: Some(chunk(2).len() + chunk(3).len()),
                stall: true,
                ..Reply::default()
            })
        });
        let options = Options {
            stall: Duration::from_millis(500),
            attempts: 1,
            ..options(&ca)
        };
        let remote = Remote::new(&[fake.url().parse().unwrap()], options).unwrap();
        // The limit may be far over the chunk's length.
        let wanted = Want {
            max: 1 << 20,
            ..want_chunk(3)
        };
        assert_eq!(remote.file(&wanted).await.unwrap(), chunk(3));
    });
}

#[test]
fn a_registry_that_ignores_ranges_is_read_up_to_64_mib_to_reach_a_chunk() {
    const MIB: usize = 1 << 20;
    run(async {
        let ca = Ca::new();
        // Four frames, only claimed, then one that starts at exactly 64
        // MiB, and one a byte further on than that.
        let last = [chunk(0), chunk(1)];
        let before = (10..14).map(|n| (Digest::blake3(&[n]), 16 * MIB as u64));
        let listed = last.iter().map(|c| (Digest::blake3(c), c.len() as u64));
        let table = PackTable::of_frames(19, before.chain(listed)).unwrap();
        let table = table.to_canonical_bytes();
        let pack: Vec<u8> = [vec![0; 64 * MIB], last.concat()].concat();
        // Its digest isn't checked when a part of it is fetched.
        let pack_id = BlobId {
            size: pack.len() as u64,
            ..BlobId::of(b"the pack")
        };
        let facet: ordin_core::Facet = "runtime".parse().unwrap();
        let image = Image::package(vec![
            (Part::Manifest, BlobId::of(MANIFEST)),
            (Part::Tree(facet.clone()), BlobId::of(b"tree")),
            (Part::ChunkIndex, BlobId::of(b"index")),
            (Part::PackTable(facet.clone()), BlobId::of(&table)),
            (Part::ChunkPack(facet), pack_id),
        ]);
        let fake = registry(&ca, move |r| {
            r.path.ends_with(&sha256(b"the pack")).then(|| Reply {
                status: 200,
                body: pack.clone(),
                ..Reply::default()
            })
        });
        keep(&fake, "package", &image.unwrap(), &[table]);
        let remote = remote(&ca, &[&fake.url()]);
        assert_eq!(remote.file(&want_chunk(0)).await.unwrap(), chunk(0));
        let refused = why(remote.file(&want_chunk(1)).await.unwrap_err());
        assert!(refused.contains("the whole is too large"), "{refused}");
    });
}

#[test]
fn a_chunk_started_again_is_one_mirrors_own() {
    run(async {
        let ca = Ca::new();
        // One stops halfway. The other first says the pack is too short to
        // go on from there, and then gives a whole chunk that is wrong.
        let stops = stocked(&ca, |r| {
            let (_, blobs) = package();
            for_pack(r).then(|| match r.before {
                0 => Reply {
                    cut: Some(4_000),
                    ..Reply::file(&blobs[7], r)
                },
                _ => Reply::status(403),
            })
        });
        let wrong = stocked(&ca, |r| {
            let (_, blobs) = package();
            for_pack(r).then(|| match r.before {
                0 => Reply::status(416),
                _ => Reply::file(&vec![7; blobs[7].len()], r),
            })
        });
        let remote = remote(&ca, &[&stops.url(), &wrong.url()]);
        let refused = why(remote.file(&want_chunk(3)).await.unwrap_err());
        assert!(refused.contains("its digest is wrong"), "{refused}");
        // Nothing of it came from the other, so it isn't asked again.
        let asked: Vec<_> = wrong.server.requests();
        let asked: Vec<_> = asked.iter().filter(|r| for_pack(r)).collect();
        let start = chunk(2).len();
        let froms: Vec<_> = asked.iter().map(|r| r.from).collect();
        assert_eq!(froms, [Some(start + 4_000), Some(start)]);
    });
}

#[test]
fn a_wrong_range_is_refused() {
    run(async {
        let ca = Ca::new();
        let start = chunk(2).len();
        let len = chunk(3).len();
        // It starts early, or ends late.
        for (first, last) in [(start - 1, start + len - 1), (start, start + len)] {
            let fake = stocked(&ca, move |r| {
                for_pack(r).then(|| Reply {
                    status: 206,
                    headers: header("Content-Range", &format!("bytes {first}-{last}/*")),
                    body: chunk(3),
                    ..Reply::default()
                })
            });
            let got = remote(&ca, &[&fake.url()]).file(&want_chunk(3)).await;
            let why = why(got.unwrap_err());
            assert!(why.contains("another range"), "{first}-{last}: {why}");
        }
        // It has less of the pack than its table says.
        let fake = stocked(&ca, |r| for_pack(r).then(|| Reply::status(416)));
        let got = remote(&ca, &[&fake.url()]).file(&want_chunk(3)).await;
        assert!(why(got.unwrap_err()).contains("shorter than expected"));
        assert_eq!(
            fake.server
                .requests()
                .iter()
                .filter(|r| for_pack(r))
                .count(),
            1
        );
    });
}

#[test]
fn a_frame_over_the_limit_is_refused_before_it_is_read() {
    run(async {
        let ca = Ca::new();
        let fake = stocked(&ca, |_| None);
        let remote = remote(&ca, &[&fake.url()]);
        let small = Want {
            max: chunk(3).len() as u64 - 1,
            ..want_chunk(3)
        };
        let got = remote.file(&small).await;
        assert!(why(got.unwrap_err()).contains("is over 10002 bytes"));
    });
}

/// Answers as a registry that wants the token `token` does, and as its
/// token service.
fn guarded(r: &Request, token: &str) -> Option<Reply> {
    if r.path.starts_with("token?") {
        return Some(text(&format!(r#"{{"token":"{token}"}}"#)));
    }
    let bearer = format!("Bearer {token}");
    (r.authorization.as_ref() != Some(&bearer)).then(|| asks(r))
}

/// Asks for a token from the token service beside it.
fn asks(r: &Request) -> Reply {
    unauthorized(&format!(
        "Bearer realm=\"https://{}/token\",service=\"a b\",scope=\"repository:other:*\"",
        r.host
    ))
}

#[test]
fn anyone_gets_a_token_for_the_repository_alone() {
    run(async {
        let ca = Ca::new();
        let fake = stocked(&ca, |r| guarded(r, "abc"));
        let remote = remote(&ca, &[&fake.url()]);
        assert_eq!(remote.file(&want_chunk(3)).await.unwrap(), chunk(3));
        let requests = fake.server.requests();
        let tokens: Vec<_> = requests
            .iter()
            .filter(|r| r.path.starts_with("token"))
            .collect();
        assert_eq!(tokens.len(), 1, "one token for every request");
        // What it needs, whatever the registry says it should ask for.
        assert_eq!(
            tokens[0].path,
            "token?service=a+b&scope=repository%3Aacme%2Frepo%3Apull"
        );
        assert_eq!(tokens[0].authorization, None);
        assert_eq!(requests.len(), 1 + 1 + 1 + 2 + 1);
    });
}

#[test]
fn a_token_that_expired_is_replaced() {
    run(async {
        let ca = Ca::new();
        let given = AtomicUsize::new(0);
        let fake = stocked(&ca, move |r| {
            if r.path.starts_with("token?") {
                let n = given.fetch_add(1, Ordering::SeqCst) + 1;
                return Some(text(&format!(r#"{{"access_token":"t{n}"}}"#)));
            }
            // The first is good until the pack is asked for.
            let good = if for_pack(r) {
                "Bearer t2"
            } else {
                "Bearer t1"
            };
            (r.authorization.as_deref() != Some(good)).then(|| asks(r))
        });
        let got = remote(&ca, &[&fake.url()]).file(&want_chunk(3)).await;
        assert_eq!(got.unwrap(), chunk(3));
    });
}

#[test]
fn many_requests_at_once_share_a_token() {
    run(async {
        let ca = Ca::new();
        let fake = stocked(&ca, |r| guarded(r, "abc"));
        let remote = remote(&ca, &[&fake.url()]);
        let wants = (0..6).map(want_chunk).collect();
        remote.files::<Error>(wants, |_, _| Ok(())).await.unwrap();
        let asked = fake.asked();
        let tokens = asked.iter().filter(|(_, p)| p.starts_with("token"));
        assert_eq!(tokens.count(), 1);
    });
}

#[test]
fn a_registry_that_gives_no_token_is_refused() {
    run(async {
        let ca = Ca::new();
        let service = |reply: Reply| {
            stocked(&ca, move |r| {
                Some(if r.path.starts_with("token?") {
                    reply.clone()
                } else {
                    asks(r)
                })
            })
        };
        let wants = "wants credentials";
        let https = "its token service isn't at an https:// URL";
        let challenge = |text: &'static str| stocked(&ca, move |_| Some(unauthorized(text)));
        for (fake, says) in [
            // It takes no token it gave.
            (service(text(r#"{"token":"abc"}"#)), wants),
            (
                service(Reply::status(403)),
                "refuses to give a token: HTTP 403",
            ),
            (
                service(redirect(302, "/x")),
                "refuses to give a token: HTTP 302",
            ),
            (service(Reply::status(503)), "its token service: HTTP 503"),
            (service(text("{}")), "gave no token"),
            (service(text("[]")), "gave no token"),
            (service(text(r#"{"token":""}"#)), "gave no token"),
            (service(text(r#"{"token":7}"#)), "gave no token"),
            (service(text(r#"{"token":"a\nb"}"#)), "gave no token"),
            (challenge("Bearer realm=\"http://localhost/token\""), https),
            (challenge("Bearer realm=\"https://a:b@localhost/\""), https),
            (challenge("Bearer service=\"x\""), https),
            (challenge("Basic realm=\"x\""), wants),
            (challenge("Negotiate"), wants),
            (challenge("=="), wants),
        ] {
            let got = remote(&ca, &[&fake.url()]).file(&want_chunk(3)).await;
            let why = why(got.unwrap_err());
            assert!(why.contains(says), "{says}: {why}");
        }
        let large = format!("{{\"token\":\"{}\"}}", "x".repeat(1 << 20));
        let got = remote(&ca, &[&service(text(&large)).url()])
            .file(&want_chunk(3))
            .await;
        assert!(why(got.unwrap_err()).contains("is over 1048576 bytes"));
    });
}

#[test]
fn redirects_to_a_blob_are_followed_without_the_token() {
    run(async {
        let ca = Ca::new();
        let store = Server::start(&ca, |r| match r.path.as_str() {
            "1" => redirect(302, "2"),
            "2" => redirect(307, "/3?signature=x"),
            // Where a redirect leads is only good for a while.
            "3?signature=x" if r.before == 0 => Reply::status(403),
            "3?signature=x" => Reply::file(&package().1[7], r),
            _ => Reply::status(404),
        });
        let first = format!("{}1", store.url());
        let fake = stocked(&ca, move |r| {
            guarded(r, "abc").or_else(|| for_pack(r).then(|| redirect(307, &first)))
        });
        let got = remote(&ca, &[&fake.url()]).file(&want_chunk(3)).await;
        assert_eq!(got.unwrap(), chunk(3));
        let requests = store.requests();
        assert_eq!(requests.len(), 6, "twice, as the first was refused");
        let start = chunk(2).len();
        for r in requests {
            assert_eq!(r.authorization, None);
            assert_eq!(r.from, Some(start));
        }
    });
}

#[test]
fn a_redirect_back_to_the_registry_has_no_token_either() {
    run(async {
        let ca = Ca::new();
        let fake = stocked(&ca, move |r| {
            if r.path == "elsewhere" {
                return Some(Reply::file(&package().1[7], r));
            }
            guarded(r, "abc").or_else(|| for_pack(r).then(|| redirect(307, "/elsewhere")))
        });
        let got = remote(&ca, &[&fake.url()]).file(&want_chunk(3)).await;
        assert_eq!(got.unwrap(), chunk(3));
        let requests = fake.server.requests();
        let there = requests.iter().find(|r| r.path == "elsewhere").unwrap();
        assert_eq!(there.authorization, None);
    });
}

#[test]
fn a_redirect_that_leads_nowhere_is_refused() {
    run(async {
        let ca = Ca::new();
        for (to, says) in [
            ("http://localhost/x", "elsewhere than to an https:// URL"),
            ("/loop", "redirects more than 3 times"),
            ("/gone", "HTTP 404"),
        ] {
            let fake = stocked(&ca, move |r| match r.path.as_str() {
                "loop" => Some(redirect(307, "/loop")),
                "gone" => Some(Reply::status(404)),
                _ => for_pack(r).then(|| redirect(307, to)),
            });
            let got = remote(&ca, &[&fake.url()]).file(&want_chunk(3)).await;
            let why = why(got.unwrap_err());
            assert!(why.contains(says), "{to}: {why}");
            let loops = fake.server.requests();
            let loops = loops.iter().filter(|r| r.path == "loop").count();
            assert_eq!(loops, if to == "/loop" { 3 } else { 0 });
        }
        let fake = stocked(&ca, |r| for_pack(r).then(|| Reply::status(307)));
        let got = remote(&ca, &[&fake.url()]).file(&want_chunk(3)).await;
        assert!(why(got.unwrap_err()).contains("elsewhere than"));
    });
}

#[test]
fn an_image_manifest_is_only_at_the_registry() {
    run(async {
        let ca = Ca::new();
        let elsewhere = Server::start(&ca, |r| Reply::file(&package().0.to_bytes(), r));
        let to = elsewhere.url();
        let fake = stocked(&ca, move |r| {
            r.path.contains("/manifests/").then(|| redirect(307, &to))
        });
        let remote = remote(&ca, &[&fake.url()]);
        let refused = why(remote.file(&want_chunk(3)).await.unwrap_err());
        assert!(
            refused.contains("HTTP 307 Temporary Redirect: redirects are followed only for blobs"),
            "{refused}"
        );
        let e = target(&ca, &fake, None).manifest("package").await;
        assert!(why(e.unwrap_err()).contains("only for blobs"));
        assert!(elsewhere.requests().is_empty());
    });
}

#[test]
fn a_remote_is_at_https_and_oci_urls_only() {
    let ca = Ca::new();
    let new = |url: &str| Remote::new(&[url.parse().unwrap()], options(&ca));
    assert!(new("oci://localhost/acme/repo").is_ok());
    for (url, says) in [
        ("http://localhost/", "isn't an https:// or oci:// URL"),
        ("oci://localhost/Acme", "oci://HOST/NAME"),
        ("oci://a:b@localhost/acme", "can't hold a user or password"),
        ("oci://localhost/acme?x", "can't have a ? or # part"),
    ] {
        let error = new(url).unwrap_err().to_string();
        assert!(error.contains(says) && !error.contains("a:b"), "{error}");
    }
    let target = |url: &str| Target::new(&url.parse().unwrap(), someone(), options(&ca));
    assert!(target("oci://localhost/acme").is_ok());
    for (url, says) in [
        ("https://localhost/acme", "isn't an oci:// URL"),
        ("oci://localhost/Acme", "oci://HOST/NAME"),
        ("ftp://localhost/acme", "isn't an https:// or oci:// URL"),
    ] {
        let error = target(url).unwrap_err().to_string();
        assert!(error.contains(says), "{error}");
    }
}

// Writing.

fn blob(bytes: &[u8]) -> (BlobId, Content) {
    (BlobId::of(bytes), Content::Bytes(bytes.to_vec()))
}

fn file(bytes: &[u8]) -> (Image, Vec<(BlobId, Content)>) {
    (
        Image::file(BlobId::of(bytes)),
        vec![blob(EMPTY_CONFIG), blob(bytes)],
    )
}

#[test]
fn blobs_are_uploaded_once_and_then_named() {
    run(async {
        let ca = Ca::new();
        let fake = registry(&ca, |_| None);
        let target = target(&ca, &fake, None);
        assert_eq!(target.url().as_str(), format!("{}/", fake.url()));
        let (image, blobs) = file(b"a file");
        assert_eq!(target.manifest("x").await, Ok(None));
        assert_eq!(target.file("x", 10).await, Ok(None));
        // The registry takes no image before its blobs.
        let error = target.tag("x", &image).await.unwrap_err();
        assert!(why(error).contains("HTTP 400"));
        let uploaded = target.blobs(blobs.clone()).await.unwrap();
        assert_eq!(uploaded.len(), 2);
        assert_eq!(target.blobs(blobs).await, Ok(Vec::new()));
        target.tag("x", &image).await.unwrap();
        assert_eq!(target.manifest("x").await, Ok(Some(image.to_bytes())));
        assert_eq!(target.file("x", 6).await, Ok(Some(b"a file".to_vec())));
        let error = target.file("x", 5).await.unwrap_err();
        assert!(why(error).contains("is over 5 bytes"));
        let mut there = [true, false];
        let tags = vec!["none".to_owned(), "x".to_owned()];
        target
            .manifests::<Error>(tags, |n, m| {
                there[n] = m.is_some();
                Ok(())
            })
            .await
            .unwrap();
        assert_eq!(there, [false, true]);
    });
}

/// `n` pieces of 1,000 bytes each, counting how often they are read.
fn pieces(n: u8, opened: &Arc<AtomicUsize>) -> (Vec<u8>, Content) {
    let opened = Arc::clone(opened);
    let content = Content::Pieces(Arc::new(move || -> Pieces {
        opened.fetch_add(1, Ordering::SeqCst);
        Box::new((0..n).map(|i| Ok(noise(i, 1_000))))
    }));
    ((0..n).flat_map(|i| noise(i, 1_000)).collect(), content)
}

#[test]
fn an_upload_that_fails_is_started_again() {
    run(async {
        let ca = Ca::new();
        let fake = registry(&ca, |r| {
            (r.method == "PUT" && r.before < 2).then(|| Reply::status(503))
        });
        let opened = Arc::new(AtomicUsize::new(0));
        let (bytes, content) = pieces(50, &opened);
        assert_eq!(format!("{content:?}"), "Content::Pieces(..)");
        let id = BlobId::of(&bytes);
        let uploaded = target(&ca, &fake, None).blobs(vec![(id, content)]).await;
        assert_eq!(uploaded, Ok(vec![id]));
        assert_eq!(opened.load(Ordering::SeqCst), 3);
        let store = fake.store.lock().unwrap();
        assert_eq!(store.blobs[&id.sha256.to_string()], bytes);
    });
}

#[test]
fn an_upload_is_tried_as_often_as_the_options_say() {
    run(async {
        let ca = Ca::new();
        let fake = registry(&ca, |r| (r.method != "GET").then(|| Reply::status(503)));
        let target = target(&ca, &fake, None);
        let (image, blobs) = file(b"a file");
        let error = target.blobs(vec![blobs[1].clone()]).await.unwrap_err();
        assert!(error.to_string().starts_with("blobs/sha256:"), "{error}");
        assert!(why(error).contains("HTTP 503"));
        assert_eq!(fake.asked().len(), 3);
        let error = target.tag("x", &image).await.unwrap_err();
        assert!(why(error).contains("HTTP 503"));
        assert_eq!(fake.asked().len(), 6);
    });
}

#[test]
fn a_file_that_changes_while_it_is_uploaded_is_refused() {
    run(async {
        let ca = Ca::new();
        let fake = registry(&ca, |_| None);
        let target = target(&ca, &fake, None);
        let opened = Arc::new(AtomicUsize::new(0));
        let (bytes, _) = pieces(5, &opened);
        let id = BlobId::of(&bytes);
        let failing = Content::Pieces(Arc::new(|| -> Pieces {
            let broken = std::iter::once(Err(std::io::Error::other("a bad disk")));
            Box::new(std::iter::once(Ok(noise(0, 1_000))).chain(broken))
        }));
        for (content, says) in [
            (pieces(4, &opened).1, "became shorter"),
            (pieces(6, &opened).1, ""),
            (Content::Bytes(noise(7, 5_000)), "HTTP 400"),
            (failing, "a bad disk"),
        ] {
            match target.blobs(vec![(id, content)]).await {
                Err(error) => {
                    let why = why(error);
                    assert!(why.contains(says), "{says}: {why}");
                }
                // What comes after the length that was promised is
                // never sent.
                Ok(_) => assert!(says.is_empty()),
            }
            let store = fake.store.lock().unwrap();
            assert!(store.blobs.values().all(|b| *b == bytes));
            drop(store);
            fake.store.lock().unwrap().blobs.clear();
        }
    });
}

#[test]
fn an_upload_goes_where_the_registry_says() {
    run(async {
        let ca = Ca::new();
        let bytes = b"a file";
        let digest = format!("digest=sha256%3A{}", sha256(bytes));
        let elsewhere = Server::start(&ca, |_| Reply::status(201));
        let far = format!("{}up?key=1", elsewhere.url());
        for (to, path) in [
            ("/up", format!("up?{digest}")),
            ("/up?a=%2F&b", format!("up?a=%2F&b&{digest}")),
            (far.as_str(), format!("up?key=1&{digest}")),
        ] {
            let location = to.to_owned();
            let fake = registry(&ca, move |r| {
                guarded(r, "abc").or_else(|| match r.method.as_str() {
                    "POST" => Some(Reply {
                        status: 202,
                        headers: header("Location", &location),
                        ..Reply::default()
                    }),
                    "PUT" => Some(Reply::status(201)),
                    _ => None,
                })
            });
            let target = target(&ca, &fake, None);
            assert_eq!(target.blobs(vec![blob(bytes)]).await.unwrap().len(), 1);
            let mut requests = fake.server.requests();
            let mut proof = Some("Bearer abc".to_owned());
            if to == far {
                requests = elsewhere.requests();
                proof = None;
            }
            let sent = requests.pop().unwrap();
            assert_eq!((sent.path, sent.authorization), (path, proof), "{to}");
            assert_eq!(sent.body, bytes);
        }
    });
}

#[test]
fn an_upload_that_goes_nowhere_is_refused() {
    run(async {
        let ca = Ca::new();
        let nowhere = "doesn't say where to upload";
        for (reply, says) in [
            (Reply::status(202), nowhere),
            (
                Reply {
                    status: 202,
                    ..redirect(202, "http://localhost/x")
                },
                nowhere,
            ),
            (Reply::status(201), "HTTP 201"),
            (Reply::status(404), "HTTP 404"),
            (Reply::status(405), "HTTP 405"),
        ] {
            let fake = registry(&ca, move |r| (r.method == "POST").then(|| reply.clone()));
            let target = target(&ca, &fake, None);
            let error = target.blobs(vec![blob(b"a file")]).await.unwrap_err();
            let why = why(error);
            assert!(why.contains(says), "{says}: {why}");
            assert!(fake.asked().iter().all(|(m, _)| m != "PUT"));
        }
    });
}

#[test]
fn a_blob_the_registry_keeps_elsewhere_is_there() {
    run(async {
        let ca = Ca::new();
        for (status, there) in [(307, true), (404, false), (403, false)] {
            let fake = registry(&ca, move |r| {
                (r.method == "HEAD").then(|| redirect(status, "https://localhost:1/x"))
            });
            let got = target(&ca, &fake, None).blobs(vec![blob(b"x")]).await;
            match status {
                403 => assert!(why(got.unwrap_err()).contains("wants credentials")),
                _ => assert_eq!(got.unwrap().is_empty(), there, "{status}"),
            }
        }
    });
}

#[test]
fn a_registry_may_refuse_an_image() {
    run(async {
        let ca = Ca::new();
        for (status, says) in [(413, "HTTP 413"), (404, "HTTP 404"), (403, "wants cred")] {
            let fake = registry(&ca, move |r| {
                r.path.contains("manifests").then(|| Reply::status(status))
            });
            let target = target(&ca, &fake, None);
            let error = target.tag("x", &file(b"x").0).await.unwrap_err();
            assert!(why(error).contains(says), "{status}");
            assert_eq!(fake.asked().len(), 1);
        }
        let fake = registry(&ca, |_| None);
        let error = target(&ca, &fake, None)
            .tag("a/b", &file(b"x").0)
            .await
            .unwrap_err();
        assert!(why(error).contains("isn't a tag"));
        assert!(fake.asked().is_empty());
    });
}

#[test]
fn credentials_go_to_the_registry_and_its_token_service() {
    run(async {
        let ca = Ca::new();
        // To a registry that takes them itself, once it asks.
        let fake = registry(&ca, |_| None);
        fake.store.lock().unwrap().authorization = Some(BASIC.to_owned());
        let one = target(&ca, &fake, someone());
        let (image, blobs) = file(b"a file");
        one.blobs(blobs.clone()).await.unwrap();
        one.tag("x", &image).await.unwrap();
        let proofs: Vec<_> = fake
            .server
            .requests()
            .into_iter()
            .map(|r| r.authorization)
            .collect();
        assert_eq!(proofs[0], None);
        let plain = proofs.iter().filter(|p| p.is_none()).count();
        assert!(plain <= 2, "only until it asks");
        assert!(proofs.iter().flatten().all(|p| p == BASIC));
        // It wants someone else.
        fake.store.lock().unwrap().authorization = Some("Basic eDp5".to_owned());
        let before = fake.asked().len();
        let error = one.tag("y", &image).await.unwrap_err();
        assert!(why(error).contains("wants credentials"));
        assert_eq!(fake.asked().len(), before + 1, "not asked the same again");

        // To a token service, for a token to push with; the registry
        // sees the token alone.
        let fake = registry(&ca, |r| guarded(r, "abc"));
        let two = target(&ca, &fake, someone());
        two.blobs(blobs).await.unwrap();
        two.tag("x", &image).await.unwrap();
        for r in fake.server.requests() {
            if r.path.starts_with("token?") {
                assert!(
                    r.path
                        .ends_with("scope=repository%3Aacme%2Frepo%3Apull%2Cpush")
                );
                assert_eq!(r.authorization.as_deref(), Some(BASIC));
            } else {
                assert_ne!(r.authorization.as_deref(), Some(BASIC));
            }
        }
    });
}

#[test]
fn an_upload_may_take_longer_than_a_server_may_be_silent() {
    run(async {
        let ca = Ca::new();
        let fake = registry(&ca, |r| {
            let sending = r.method == "PUT";
            if sending {
                std::thread::sleep(Duration::from_millis(700));
            }
            (sending && r.path == "never").then(Reply::default)
        });
        let options = Options {
            stall: Duration::from_millis(250),
            ..options(&ca)
        };
        let target = Target::new(&fake.url().parse().unwrap(), None, options).unwrap();
        assert_eq!(target.blobs(vec![blob(b"x")]).await.unwrap().len(), 1);
        assert_eq!(fake.asked().len(), 3);
    });
}
