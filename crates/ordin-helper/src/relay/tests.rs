// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! The relay against an `ordind` that answers as each test says: what a
//! helper asks, and what it refuses of what comes back, with the verify
//! role's messages, which ask two repositories' fetch helpers. The roles'
//! tests run the same code confined, against a real fetch helper.

use std::collections::VecDeque;
use std::future::Future;
use std::io::Write;

use ordin_core::Digest;
use ordin_fetch::Place;
use ordin_helper_api::verify::{Answer, Request};

use super::*;

/// An `ordind` that answers each exchange with the next of `requests`,
/// and keeps what it was sent.
#[derive(Debug, Default)]
struct Ordind {
    requests: Mutex<VecDeque<(Request, Vec<OwnedFd>)>>,
    sent: Mutex<Vec<Answer>>,
}

impl Ordind {
    fn sent(&self) -> Vec<Answer> {
        self.sent.lock().unwrap().clone()
    }
}

impl Link<Answer> for Ordind {
    fn send(&self, answer: &Answer) -> Result<(), String> {
        self.sent.lock().unwrap().push(answer.clone());
        Ok(())
    }

    fn recv(&self, max_fds: usize) -> Result<(Request, Vec<OwnedFd>), String> {
        let (request, fds) = self
            .requests
            .lock()
            .unwrap()
            .pop_front()
            .ok_or("ordind has nothing more to say")?;
        if fds.len() > max_fds {
            return Err(format!("{} came, and at most {max_fds} may", fds.len()));
        }
        Ok((request, fds))
    }
}

const A: &str = "https://a.example/";
const B: &str = "https://b.example/";

fn fetched(answer: fetch::Answer, fds: Vec<OwnedFd>) -> (Request, Vec<OwnedFd>) {
    (Request::Fetched(answer), fds)
}

fn mirrors(urls: &[&str]) -> fetch::Answer {
    fetch::Answer::Mirrors(urls.iter().map(|u| (*u).to_owned()).collect())
}

/// A transport whose `ordind` says the mirrors are A then B, and then
/// answers with `then`.
fn relayed(then: Vec<(Request, Vec<OwnedFd>)>) -> (Relayed<Answer>, Arc<Ordind>) {
    let ordind = Arc::new(Ordind::default());
    {
        let mut requests = ordind.requests.lock().unwrap();
        requests.push_back(fetched(mirrors(&[A, B]), Vec::new()));
        requests.extend(then);
    }
    let relayed =
        Relayed::new(Arc::clone(&ordind) as Arc<dyn Link<Answer>>, Answer::Fetch).unwrap();
    (relayed, ordind)
}

fn urls(relayed: &Relayed<Answer>) -> Vec<String> {
    relayed.mirrors().iter().map(Url::to_string).collect()
}

fn block_on<F: Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(future)
}

/// A file holding `bytes`, read from wherever it was left, as a memfd the
/// fetch helper wrote would be.
fn holding(bytes: &[u8]) -> OwnedFd {
    let mut file = tempfile::tempfile().unwrap();
    file.write_all(bytes).unwrap();
    file.into()
}

/// A whole object at `path` that must hold `bytes`.
fn blob(path: &str, bytes: &[u8]) -> Want {
    let wanted = bytes.to_vec();
    Want {
        path: path.to_owned(),
        place: Place {
            tag: "20261224T180000Z".to_owned(),
            item: Item::Blob(Digest::blake3(bytes)),
        },
        max: 100,
        check: Arc::new(move |got| {
            if got == wanted {
                Ok(())
            } else {
                Err("not the bytes wanted".to_owned())
            }
        }),
    }
}

/// What the fetch helper is asked for `want`, a whole object.
fn asked(want: &Want) -> fetch::File {
    let Item::Blob(digest) = want.place.item else {
        panic!("only whole objects are asked for here");
    };
    fetch::File {
        path: want.path.clone(),
        tag: want.place.tag.clone(),
        kind: fetch::Kind::Object,
        digest,
        max: want.max,
    }
}

/// Fetches `wants`, and returns each file with the index it was handed.
fn fetch_all(relayed: &Relayed<Answer>, wants: Vec<Want>) -> Result<Vec<(usize, Vec<u8>)>, Error> {
    let mut got = Vec::new();
    let mut each = |n: usize, bytes: Vec<u8>| {
        got.push((n, bytes));
        Ok(())
    };
    block_on(relayed.files(wants, &mut each))?;
    Ok(got)
}

fn repo_error<T: fmt::Debug>(result: Result<T, Error>) -> String {
    match result {
        Err(Error::Repo(why)) => why,
        other => panic!("it should have failed with a reason, not {other:?}"),
    }
}

#[test]
fn the_mirrors_are_in_the_order_the_fetch_helper_last_said() {
    let (relayed, ordind) = relayed(vec![
        fetched(mirrors(&[B, A]), Vec::new()),
        fetched(mirrors(&[A, B]), Vec::new()),
    ]);
    assert_eq!(urls(&relayed), [A, B]);
    block_on(relayed.rank());
    assert_eq!(urls(&relayed), [B, A]);
    relayed.distrust(&Url::parse(B).unwrap());
    assert_eq!(urls(&relayed), [A, B]);
    assert_eq!(
        ordind.sent(),
        [
            Answer::Fetch(fetch::Request::Mirrors),
            Answer::Fetch(fetch::Request::Rank),
            Answer::Fetch(fetch::Request::Distrust {
                mirror: B.to_owned()
            }),
        ]
    );
}

#[test]
fn the_updates_repository_is_asked_only_as_the_updates_repository() {
    let (repository, ordind) = relayed(vec![
        // The updates repository's mirrors, then its ranking, then the
        // repository's ranking.
        fetched(mirrors(&[B]), Vec::new()),
        fetched(mirrors(&[B]), Vec::new()),
        fetched(mirrors(&[B, A]), Vec::new()),
    ]);
    let updates = repository.sharing(Answer::FetchUpdates).unwrap();
    // Each keeps its own mirrors, and both take the same turns.
    assert_eq!(urls(&updates), [B]);
    assert_eq!(urls(&repository), [A, B]);
    assert!(Arc::ptr_eq(&repository.0.turn, &updates.0.turn));
    block_on(updates.rank());
    block_on(repository.rank());
    assert_eq!(urls(&updates), [B]);
    assert_eq!(urls(&repository), [B, A]);
    assert_eq!(
        ordind.sent(),
        [
            Answer::Fetch(fetch::Request::Mirrors),
            Answer::FetchUpdates(fetch::Request::Mirrors),
            Answer::FetchUpdates(fetch::Request::Rank),
            Answer::Fetch(fetch::Request::Rank),
        ]
    );
    // Its files and metadata are asked as its own too.
    let (repository, ordind) = relayed(vec![
        fetched(mirrors(&[B]), Vec::new()),
        fetched(fetch::Answer::Files(vec![1]), vec![holding(b"x")]),
        fetched(fetch::Answer::Metadata(None), Vec::new()),
    ]);
    let updates = repository.sharing(Answer::FetchUpdates).unwrap();
    let want = blob("objects/x", b"x");
    let asked_for = asked(&want);
    assert_eq!(
        fetch_all(&updates, vec![want]).unwrap(),
        [(0, b"x".to_vec())]
    );
    let b = Url::parse(B).unwrap();
    let timestamp = b.join("metadata/timestamp.json").unwrap();
    assert_eq!(
        block_on(updates.metadata(&b).fetch(&timestamp)).unwrap(),
        None
    );
    assert_eq!(
        ordind.sent(),
        [
            Answer::Fetch(fetch::Request::Mirrors),
            Answer::FetchUpdates(fetch::Request::Mirrors),
            Answer::FetchUpdates(fetch::Request::Files(vec![asked_for])),
            Answer::FetchUpdates(fetch::Request::Metadata {
                mirror: B.to_owned(),
                path: "metadata/timestamp.json".to_owned(),
            }),
        ]
    );
}

#[test]
fn once_the_mirrors_order_is_lost_nothing_more_is_asked() {
    for (answer, why) in [
        (
            fetched(
                fetch::Answer::Failed("no mirror answered".to_owned()),
                Vec::new(),
            ),
            "the mirrors were answered with Failed(\"no mirror answered\")",
        ),
        (
            (Request::Open, Vec::new()),
            "ordind sent Open while a fetch was awaited",
        ),
        (
            fetched(mirrors(&["not a url"]), Vec::new()),
            "the mirror \"not a url\": relative URL without a base",
        ),
    ] {
        let (relayed, ordind) = relayed(vec![answer]);
        block_on(relayed.rank());
        // The order it had is kept, and every exchange after fails with
        // why, without asking ordind anything.
        assert_eq!(urls(&relayed), [A, B]);
        relayed.distrust(&Url::parse(A).unwrap());
        let failed = repo_error(fetch_all(&relayed, vec![blob("objects/x", b"x")]));
        assert_eq!(failed, why);
        let metadata = relayed.metadata(&Url::parse(A).unwrap());
        let url = Url::parse(A)
            .unwrap()
            .join("metadata/timestamp.json")
            .unwrap();
        assert_eq!(block_on(metadata.fetch(&url)), Err(why.to_owned()));
        assert_eq!(
            ordind.sent(),
            [
                Answer::Fetch(fetch::Request::Mirrors),
                Answer::Fetch(fetch::Request::Rank),
            ]
        );
    }
}

#[test]
fn a_file_is_exactly_what_was_said_and_no_more_than_it_may_be() {
    assert_eq!(whole(holding(b"12345"), 5, 5).unwrap(), b"12345");
    assert_eq!(whole(holding(b""), 0, 0).unwrap(), b"");
    // Too long, even if the memfd holds what was said.
    assert_eq!(
        whole(holding(b"123456"), 6, 5),
        Err("6 bytes came, and at most 5 may".to_owned())
    );
    // Not what was said, shorter or longer.
    assert_eq!(
        whole(holding(b"1234"), 5, 5),
        Err("4 bytes came, and the fetch helper said 5".to_owned())
    );
    assert_eq!(
        whole(holding(b"123456"), 5, 5),
        Err("6 bytes came, and the fetch helper said 5".to_owned())
    );
}

#[test]
fn files_are_asked_a_frame_at_a_time_and_handed_on_in_order() {
    let count = MAX_FDS + 1;
    let bytes: Vec<Vec<u8>> = (0..count)
        .map(|n| format!("file {n}").into_bytes())
        .collect();
    let wants: Vec<Want> = bytes
        .iter()
        .enumerate()
        .map(|(n, b)| blob(&format!("objects/{n}"), b))
        .collect();
    let answer = |range: std::ops::Range<usize>| {
        let lengths = bytes[range.clone()]
            .iter()
            .map(|b| b.len() as u64)
            .collect();
        let fds = bytes[range].iter().map(|b| holding(b)).collect();
        fetched(fetch::Answer::Files(lengths), fds)
    };
    let (relayed, ordind) = relayed(vec![answer(0..MAX_FDS), answer(MAX_FDS..count)]);
    let got = fetch_all(&relayed, wants.clone()).unwrap();
    let expected: Vec<(usize, Vec<u8>)> = bytes.into_iter().enumerate().collect();
    assert_eq!(got, expected);
    assert_eq!(
        ordind.sent(),
        [
            Answer::Fetch(fetch::Request::Mirrors),
            Answer::Fetch(fetch::Request::Files(
                wants[..MAX_FDS].iter().map(asked).collect()
            )),
            Answer::Fetch(fetch::Request::Files(
                wants[MAX_FDS..].iter().map(asked).collect()
            )),
        ]
    );
}

#[test]
fn files_that_dont_answer_the_ask_are_refused() {
    let wants = || vec![blob("objects/a", b"aa"), blob("objects/b", b"bbb")];
    for (answer, fds, why) in [
        (
            fetch::Answer::Files(vec![2]),
            vec![holding(b"aa"), holding(b"bbb")],
            "2 files were asked for, and 1 lengths and 2 memfds came".to_owned(),
        ),
        (
            fetch::Answer::Files(vec![2, 3]),
            vec![holding(b"aa")],
            "2 files were asked for, and 2 lengths and 1 memfds came".to_owned(),
        ),
        (
            fetch::Answer::Files(vec![2, 3, 1]),
            vec![holding(b"aa"), holding(b"bbb")],
            "2 files were asked for, and 3 lengths and 2 memfds came".to_owned(),
        ),
        (
            fetch::Answer::Failed("no mirror has it".to_owned()),
            Vec::new(),
            "no mirror has it".to_owned(),
        ),
        (
            fetch::Answer::Metadata(None),
            Vec::new(),
            "files were answered with Metadata(None)".to_owned(),
        ),
        // The right count, and bytes that aren't the file.
        (
            fetch::Answer::Files(vec![2, 3]),
            vec![holding(b"xx"), holding(b"bbb")],
            "objects/a: not the bytes wanted".to_owned(),
        ),
    ] {
        let (relayed, _) = relayed(vec![fetched(answer, fds)]);
        let mut handed = 0;
        let mut each = |_: usize, _: Vec<u8>| {
            handed += 1;
            Ok(())
        };
        let failed = repo_error(block_on(relayed.files(wants(), &mut each)));
        assert_eq!(failed, why);
        assert_eq!(handed, 0, "nothing is handed on from a wrong answer: {why}");
    }
}

#[test]
fn a_chunk_is_asked_as_a_chunk_and_checked_again() {
    let mut want = blob("chunks/blake3/ab/cd/x", b"frame");
    let digest = Digest::blake3(b"x");
    want.place.item = Item::Chunk(digest);
    let asked_for = fetch::File {
        path: want.path.clone(),
        tag: want.place.tag.clone(),
        kind: fetch::Kind::Chunk,
        digest,
        max: want.max,
    };
    let (relayed, ordind) = relayed(vec![
        fetched(fetch::Answer::Files(vec![5]), vec![holding(b"frame")]),
        fetched(fetch::Answer::Files(vec![5]), vec![holding(b"other")]),
    ]);
    assert_eq!(
        fetch_all(&relayed, vec![want.clone()]).unwrap(),
        [(0, b"frame".to_vec())]
    );
    // What the fetch helper checked is checked again, as the want says.
    let failed = repo_error(fetch_all(&relayed, vec![want]));
    assert_eq!(failed, "chunks/blake3/ab/cd/x: not the bytes wanted");
    let ask = Answer::Fetch(fetch::Request::Files(vec![asked_for]));
    assert_eq!(
        ordind.sent(),
        [Answer::Fetch(fetch::Request::Mirrors), ask.clone(), ask]
    );
}

#[test]
fn metadata_is_asked_only_of_its_mirror_and_comes_whole() {
    let timestamp = b"{\"signed\":1}";
    let (relayed, ordind) = relayed(vec![
        fetched(fetch::Answer::Metadata(None), Vec::new()),
        fetched(
            fetch::Answer::Metadata(Some(timestamp.len() as u64)),
            vec![holding(timestamp)],
        ),
        fetched(fetch::Answer::Metadata(Some(1)), Vec::new()),
        fetched(fetch::Answer::Failed("it timed out".to_owned()), Vec::new()),
        fetched(fetch::Answer::Files(Vec::new()), Vec::new()),
    ]);
    let a = Url::parse(A).unwrap();
    let metadata = relayed.metadata(&a);
    let url = a.join("metadata/timestamp.json").unwrap();
    // Nothing of another mirror's, and nothing outside the metadata's
    // directories, is asked for.
    for other in [
        Url::parse(B)
            .unwrap()
            .join("metadata/timestamp.json")
            .unwrap(),
        a.join("objects/blake3/ab/cd").unwrap(),
    ] {
        let why = block_on(metadata.fetch(&other)).unwrap_err();
        assert_eq!(why, format!("{other} isn't a file of {A}'s metadata"));
    }
    assert_eq!(block_on(metadata.fetch(&url)), Ok(None));
    assert_eq!(block_on(metadata.fetch(&url)), Ok(Some(timestamp.to_vec())));
    assert_eq!(
        block_on(metadata.fetch(&url)),
        Err(format!("{url} came without its memfd"))
    );
    assert_eq!(
        block_on(metadata.fetch(&url)),
        Err("it timed out".to_owned())
    );
    assert_eq!(
        block_on(metadata.fetch(&url)),
        Err(format!("{url} was answered with Files([])"))
    );
    let ask = Answer::Fetch(fetch::Request::Metadata {
        mirror: A.to_owned(),
        path: "metadata/timestamp.json".to_owned(),
    });
    let mut expected = vec![Answer::Fetch(fetch::Request::Mirrors)];
    expected.extend(std::iter::repeat_n(ask, 5));
    assert_eq!(ordind.sent(), expected);
}
