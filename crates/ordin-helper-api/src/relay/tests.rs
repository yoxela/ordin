// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

use super::*;
use ordin_core::Digest;

#[test]
fn each_file_asked_for_gets_a_memfd_and_only_written_ones_are_handed_on() {
    let file = fetch::File {
        path: "objects/blake3/ab/cd".to_owned(),
        tag: String::new(),
        kind: fetch::Kind::Object,
        digest: Digest::blake3(b"x"),
        max: 1,
    };
    let metadata = fetch::Request::Metadata {
        mirror: "https://a.example/".to_owned(),
        path: "metadata/timestamp.json".to_owned(),
    };
    for (request, count) in [
        (
            fetch::Request::Files(vec![file.clone(), file.clone(), file]),
            3,
        ),
        (fetch::Request::Files(Vec::new()), 0),
        (metadata, 1),
        (fetch::Request::Mirrors, 0),
        (fetch::Request::Rank, 0),
        (
            fetch::Request::Distrust {
                mirror: "https://a.example/".to_owned(),
            },
            0,
        ),
    ] {
        assert_eq!(files_for(&request), count, "{request:?}");
    }
    for (answer, handed, count) in [
        (fetch::Answer::Files(vec![1, 2]), 2, 2),
        (fetch::Answer::Metadata(Some(3)), 1, 1),
        (fetch::Answer::Metadata(None), 1, 0),
        (fetch::Answer::Failed("no".to_owned()), 2, 0),
        (fetch::Answer::Mirrors(Vec::new()), 0, 0),
    ] {
        assert_eq!(written(&answer, handed), count, "{answer:?}");
    }
}

#[test]
fn a_sealed_memfd_cant_be_changed() {
    use std::io::Write;
    let fd = memfd().unwrap();
    let mut file = std::fs::File::from(fd.try_clone().unwrap());
    file.write_all(b"kept").unwrap();
    seal(&fd).unwrap();
    assert!(file.write_all(b"more").is_err());
    assert!(file.set_len(0).is_err());
    assert!(file.set_len(100).is_err());
    // Exactly these, so no seal can be taken off or added either.
    let seals = rustix::fs::fcntl_get_seals(&fd).unwrap();
    assert_eq!(
        seals,
        SealFlags::SEAL | SealFlags::SHRINK | SealFlags::GROW | SealFlags::WRITE
    );
    assert!(rustix::fs::fcntl_add_seals(&fd, SealFlags::FUTURE_WRITE).is_err());
    // No program ordind starts inherits it.
    let flags = rustix::io::fcntl_getfd(&fd).unwrap();
    assert!(flags.contains(rustix::io::FdFlags::CLOEXEC));
}

#[test]
fn only_a_memfd_sealed_as_seal_seals_it_is_sealed() {
    use std::os::fd::AsFd;
    let fd = memfd().unwrap();
    assert!(!sealed(fd.as_fd()).unwrap());
    // Some of the seals aren't enough.
    rustix::fs::fcntl_add_seals(&fd, SealFlags::WRITE | SealFlags::SHRINK).unwrap();
    assert!(!sealed(fd.as_fd()).unwrap());
    let fd = memfd().unwrap();
    seal(&fd).unwrap();
    assert!(sealed(fd.as_fd()).unwrap());
    // What can't have seals is an error, not unsealed.
    let (socket, _other) = std::os::unix::net::UnixStream::pair().unwrap();
    let e = sealed(socket.as_fd()).unwrap_err();
    assert!(
        e.to_string().starts_with("reading a memfd's seals: "),
        "{e}"
    );
}

/// A helper that answers with `answers`, in turn, and keeps what it was
/// sent: each message, how many descriptors came with it, and whether
/// each was sealed.
#[derive(Default)]
struct Scripted {
    answers: std::collections::VecDeque<serde_json::Value>,
    sent: Vec<(serde_json::Value, Vec<bool>)>,
}

impl Scripted {
    fn answering(answers: Vec<serde_json::Value>) -> Self {
        Self {
            answers: answers.into(),
            sent: Vec::new(),
        }
    }
}

impl Talk for Scripted {
    fn send<T: Serialize>(&mut self, value: &T, fds: &[BorrowedFd<'_>]) -> Result<(), Error> {
        let seals = fds.iter().map(|fd| sealed(*fd).unwrap()).collect();
        self.sent
            .push((serde_json::to_value(value).unwrap(), seals));
        Ok(())
    }

    fn recv<T: DeserializeOwned>(&mut self, _: usize) -> Result<(T, Vec<OwnedFd>), Error> {
        let answer = self.answers.pop_front().unwrap();
        Ok((serde_json::from_value(answer).unwrap(), Vec::new()))
    }
}

fn file(n: u8) -> fetch::File {
    fetch::File {
        path: format!("chunks/blake3/{n}"),
        tag: String::new(),
        kind: fetch::Kind::Chunk,
        digest: Digest::blake3(&[n]),
        max: 1,
    }
}

#[test]
fn each_ask_goes_to_the_fetch_helper_and_what_it_wrote_comes_back_sealed() {
    use crate::unpack;
    let ask = fetch::Request::Files(vec![file(1), file(2)]);
    let mut reader = Scripted::answering(vec![
        serde_json::to_value(unpack::Answer::Fetch(ask.clone())).unwrap(),
        serde_json::to_value(unpack::Answer::Fetch(fetch::Request::Metadata {
            mirror: "https://a.example/".to_owned(),
            path: "metadata/timestamp.json".to_owned(),
        }))
        .unwrap(),
        serde_json::to_value(unpack::Answer::Written(unpack::Written {
            files: 2,
            bytes: 2,
        }))
        .unwrap(),
    ]);
    let mut fetch = Scripted::answering(vec![
        serde_json::to_value(fetch::Answer::Files(vec![1, 1])).unwrap(),
        serde_json::to_value(fetch::Answer::Metadata(None)).unwrap(),
    ]);
    let request = unpack::Request::Files {
        manifest: Digest::blake3(b"m"),
    };
    let answer: unpack::Answer = relay(
        &mut reader,
        &mut fetch,
        None::<&mut Scripted>,
        &request,
        &[],
    )
    .unwrap();
    assert_eq!(
        answer,
        unpack::Answer::Written(unpack::Written { files: 2, bytes: 2 })
    );
    // The fetch helper got a memfd for each file, unsealed, to write.
    assert_eq!(
        fetch.sent,
        [
            (serde_json::to_value(&ask).unwrap(), vec![false, false]),
            (
                serde_json::to_value(fetch::Request::Metadata {
                    mirror: "https://a.example/".to_owned(),
                    path: "metadata/timestamp.json".to_owned(),
                })
                .unwrap(),
                vec![false]
            ),
        ]
    );
    // The helper got each back sealed, and none for metadata not there.
    assert_eq!(
        reader.sent,
        [
            (serde_json::to_value(&request).unwrap(), vec![]),
            (
                serde_json::to_value(unpack::Request::Fetched(fetch::Answer::Files(vec![1, 1])))
                    .unwrap(),
                vec![true, true]
            ),
            (
                serde_json::to_value(unpack::Request::Fetched(fetch::Answer::Metadata(None)))
                    .unwrap(),
                vec![]
            ),
        ]
    );
}

#[test]
fn an_ask_of_no_updates_repository_or_of_too_many_files_is_refused() {
    use crate::verify;
    let mut reader = Scripted::answering(vec![
        serde_json::to_value(verify::Answer::FetchUpdates(fetch::Request::Rank)).unwrap(),
    ]);
    let mut fetch = Scripted::default();
    let result: Result<verify::Answer, Error> = relay(
        &mut reader,
        &mut fetch,
        None::<&mut Scripted>,
        &verify::Request::Open,
        &[],
    );
    let Err(Error::Frame(why)) = result else {
        panic!("an ask of no updates repository should be refused: {result:?}");
    };
    assert_eq!(
        why,
        "the helper asked the updates repository, and there is none"
    );
    // With one, it is asked there, and the repository's isn't.
    let mut reader = Scripted::answering(vec![
        serde_json::to_value(verify::Answer::FetchUpdates(fetch::Request::Rank)).unwrap(),
        serde_json::to_value(verify::Answer::Fetch(fetch::Request::Files(
            (0..=MAX_FDS).map(|n| file(n as u8)).collect(),
        )))
        .unwrap(),
    ]);
    let mut updates = Scripted::answering(vec![
        serde_json::to_value(fetch::Answer::Mirrors(Vec::new())).unwrap(),
    ]);
    let result: Result<verify::Answer, Error> = relay(
        &mut reader,
        &mut fetch,
        Some(&mut updates),
        &verify::Request::Open,
        &[],
    );
    let Err(Error::Descriptors(why)) = result else {
        panic!("an ask of too many files should be refused: {result:?}");
    };
    assert_eq!(
        why,
        format!(
            "the helper asked for {} files at once, and at most {MAX_FDS} are",
            MAX_FDS + 1
        )
    );
    assert_eq!(updates.sent.len(), 1);
    assert!(
        fetch.sent.is_empty(),
        "nothing is asked of a fetch helper then"
    );
}

#[test]
fn as_many_files_as_a_frame_can_hand_on_are_asked_at_once() {
    use crate::unpack;
    let ask = fetch::Request::Files((0..MAX_FDS).map(|n| file(n as u8)).collect());
    let mut reader = Scripted::answering(vec![
        serde_json::to_value(unpack::Answer::Fetch(ask)).unwrap(),
        serde_json::to_value(unpack::Answer::Written(unpack::Written {
            files: 0,
            bytes: 0,
        }))
        .unwrap(),
    ]);
    let mut fetch = Scripted::answering(vec![
        serde_json::to_value(fetch::Answer::Files(vec![0; MAX_FDS])).unwrap(),
    ]);
    let request = unpack::Request::Files {
        manifest: Digest::blake3(b"m"),
    };
    let answer: unpack::Answer = relay(
        &mut reader,
        &mut fetch,
        None::<&mut Scripted>,
        &request,
        &[],
    )
    .unwrap();
    assert!(matches!(answer, unpack::Answer::Written(_)));
    assert_eq!(fetch.sent[0].1.len(), MAX_FDS);
    assert_eq!(reader.sent[1].1, vec![true; MAX_FDS]);
}
