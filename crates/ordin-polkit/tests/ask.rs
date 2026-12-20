// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! Asking a polkit that answers as each test says, over a real socket.

#[cfg(test)]
mod fake;

#[cfg(test)]
mod ask {
    use std::future::{pending, ready};
    use std::os::unix::net::UnixStream;
    use std::time::{Duration, Instant};

    use ordin_polkit::{Answer, Error, Polkit, Question, Subject};

    use super::fake::{Event, Fake, Reply};

    /// Long enough that only a hang reaches it.
    const HANG: Duration = Duration::from_secs(10);
    const SHORT: Duration = Duration::from_millis(100);

    fn run<T>(work: impl Future<Output = T>) -> T {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async { tokio::time::timeout(HANG * 2, work).await.unwrap() })
    }

    /// This process, as a socket's other end.
    fn subject() -> Subject {
        let (here, _there) = UnixStream::pair().unwrap();
        Subject::of(&here).unwrap()
    }

    fn question(prompt: bool) -> Question<'static> {
        Question {
            action: "com.ordinpm.gc",
            details: &[("keep", "3"), ("dry_run", "true")],
            prompt,
        }
    }

    /// What a polkit that does `reply` comes to.
    fn answer(reply: Reply, prompt: bool, patience: Duration) -> (Fake, Result<Answer, Error>) {
        let dir = tempfile::tempdir().unwrap();
        let fake = Fake::start(dir.path(), move |_| reply);
        let polkit = Polkit::at(&fake.address, patience);
        let answer = run(polkit.ask(&subject(), &question(prompt), pending()));
        (fake, answer)
    }

    #[test]
    fn it_asks_about_the_process_that_connected() {
        for prompt in [false, true] {
            let (fake, answer) = answer(Reply::Says(true, false), prompt, HANG);
            assert_eq!(answer, Ok(Answer::Yes));
            let asked = fake.asked();
            assert_eq!(asked.pid, std::process::id());
            let me = subject().uid();
            assert_eq!(asked.uid, i32::try_from(me).unwrap());
            assert_eq!(asked.action, "com.ordinpm.gc");
            let details = [("dry_run", "true"), ("keep", "3")];
            let details = details.map(|(k, v)| (k.to_owned(), v.to_owned()));
            assert_eq!(asked.details, details);
            assert_eq!(asked.prompt, prompt);
            // An answered question isn't taken back.
            assert_eq!(fake.rest(), []);
        }
    }

    #[test]
    fn only_a_plain_yes_is_one() {
        for (reply, expected) in [
            (Reply::Says(true, false), Ok(Answer::Yes)),
            (Reply::Says(false, false), Ok(Answer::No)),
            (Reply::Says(false, true), Ok(Answer::NeedsPassword)),
            (Reply::Dismissed, Ok(Answer::Dismissed)),
        ] {
            assert_eq!(answer(reply, false, HANG).1, expected, "{reply:?}");
        }
        for reply in [Reply::Says(true, true), Reply::Garbage] {
            let answer = answer(reply, false, HANG).1;
            assert!(matches!(answer, Err(Error::Unclear(_))), "{answer:?}");
        }
        let failed = answer(Reply::Fails, false, HANG).1.unwrap_err();
        assert!(matches!(failed, Error::Polkit(_)), "{failed:?}");
        assert!(failed.to_string().contains("it broke"), "{failed}");
    }

    #[test]
    fn a_polkit_that_says_nothing_is_not_waited_for() {
        let (fake, answer) = answer(Reply::Nothing, false, SHORT);
        assert_eq!(answer, Err(Error::Late));
        fake.asked();
        assert_eq!(fake.next(), Event::TakenBack("ordin".to_owned()));
    }

    #[test]
    fn a_person_is_waited_for_until_the_caller_gives_up() {
        let dir = tempfile::tempdir().unwrap();
        let fake = Fake::start(dir.path(), |_| Reply::Nothing);
        let polkit = Polkit::at(&fake.address, SHORT);
        let start = Instant::now();
        let give_up = tokio::time::Duration::from_millis(400);
        let answer = run(async {
            let give_up = tokio::time::sleep(give_up);
            polkit.ask(&subject(), &question(true), give_up).await
        });
        assert_eq!(answer, Err(Error::TakenBack));
        // Far longer than polkit has when it asks nobody.
        assert!(start.elapsed() >= give_up, "{:?}", start.elapsed());
        assert!(fake.asked().prompt);
        assert_eq!(fake.next(), Event::TakenBack("ordin".to_owned()));
    }

    #[test]
    fn a_caller_who_has_given_up_asks_nothing() {
        let dir = tempfile::tempdir().unwrap();
        // Nothing ever answers on this bus.
        let _bus = std::os::unix::net::UnixListener::bind(dir.path().join("bus")).unwrap();
        let address = format!("unix:path={}", dir.path().join("bus").display());
        let polkit = Polkit::at(&address, HANG);
        let answer = run(polkit.ask(&subject(), &question(false), ready(())));
        assert_eq!(answer, Err(Error::TakenBack));
        // And one who waits does so no longer than polkit has.
        let polkit = Polkit::at(&address, SHORT);
        let answer = run(polkit.ask(&subject(), &question(true), pending()));
        assert_eq!(answer, Err(Error::Late));
    }

    #[test]
    fn without_a_bus_there_is_no_answer() {
        let dir = tempfile::tempdir().unwrap();
        for address in [
            format!("unix:path={}", dir.path().join("none").display()),
            "nonsense".to_owned(),
        ] {
            let polkit = Polkit::at(&address, HANG);
            let e = run(polkit.ask(&subject(), &question(false), pending())).unwrap_err();
            assert!(matches!(e, Error::Bus(_)), "{e:?}");
            assert!(
                e.to_string()
                    .starts_with("the system bus can't be reached: ")
            );
        }
    }

    #[test]
    fn only_a_connected_unix_socket_has_a_subject() {
        let file = std::fs::File::open("/dev/null").unwrap();
        Subject::of(&file).unwrap_err();
        let tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        Subject::of(&tcp).unwrap_err();
    }
}
