// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! A bus with nothing on it but a polkit that answers as a test says.
//! `ordind`'s tests include this file by path.

use std::collections::HashMap;
use std::future::poll_fn;
use std::os::fd::AsRawFd;
use std::path::Path;
use std::pin::Pin;
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures_core::Stream;
use tokio::net::{UnixListener, UnixStream};
use zbus::Variant;
use zbus::connection::Builder;
use zbus::{Connection, Guid, Message};

/// Long enough that only a hang reaches it.
const HANG: Duration = Duration::from_secs(10);

/// A question, as polkit gets it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Asked {
    pub uid: i32,
    /// The process the pidfd names.
    pub pid: u32,
    pub action: String,
    pub details: Vec<(String, String)>,
    /// Whether a person may be asked.
    pub prompt: bool,
}

/// What it does with one.
#[derive(Clone, Copy, Debug)]
pub enum Reply {
    /// Is it authorized, and is it a challenge.
    Says(bool, bool),
    /// A prompt that was dismissed.
    Dismissed,
    /// An error.
    Fails,
    /// An answer of another type.
    Garbage,
    /// Nothing, until the question is taken back.
    Nothing,
}

/// What happened to it, in order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    Asked(Asked),
    TakenBack(String),
}

type Script = Arc<Mutex<Box<dyn FnMut(&Asked) -> Reply + Send>>>;

pub struct Fake {
    pub address: String,
    events: Receiver<Event>,
}

impl Fake {
    /// A bus whose socket is in `dir`, and whose polkit answers by `script`.
    pub fn start(dir: &Path, script: impl FnMut(&Asked) -> Reply + Send + 'static) -> Self {
        let path = dir.join("bus");
        let address = format!("unix:path={}", path.display());
        let listener = std::os::unix::net::UnixListener::bind(path).unwrap();
        listener.set_nonblocking(true).unwrap();
        let (tell, events) = channel();
        let script: Script = Arc::new(Mutex::new(Box::new(script)));
        // The thread ends with the test's process.
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async {
                let listener = UnixListener::from_std(listener).unwrap();
                while let Ok((stream, _)) = listener.accept().await {
                    tokio::spawn(serve(stream, Arc::clone(&script), tell.clone()));
                }
            });
        });
        Self { address, events }
    }

    /// What happens next.
    pub fn next(&self) -> Event {
        self.events.recv_timeout(HANG).unwrap()
    }

    /// The next question.
    pub fn asked(&self) -> Asked {
        match self.next() {
            Event::Asked(asked) => asked,
            other => panic!("{other:?}"),
        }
    }

    /// What has happened that nobody looked at yet.
    pub fn rest(&self) -> Vec<Event> {
        self.events.try_iter().collect()
    }
}

/// The process `fd` is a pidfd of.
fn pid_of(fd: &impl AsRawFd) -> u32 {
    let info = std::fs::read_to_string(format!("/proc/self/fdinfo/{}", fd.as_raw_fd())).unwrap();
    let pid = info.lines().find_map(|l| l.strip_prefix("Pid:")).unwrap();
    pid.trim().parse().unwrap()
}

fn question(message: &Message) -> Asked {
    type Body<'a> = (
        (&'a str, HashMap<&'a str, Variant<'a>>),
        &'a str,
        HashMap<&'a str, &'a str>,
        u32,
        &'a str,
    );
    let body = message.body();
    let ((kind, subject), action, details, flags, cancellation): Body<'_> =
        body.deserialize().unwrap();
    assert_eq!(kind, "unix-process");
    // polkit ignores what it doesn't know, so a misspelling would too.
    assert_eq!(subject.len(), 2, "{subject:?}");
    assert!(!cancellation.is_empty());
    assert!(flags <= 1);
    let Variant::Fd(process) = &subject["pidfd"] else {
        panic!("{subject:?}");
    };
    let Variant::I32(uid) = subject["uid"] else {
        panic!("{subject:?}");
    };
    let mut details: Vec<_> = details
        .into_iter()
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect();
    details.sort();
    Asked {
        uid,
        pid: pid_of(process),
        action: action.to_owned(),
        details,
        prompt: flags == 1,
    }
}

async fn serve(stream: UnixStream, script: Script, tell: Sender<Event>) {
    // zbus takes the socket itself, and drives it on this runtime.
    let built = Builder::unix_stream(stream.into_std().unwrap())
        .server(Guid::generate())
        .p2p()
        .build_message_stream()
        .await;
    // Whoever asks may leave before they have said hello.
    let Ok(mut messages) = built else { return };
    let bus = Connection::from(&messages);
    while let Some(Ok(message)) = poll_fn(|cx| Pin::new(&mut messages).poll_next(cx)).await {
        let header = message.header();
        let Some(member) = header.member() else {
            continue;
        };
        // An error means they have left.
        let _ = match member.as_str() {
            "Hello" => bus.reply(&header, &":1.1").await,
            "CheckAuthorization" => {
                assert_eq!(
                    header.path().unwrap(),
                    "/org/freedesktop/PolicyKit1/Authority"
                );
                assert_eq!(
                    header.interface().unwrap(),
                    "org.freedesktop.PolicyKit1.Authority"
                );
                assert_eq!(
                    header.destination().unwrap().as_str(),
                    "org.freedesktop.PolicyKit1"
                );
                let asked = question(&message);
                let reply = script.lock().unwrap()(&asked);
                let _ = tell.send(Event::Asked(asked));
                let none = HashMap::<&str, &str>::new();
                match reply {
                    Reply::Says(authorized, challenge) => {
                        bus.reply(&header, &((authorized, challenge, none),)).await
                    }
                    Reply::Dismissed => {
                        let details = HashMap::from([("polkit.dismissed", "true")]);
                        bus.reply(&header, &((false, false, details),)).await
                    }
                    Reply::Fails => {
                        let name = "org.freedesktop.PolicyKit1.Error.Failed";
                        bus.reply_error(&header, name, &"it broke").await
                    }
                    Reply::Garbage => bus.reply(&header, &"yes").await,
                    Reply::Nothing => Ok(()),
                }
            }
            "CancelCheckAuthorization" => {
                let body = message.body();
                let _ = tell.send(Event::TakenBack(body.deserialize().unwrap()));
                bus.reply(&header, &()).await
            }
            _ => Ok(()),
        };
    }
}
