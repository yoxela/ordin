// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! Reading a repository through a transport other than `ordin-fetch`'s
//! (ORD-430), as the helper that checks a repository for `ordind` does: what
//! it is asked for, and that what it brings is checked whatever it did.

use std::sync::{Arc, Mutex};

use ordin_fetch::{Url, Want};
use ordin_repo::{Each, Key, Pending, Snapshot, Transport};
use ordin_tuf::{Fetch, Fetched};

use super::*;

/// Each mirror is a directory, read as it is.
#[derive(Debug, Default)]
struct Fake {
    mirrors: Vec<(Url, PathBuf)>,
    /// What it brings for these paths, without running their checks.
    lies: BTreeMap<String, Vec<u8>>,
    /// What it was asked, in order.
    asked: Arc<Mutex<Vec<String>>>,
    distrusted: Mutex<Vec<Url>>,
}

impl Fake {
    fn new(dirs: &[&Path]) -> Self {
        let mirrors = dirs
            .iter()
            .zip(["a", "b", "c"])
            .map(|(dir, name)| {
                let url = format!("https://{name}.example/repo/").parse().unwrap();
                (url, dir.to_path_buf())
            })
            .collect();
        Self {
            mirrors,
            ..Self::default()
        }
    }

    fn ask(&self, what: String) {
        self.asked.lock().unwrap().push(what);
    }

    fn asked(&self) -> Vec<String> {
        self.asked.lock().unwrap().clone()
    }

    /// The files asked for below `top`.
    fn files_asked(&self, top: &str) -> Vec<String> {
        self.asked()
            .into_iter()
            .filter_map(|a| a.strip_prefix("file ").map(str::to_owned))
            .filter(|p| p.starts_with(top))
            .collect()
    }

    /// The mirrors, those distrusted last.
    fn order(&self) -> Vec<(Url, PathBuf)> {
        let distrusted = self.distrusted.lock().unwrap().clone();
        let (last, first): (Vec<_>, Vec<_>) = self
            .mirrors
            .iter()
            .cloned()
            .partition(|(url, _)| distrusted.contains(url));
        first.into_iter().chain(last).collect()
    }

    fn file(&self, want: &Want) -> Result<Vec<u8>, Error> {
        self.ask(format!("file {}", want.path));
        for (_, dir) in self.order() {
            if let Some(lie) = self.lies.get(&want.path) {
                return Ok(lie.clone());
            }
            let Ok(bytes) = fs::read(dir.join(&want.path)) else {
                continue;
            };
            if bytes.len() as u64 <= want.max && (want.check)(&bytes).is_ok() {
                return Ok(bytes);
            }
        }
        Err(Error::Repo(format!("{}: no mirror has it", want.path)))
    }
}

/// One mirror's metadata.
#[derive(Debug)]
struct Metadata {
    base: Url,
    dir: PathBuf,
    asked: Arc<Mutex<Vec<String>>>,
}

impl Fetch for Metadata {
    fn fetch<'a>(&'a self, url: &'a Url) -> Fetched<'a> {
        Box::pin(async move {
            let path = url
                .as_str()
                .strip_prefix(self.base.as_str())
                .ok_or_else(|| format!("{url} isn't on {}", self.base))?;
            self.asked
                .lock()
                .unwrap()
                .push(format!("metadata {} {path}", self.base));
            match fs::read(self.dir.join(path)) {
                Ok(bytes) => Ok(Some(bytes)),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
                Err(e) => Err(e.to_string()),
            }
        })
    }
}

impl Transport for Fake {
    fn mirrors(&self) -> Vec<Url> {
        self.order().into_iter().map(|(url, _)| url).collect()
    }

    fn rank(&self) -> Pending<'_, ()> {
        self.ask("rank".to_owned());
        Box::pin(async {})
    }

    fn metadata(&self, mirror: &Url) -> Arc<dyn Fetch> {
        let dir = self
            .mirrors
            .iter()
            .find(|(url, _)| url == mirror)
            .map(|(_, dir)| dir.clone())
            .unwrap();
        Arc::new(Metadata {
            base: mirror.clone(),
            dir,
            asked: Arc::clone(&self.asked),
        })
    }

    fn distrust(&self, mirror: &Url) {
        self.ask(format!("distrust {mirror}"));
        self.distrusted.lock().unwrap().push(mirror.clone());
    }

    fn files<'a>(
        &'a self,
        wants: Vec<Want>,
        each: &'a mut Each<'_>,
    ) -> Pending<'a, Result<(), Error>> {
        Box::pin(async move {
            for (n, want) in wants.iter().enumerate() {
                each(n, self.file(want)?)?;
            }
            Ok(())
        })
    }
}

#[test]
fn a_repository_is_checked_through_any_transport() {
    let repo = two_packages();
    let fake = Fake::new(&[&repo.path]);
    let mut host = Host::new(&repo);
    let checked = host.check_to(&fake, None).unwrap();
    assert_eq!(checked, check(&repo).unwrap());
    let asked = fake.asked();
    assert_eq!(asked.first().map(String::as_str), Some("rank"));
    let base = "https://a.example/repo/";
    for role in ["1.root.json", "timestamp.json"] {
        let path = format!("metadata {base} metadata/{role}");
        assert!(asked.contains(&path), "{path}: {asked:?}");
    }
    assert!(!fake.files_asked("objects/").is_empty());
    assert_eq!(fake.files_asked("chunks/"), [""; 0]);
    assert!(!asked.iter().any(|a| a.starts_with("distrust")));

    // Its contents too.
    host.depth = Depth::Contents;
    let fake = Fake::new(&[&repo.path]);
    assert_eq!(host.check_to(&fake, None).unwrap(), deep(&repo).unwrap());
    assert!(!fake.files_asked("chunks/").is_empty());
}

#[test]
fn what_a_transport_brings_is_checked_whatever_it_did() {
    let repo = two_packages();
    let honest = Fake::new(&[&repo.path]);
    host_checks(&repo, &honest).unwrap();
    let objects = honest.files_asked("objects/");
    let chunks = {
        let deep = Fake::new(&[&repo.path]);
        let mut host = Host::new(&repo);
        host.depth = Depth::Contents;
        host.check_to(&deep, None).unwrap();
        deep.files_asked("chunks/")
    };
    let files = repo.files();
    // An object with one bit changed, and a chunk that is a whole frame of
    // other bytes.
    let mut object = files[&objects[0]].clone();
    object[0] ^= 1;
    let mut chunk = zstd::decode_all(&files[&chunks[0]][..]).unwrap();
    chunk[0] ^= 1;
    let chunk = zstd::bulk::compress(&chunk, 3).unwrap();
    for (path, lie, depth) in [
        (&objects[0], object, Depth::Packages),
        (&chunks[0], chunk, Depth::Contents),
    ] {
        let lying = Fake {
            lies: BTreeMap::from([(path.clone(), lie)]),
            ..Fake::new(&[&repo.path])
        };
        let mut host = Host::new(&repo);
        host.depth = depth;
        let why = host.check_to(&lying, None).unwrap_err().to_string();
        assert!(why.starts_with(&format!("{path}: ")), "{why}");
        assert!(why.contains("isn't the"), "{why}");
    }
}

fn host_checks(repo: &Repo, transport: &dyn Transport) -> Result<Checked, Error> {
    Host::new(repo).check_to(transport, None)
}

#[test]
fn a_mirror_whose_metadata_is_refused_is_passed_over_and_distrusted() {
    let repo = two_packages();
    let top = tempfile::tempdir().unwrap();
    let broken = top.path().join("broken");
    copy_dir(&repo.path, &broken);
    let timestamp = broken.join("metadata/timestamp.json");
    let mut bytes = fs::read(&timestamp).unwrap();
    let at = bytes.len() / 2;
    bytes[at] ^= 1;
    fs::write(&timestamp, bytes).unwrap();

    let fake = Fake::new(&[&broken, &repo.path]);
    let checked = host_checks(&repo, &fake).unwrap();
    let [PassedOver { mirror, why }] = &checked.passed_over[..] else {
        panic!("{:?}", checked.passed_over);
    };
    assert_eq!(mirror, "https://a.example/repo/");
    assert!(!why.is_empty());
    assert_eq!(
        *fake.distrusted.lock().unwrap(),
        ["https://a.example/repo/".parse::<Url>().unwrap()]
    );
    // The good one's metadata verified, and its files came first.
    let asked = fake.asked();
    let b = "metadata https://b.example/repo/ metadata/timestamp.json".to_owned();
    assert!(asked.contains(&b), "{asked:?}");
    assert_eq!(fake.mirrors()[0].as_str(), "https://b.example/repo/");

    // With no mirror whose metadata verifies, each is named.
    let fake = Fake::new(&[&broken, &broken]);
    let why = host_checks(&repo, &fake).unwrap_err().to_string();
    assert!(why.contains("https://a.example/repo/"), "{why}");
    assert!(why.contains("https://b.example/repo/"), "{why}");
}

#[test]
fn a_snapshot_is_opened_and_its_packages_read_through_any_transport() {
    let repo = two_packages();
    let fake = Fake::new(&[&repo.path]);
    let state = tempfile::tempdir().unwrap();
    let snapshot = Snapshot::open(
        &fake,
        None,
        &state.path().join("state"),
        &pin(&repo),
        Freshness::Enforce,
        &repo.sigstore,
    )
    .unwrap();
    // Each role at the version the repository has: one publish after its
    // first.
    let versions = snapshot.versions();
    assert_eq!(
        (
            versions.root,
            versions.targets,
            versions.snapshot,
            versions.timestamp
        ),
        (1, 1, 2, 2)
    );
    let keys = BTreeSet::from([Key::Provides("one".to_owned())]);
    let entries = snapshot
        .closure(keys, |_| Ok::<_, Error>(BTreeSet::new()))
        .unwrap();
    let packages = snapshot.packages(entries.into_values().collect()).unwrap();
    let names: Vec<String> = packages
        .iter()
        .map(|p| p.manifest().name.to_string())
        .collect();
    assert_eq!(names, ["one"]);
    // A plan reads objects alone: no chunk is fetched.
    assert!(!fake.files_asked("objects/").is_empty());
    assert_eq!(fake.files_asked("chunks/"), [""; 0]);
}
