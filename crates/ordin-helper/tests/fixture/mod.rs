// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! Repositories to test the helper's roles against, published as `ordin
//! repo publish` publishes them: shared by the roles' tests, which start
//! the real program confined, and the unit tests, which serve each role in
//! the test process.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, Cursor};
use std::path::{Path, PathBuf};

use jiff::{SignedDuration, Timestamp};
use ordin_archive::{Options as WriteOptions, Package, Source as Open, write};
use ordin_core::{Account, Arch, Digest, Facet, Mode};
use ordin_helper_api::{solve, verify};
use ordin_manifest::Manifest;
use ordin_repo::grants::{Grants, Namespace};
use ordin_repo::{
    Freshness, InitKeys, Lifetimes, LocalDir, OfflineKeys, OnlineKeys, RoleKey, RootPin, Snapshot,
    init, publish_with_bases,
};
use ordin_sign::{SecretKey, TrustedRoot};
use ordin_tree::chunk::ChunkParams;
use ordin_tree::{Dir, Entry, File as TreeFile, Kind, Tree, TreePath, Xattrs, file_digests};

/// A repository with no packages, made as `ordin repo init` makes one
/// in `dir`, and the pin of its first root.
pub(crate) fn repository(dir: &Path) -> Digest {
    repository_of(dir, |_| Vec::new())
}

/// File content by path.
pub(crate) struct Files(pub(crate) BTreeMap<String, Vec<u8>>);

impl Open for Files {
    type Reader = Cursor<Vec<u8>>;
    fn open(&mut self, path: &TreePath, _: &TreeFile) -> io::Result<Self::Reader> {
        Ok(Cursor::new(
            self.0.get(path.as_str()).cloned().unwrap_or_default(),
        ))
    }
}

/// A tree with the file `/usr/lib/NAME` holding `bytes`.
pub(crate) fn tree(name: &str, bytes: &[u8]) -> Tree {
    let dir = |path: &str| Entry {
        path: path.parse().unwrap(),
        kind: Kind::Dir(Dir {
            mode: Mode::new(0o755).unwrap(),
            owner: Account::root(),
            group: Account::root(),
            xattrs: Xattrs::new(),
        }),
    };
    let d = file_digests(bytes).unwrap();
    let file = Entry {
        path: format!("/usr/lib/{name}").parse().unwrap(),
        kind: Kind::File(TreeFile {
            mode: Mode::new(0o644).unwrap(),
            owner: Account::root(),
            group: Account::root(),
            size: d.size,
            content: d.content,
            fsverity: d.fsverity,
            xattrs: Xattrs::new(),
            capabilities: None,
        }),
    };
    Tree::new(vec![dir("/usr"), dir("/usr/lib"), file]).unwrap()
}

/// The `.ordin` file of the package `name` for `arch`, an update at
/// `level` if it isn't 0, with one file of its own, `extra` manifest
/// members (each ending in a comma), signed by `key`.
pub(crate) fn package(name: &str, arch: &str, level: u32, extra: &str, key: &SecretKey) -> Vec<u8> {
    let (kind, update) = match level {
        0 => ("base", String::new()),
        n => ("update", format!(r#","update":{n}"#)),
    };
    let bytes = format!("{name} at level {level}").into_bytes();
    let text = format!("The license of {name}.\n").into_bytes();
    let runtime = tree(name, &bytes);
    let trees = BTreeMap::from([("runtime".parse::<Facet>().unwrap(), runtime.clone())]);
    let manifest = Manifest::from_json(&format!(
        r#"{{"ordin":1,"name":"{name}","version":{{"upstream":"1","release":"1"{update}}},"kind":"{kind}","arch":"{arch}","summary":"A test package","license":{{"spdx":"MIT","texts":{{"MIT":"{}"}}}},{extra}"facets":{{"runtime":{{"tree":"{}","size":{}}}}}}}"#,
        Digest::blake3(&text),
        runtime.digest().unwrap(),
        bytes.len(),
    ))
    .unwrap();
    let signature = key.sign(&manifest.digest().unwrap()).unwrap();
    let spool = tempfile::tempdir().unwrap();
    let mut out = Vec::new();
    write(
        &Package {
            manifest: &manifest,
            trees: &trees,
            licenses: &BTreeMap::from([("MIT".to_owned(), text)]),
            chunking: ChunkParams::new(64, 256, 1024, 256, 1).unwrap(),
            signatures: &[signature],
            bundles: &[],
        },
        &mut Files(BTreeMap::from([(format!("/usr/lib/{name}"), bytes)])),
        &WriteOptions::default(),
        spool.path(),
        &mut out,
    )
    .unwrap();
    out
}

/// A repository made as `ordin repo init` makes one in `dir`, with the
/// packages `packages` makes, signed by the key it is given, published
/// as `ordin repo publish` publishes them; and the pin of its first
/// root.
pub(crate) fn repository_of(
    dir: &Path,
    packages: impl FnOnce(&SecretKey) -> Vec<(&'static str, Vec<u8>)>,
) -> Digest {
    let signer = SecretKey::generate().unwrap();
    let packages = packages(&signer);
    repository_with(dir, &granting(&signer, &["*"]), &packages, None).0
}

/// Grants that let `signer` publish `provides`.
pub(crate) fn granting(signer: &SecretKey, provides: &[&str]) -> Grants {
    Grants::new(vec![Namespace {
        name: "all".to_owned(),
        provides: provides.iter().map(|p| (*p).to_owned()).collect(),
        keys: vec![signer.public_key()],
        identities: Vec::new(),
    }])
    .unwrap()
}

/// A repository made in `dir` with `grants`, and `packages` published
/// into it as `ordin repo publish --bases-in` publishes them if
/// `bases` names another repository's snapshot; the pin of its first
/// root, and its keys.
pub(crate) fn repository_with(
    dir: &Path,
    grants: &Grants,
    packages: &[(&'static str, Vec<u8>)],
    bases: Option<&Snapshot<'_>>,
) -> (Digest, InitKeys) {
    let keys = keys();
    fs::create_dir(dir).unwrap();
    let mut out = LocalDir::create(dir).unwrap();
    init(
        &mut out,
        &keys,
        grants,
        Timestamp::now(),
        &Lifetimes::default(),
    )
    .unwrap();
    if !packages.is_empty() {
        let spool = dir.with_extension("packages");
        fs::create_dir(&spool).unwrap();
        let files: Vec<PathBuf> = packages
            .iter()
            .map(|(name, bytes)| {
                let path = spool.join(format!("{name}.ordin"));
                fs::write(&path, bytes).unwrap();
                path
            })
            .collect();
        let online = OnlineKeys {
            index: keys.index.clone(),
            snapshot: keys.snapshot.clone(),
            timestamp: keys.timestamp.clone(),
        };
        publish_with_bases(
            &mut out,
            &files,
            &online,
            &TrustedRoot::public_good().unwrap(),
            soon(2),
            &Lifetimes::default(),
            bases,
        )
        .unwrap();
    }
    let root = fs::read(dir.join("metadata/1.root.json")).unwrap();
    (RootPin::of(&root).to_string().parse().unwrap(), keys)
}

/// A key of its own for each role.
pub(crate) fn keys() -> InitKeys {
    let role = || RoleKey::new(SecretKey::generate().unwrap());
    InitKeys {
        root: OfflineKeys::one(role()),
        targets: OfflineKeys::one(role()),
        index: role(),
        snapshot: role(),
        timestamp: role(),
    }
}

/// A time `seconds` from now.
pub(crate) fn soon(seconds: i64) -> Timestamp {
    Timestamp::now()
        .checked_add(SignedDuration::from_secs(seconds))
        .unwrap()
}

/// A repository where `web` needs `lib`, which has an update; `arm`,
/// for another machine, needs `deep`; and `lonely` is needed by
/// nothing.
pub(crate) fn related(dir: &Path) -> Digest {
    repository_of(dir, |key| {
        vec![
            (
                "web",
                package("web", "x86_64", 0, r#""requires":["lib"],"#, key),
            ),
            ("lib", package("lib", "x86_64", 0, "", key)),
            ("lib-u1", package("lib", "x86_64", 1, "", key)),
            (
                "arm",
                package(
                    "arm",
                    "aarch64",
                    0,
                    r#""provides":["cap:arm"],"requires":["deep"],"#,
                    key,
                ),
            ),
            ("deep", package("deep", "noarch", 0, "", key)),
            ("lonely", package("lonely", "x86_64", 0, "", key)),
        ]
    })
}

/// The request for `requires` on x86_64, with no soft dependencies.
pub(crate) fn asking(requires: &[&str]) -> verify::Ask {
    verify::Ask {
        arch: Arch::X86_64,
        requires: requires.iter().map(|r| (*r).to_owned()).collect(),
        soft: false,
    }
}

/// The snapshot of the repository in `repo`, read from its directory
/// with the root `pin` names, as a host that reads it itself sees it.
pub(crate) fn direct<'s>(
    repo: &Path,
    state: &Path,
    pin: Digest,
    sigstore: &'s TrustedRoot,
) -> Snapshot<'s> {
    let pin = pin.to_string().parse().unwrap();
    Snapshot::open_local(repo, state, &pin, Freshness::Enforce, sigstore).unwrap()
}

/// What `ask` asks the solver, as `ordin resolve` asks it.
pub(crate) fn resolving(ask: &verify::Ask) -> ordin_solve::Request {
    let requires = ask.requires.iter().map(|r| r.parse().unwrap()).collect();
    let mut request = ordin_solve::Request::new(ask.arch, requires);
    request.soft = ask.soft;
    request
}

/// The problem of `ask` against `snapshot`, which frees nothing.
pub(crate) fn problem(ask: verify::Ask, snapshot: &Snapshot<'_>) -> solve::Problem {
    solve::Problem {
        ask,
        snapshot: solve::Snapshot {
            name: snapshot.name().to_owned(),
            index: snapshot.digest(),
        },
        free: BTreeSet::new(),
    }
}

/// The canonical bytes of a lock on `arch` that installs nothing: what is
/// installed before a first install.
pub(crate) fn nothing_installed(arch: Arch) -> Vec<u8> {
    let lock = ordin_plan::Lock {
        arch,
        request: Vec::new(),
        snapshot: None,
        policy: ordin_plan::Policy::default(),
        packages: Vec::new(),
        choices: Vec::new(),
        soft: Vec::new(),
    };
    lock.to_canonical_bytes().unwrap()
}

/// A vendor's two repositories (ORD-341): its bases, `web` and `lib`,
/// with `lib`'s first update, in one; and in the other, which grants
/// the vendor only their names, `lib`'s first and second updates and
/// `web`'s first.
pub(crate) struct Paired {
    pub(crate) bases: PathBuf,
    pub(crate) bases_pin: Digest,
    pub(crate) updates: PathBuf,
    pub(crate) updates_pin: Digest,
    pub(crate) updates_keys: InitKeys,
    pub(crate) vendor: SecretKey,
}

pub(crate) fn paired(top: &Path) -> Paired {
    let vendor = SecretKey::generate().unwrap();
    let bases = top.join("bases");
    let (bases_pin, _) = repository_with(
        &bases,
        &granting(&vendor, &["*"]),
        &[
            (
                "web",
                package("web", "x86_64", 0, r#""requires":["lib"],"#, &vendor),
            ),
            ("lib", package("lib", "x86_64", 0, "", &vendor)),
            ("lib-u1", package("lib", "x86_64", 1, "", &vendor)),
        ],
        None,
    );
    let state = tempfile::tempdir().unwrap();
    let sigstore = TrustedRoot::public_good().unwrap();
    let of = direct(&bases, state.path(), bases_pin, &sigstore);
    let updates = top.join("updates");
    let (updates_pin, updates_keys) = repository_with(
        &updates,
        &granting(&vendor, &["lib", "web"]),
        &[
            ("lib-u1", package("lib", "x86_64", 1, "", &vendor)),
            ("lib-u2", package("lib", "x86_64", 2, "", &vendor)),
            ("web-u1", package("web", "x86_64", 1, "", &vendor)),
        ],
        Some(&of),
    );
    Paired {
        bases,
        bases_pin,
        updates,
        updates_pin,
        updates_keys,
        vendor,
    }
}

/// Every file below `dir`, by its path there.
pub(crate) fn paths(dir: &Path) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let mut dirs = vec![dir.to_owned()];
    while let Some(at) = dirs.pop() {
        for entry in fs::read_dir(&at).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                dirs.push(path);
            } else {
                let name = path.strip_prefix(dir).unwrap().to_str().unwrap();
                out.insert(name.to_owned());
            }
        }
    }
    out
}
