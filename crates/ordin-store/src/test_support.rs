// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! What the store's tests build stores from: packages added as an import
//! would add them, and locks over them.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use ordin_core::{Account, Arch, Digest, Facet};
use ordin_manifest::Manifest;
use ordin_plan::{Lock, Package, Policy};
use ordin_tree::{DIR_MODE, Dir, Entry, FILE_MODE, File, Kind, Tree, Xattrs, file_digests};

use crate::{Store, Verity};

pub(crate) const LICENSE: &[u8] = b"Permission is hereby granted...\n";

pub(crate) struct Setup {
    pub(crate) _dir: tempfile::TempDir,
    pub(crate) path: PathBuf,
    pub(crate) store: Store,
}

pub(crate) fn setup() -> Setup {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("store");
    let store = Store::create(&path, Verity::WhereSupported).unwrap();
    Setup {
        _dir: dir,
        path,
        store,
    }
}

pub(crate) fn facet(name: &str) -> Facet {
    name.parse().unwrap()
}

pub(crate) fn tree(files: &[(&str, &[u8])]) -> Tree {
    let mut entries = vec![Entry {
        path: "/usr".parse().unwrap(),
        kind: Kind::Dir(Dir {
            mode: DIR_MODE,
            owner: Account::root(),
            group: Account::root(),
            xattrs: Xattrs::new(),
        }),
    }];
    for (name, bytes) in files {
        let d = file_digests(*bytes).unwrap();
        entries.push(Entry {
            path: format!("/usr/{name}").parse().unwrap(),
            kind: Kind::File(File {
                mode: FILE_MODE,
                owner: Account::root(),
                group: Account::root(),
                size: d.size,
                content: d.content,
                fsverity: d.fsverity,
                xattrs: Xattrs::new(),
                capabilities: None,
            }),
        });
    }
    Tree::new(entries).unwrap()
}

/// Adds a package named `name` with a runtime and a doc facet, as an
/// import would, and returns its manifest's identity.
pub(crate) fn add_package(
    store: &Store,
    name: &str,
    runtime: &[(&str, &[u8])],
    doc: &[(&str, &[u8])],
) -> Digest {
    let mut facets = Vec::new();
    for (f, files) in [("doc", doc), ("runtime", runtime)] {
        let t = tree(files);
        let bytes = t.to_canonical_bytes().unwrap();
        let digest = t.digest().unwrap();
        store.add_meta(&digest, &bytes).unwrap();
        for (_, content) in files {
            let d = file_digests(*content).unwrap();
            store.add_file(&d, |c| c.write_all(content)).unwrap();
        }
        let size: usize = files.iter().map(|(_, b)| b.len()).sum();
        facets.push(format!(r#""{f}":{{"tree":"{digest}","size":{size}}}"#));
    }
    store.add_meta(&Digest::blake3(LICENSE), LICENSE).unwrap();
    let m = Manifest::from_json(&format!(
        r#"{{"ordin":1,"name":"{name}","version":{{"upstream":"1","release":"1"}},"kind":"base","arch":"x86_64","summary":"A test package","license":{{"spdx":"MIT","texts":{{"MIT":"{}"}}}},"facets":{{{}}}}}"#,
        Digest::blake3(LICENSE),
        facets.join(",")
    ))
    .unwrap();
    let bytes = m.to_canonical_bytes().unwrap();
    let digest = m.digest().unwrap();
    store.add_meta(&digest, &bytes).unwrap();
    store
        .add_signature(&digest, format!("signature of {name}").as_bytes())
        .unwrap();
    digest
}

pub(crate) fn lock(packages: &[(&str, Digest, &[&str])]) -> Lock {
    Lock {
        arch: Arch::X86_64,
        request: Vec::new(),
        snapshot: None,
        policy: Policy::default(),
        packages: packages
            .iter()
            .map(|(name, manifest, facets)| Package {
                name: name.parse().unwrap(),
                version: "1-1".parse().unwrap(),
                arch: Arch::X86_64,
                manifest: *manifest,
                facets: facets.iter().map(|f| facet(f)).collect(),
            })
            .collect(),
        choices: Vec::new(),
        soft: Vec::new(),
    }
}

pub(crate) fn hex(d: &Digest) -> String {
    d.bytes().iter().map(|b| format!("{b:02x}")).collect()
}

pub(crate) fn file_path(root: &Path, content: &[u8]) -> PathBuf {
    let h = hex(&file_digests(content).unwrap().fsverity);
    root.join("objects/files").join(&h[..2]).join(&h[2..])
}

pub(crate) fn meta_path(root: &Path, d: &Digest) -> PathBuf {
    let h = hex(d);
    root.join("objects/meta").join(&h[..2]).join(&h[2..])
}

/// Every path under `root`, sorted.
pub(crate) fn tree_listing(root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut todo = vec![root.to_path_buf()];
    while let Some(dir) = todo.pop() {
        for entry in fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                todo.push(path.clone());
            }
            out.push(path);
        }
    }
    out.sort();
    out
}
