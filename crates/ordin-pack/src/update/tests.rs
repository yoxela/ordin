// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

use ordin_core::{Account, Digest, Mode};
use ordin_tree::{DIR_MODE, Dir, Entry, FILE_MODE, File as TreeFile, Symlink, Xattrs};

use super::*;

fn entry(path: &str, kind: Kind) -> Entry {
    Entry {
        path: path.parse().unwrap(),
        kind,
    }
}

fn file(path: &str, content: &[u8]) -> Entry {
    file_mode(path, content, FILE_MODE)
}

fn file_mode(path: &str, content: &[u8], mode: Mode) -> Entry {
    entry(
        path,
        Kind::File(TreeFile {
            mode,
            owner: Account::root(),
            group: Account::root(),
            size: content.len() as u64,
            content: Digest::blake3(content),
            fsverity: Digest::new(ordin_core::Algorithm::Sha256, [content.len() as u8; 32]),
            xattrs: Xattrs::new(),
            capabilities: None,
        }),
    )
}

fn dir(path: &str) -> Entry {
    dir_mode(path, DIR_MODE)
}

fn dir_mode(path: &str, mode: Mode) -> Entry {
    entry(
        path,
        Kind::Dir(Dir {
            mode,
            owner: Account::root(),
            group: Account::root(),
            xattrs: Xattrs::new(),
        }),
    )
}

fn link(path: &str, target: &str) -> Entry {
    entry(
        path,
        Kind::Symlink(Symlink {
            target: target.parse().unwrap(),
            owner: Account::root(),
            group: Account::root(),
        }),
    )
}

fn hard(path: &str, target: &str) -> Entry {
    entry(path, Kind::HardLink(target.parse().unwrap()))
}

fn tree(entries: Vec<Entry>) -> Tree {
    Tree::new(entries).unwrap()
}

fn facets(trees: Vec<(&str, Tree)>) -> BTreeMap<Facet, Tree> {
    trees
        .into_iter()
        .map(|(f, t)| (f.parse().unwrap(), t))
        .collect()
}

/// The paths of each facet kept.
fn kept_paths(kept: &BTreeMap<Facet, Kept>) -> Vec<(String, Vec<String>)> {
    kept.iter()
        .map(|(f, k)| {
            let paths = k.tree.entries().iter().map(|e| e.path.as_str().to_owned());
            (f.to_string(), paths.collect())
        })
        .collect()
}

fn removed_paths(removes: &BTreeMap<Facet, Vec<TreePath>>) -> Vec<(String, Vec<String>)> {
    removes
        .iter()
        .map(|(f, p)| (f.to_string(), p.iter().map(ToString::to_string).collect()))
        .collect()
}

fn owned(facet: &str, paths: &[&str]) -> (String, Vec<String>) {
    (
        facet.to_owned(),
        paths.iter().map(|p| (*p).to_owned()).collect(),
    )
}

/// A base with a program, a library linked twice, a symlink and docs.
fn base() -> BTreeMap<Facet, Tree> {
    facets(vec![
        (
            "runtime",
            tree(vec![
                dir("/usr"),
                dir("/usr/bin"),
                file("/usr/bin/prog", b"prog 1"),
                link("/usr/bin/alias", "prog"),
                dir("/usr/lib"),
                file("/usr/lib/libx.so.1", b"libx 1"),
                hard("/usr/lib/libx-link.so.1", "/usr/lib/libx.so.1"),
                dir("/usr/share"),
                dir("/usr/share/old"),
                file("/usr/share/old/data", b"old"),
            ]),
        ),
        (
            "doc",
            tree(vec![
                dir("/usr"),
                dir("/usr/share"),
                dir("/usr/share/doc"),
                file("/usr/share/doc/README", b"read me"),
            ]),
        ),
    ])
}

#[test]
fn nothing_changed_carries_and_removes_nothing() {
    let Delta { kept, removes } = delta(&base(), &base()).unwrap();
    assert!(kept.is_empty());
    assert!(removes.is_empty());
}

#[test]
fn a_changed_file_is_carried_with_the_directories_above_it() {
    let mut new = base();
    let runtime: Facet = "runtime".parse().unwrap();
    let mut entries = new[&runtime].entries().to_vec();
    entries.retain(|e| e.path.as_str() != "/usr/bin/prog");
    entries.push(file("/usr/bin/prog", b"prog 1.1"));
    // A new file, in a new directory.
    entries.push(dir("/usr/share/new"));
    entries.push(file("/usr/share/new/data", b"new data"));
    new.insert(runtime.clone(), tree(entries));
    let Delta { kept, removes } = delta(&base(), &new).unwrap();
    assert_eq!(
        kept_paths(&kept),
        [owned(
            "runtime",
            &[
                "/usr",
                "/usr/bin",
                "/usr/bin/prog",
                "/usr/share",
                "/usr/share/new",
                "/usr/share/new/data"
            ]
        )]
    );
    assert_eq!(kept[&runtime].size, 16);
    // The directories are the new package's, as they are.
    assert_eq!(
        kept[&runtime].tree.get("/usr/bin"),
        new[&runtime].get("/usr/bin")
    );
    assert!(removes.is_empty());
}

#[test]
fn a_changed_directory_or_symlink_is_carried_without_what_is_below() {
    let mut new = base();
    let runtime: Facet = "runtime".parse().unwrap();
    let mut entries = new[&runtime].entries().to_vec();
    entries.retain(|e| !["/usr/share", "/usr/bin/alias"].contains(&e.path.as_str()));
    entries.push(dir_mode("/usr/share", Mode::new(0o750).unwrap()));
    entries.push(link("/usr/bin/alias", "../lib/libx.so.1"));
    new.insert(runtime.clone(), tree(entries));
    let kept = delta(&base(), &new).unwrap().kept;
    assert_eq!(
        kept_paths(&kept),
        [owned(
            "runtime",
            &["/usr", "/usr/bin", "/usr/bin/alias", "/usr/share"]
        )]
    );
    assert_eq!(kept[&runtime].size, 0);
}

#[test]
fn a_hard_link_and_the_file_it_shares_go_together() {
    let runtime: Facet = "runtime".parse().unwrap();
    // The file changes: its link comes with it.
    let mut new = base();
    let mut entries = new[&runtime].entries().to_vec();
    entries.retain(|e| e.path.as_str() != "/usr/lib/libx.so.1");
    entries.push(file("/usr/lib/libx.so.1", b"libx 1.1"));
    new.insert(runtime.clone(), tree(entries));
    let kept = delta(&base(), &new).unwrap().kept;
    assert_eq!(
        kept_paths(&kept),
        [owned(
            "runtime",
            &[
                "/usr",
                "/usr/lib",
                "/usr/lib/libx-link.so.1",
                "/usr/lib/libx.so.1"
            ]
        )]
    );
    // A new link: the file it shares comes with it.
    let mut new = base();
    let mut entries = new[&runtime].entries().to_vec();
    entries.push(hard("/usr/bin/libx", "/usr/lib/libx.so.1"));
    new.insert(runtime.clone(), tree(entries));
    let kept = delta(&base(), &new).unwrap().kept;
    assert_eq!(
        kept_paths(&kept),
        [owned(
            "runtime",
            &[
                "/usr",
                "/usr/bin",
                "/usr/bin/libx",
                "/usr/lib",
                "/usr/lib/libx.so.1"
            ]
        )]
    );
    assert_eq!(kept[&runtime].size, 6);
}

#[test]
fn what_the_base_has_and_the_update_does_not_is_removed() {
    let runtime: Facet = "runtime".parse().unwrap();
    let mut new = base();
    let mut entries = new[&runtime].entries().to_vec();
    entries.retain(|e| !e.path.as_str().starts_with("/usr/share/old"));
    new.insert(runtime.clone(), tree(entries));
    // The docs are gone altogether.
    new.remove(&"doc".parse::<Facet>().unwrap());
    let Delta { kept, removes } = delta(&base(), &new).unwrap();
    assert!(kept.is_empty());
    assert_eq!(
        removed_paths(&removes),
        [
            owned(
                "doc",
                &[
                    "/usr",
                    "/usr/share",
                    "/usr/share/doc",
                    "/usr/share/doc/README"
                ]
            ),
            owned("runtime", &["/usr/share/old", "/usr/share/old/data"]),
        ]
    );
}

#[test]
fn a_file_that_moves_facet_is_removed_from_one_and_carried_in_the_other() {
    let mut new = base();
    let runtime: Facet = "runtime".parse().unwrap();
    let mut entries = new[&runtime].entries().to_vec();
    entries.retain(|e| !e.path.as_str().starts_with("/usr/share/old"));
    new.insert(runtime, tree(entries));
    new.insert(
        "doc".parse().unwrap(),
        tree(vec![
            dir("/usr"),
            dir("/usr/share"),
            dir("/usr/share/doc"),
            file("/usr/share/doc/README", b"read me"),
            dir("/usr/share/old"),
            file("/usr/share/old/data", b"old"),
        ]),
    );
    // And a facet the base hasn't got is carried whole.
    new.insert(
        "debug".parse().unwrap(),
        tree(vec![dir("/usr"), file("/usr/prog.debug", b"debug")]),
    );
    let Delta { kept, removes } = delta(&base(), &new).unwrap();
    assert_eq!(
        kept_paths(&kept),
        [
            owned("debug", &["/usr", "/usr/prog.debug"]),
            owned(
                "doc",
                &[
                    "/usr",
                    "/usr/share",
                    "/usr/share/old",
                    "/usr/share/old/data"
                ]
            ),
        ]
    );
    assert_eq!(
        removed_paths(&removes),
        [owned("runtime", &["/usr/share/old", "/usr/share/old/data"])]
    );
}

#[test]
fn any_path_a_tree_holds_can_be_removed() {
    // Not one of these is a `file:` path; each is a tree's.
    let odd = ["/usr/a b", "/usr/f(x)=[1,2]", "/usr/r\u{e9}sum\u{e9}"];
    let mut entries = vec![dir("/usr"), file("/usr/c", b"c")];
    entries.extend(odd.iter().map(|p| file(p, b"x")));
    let base = facets(vec![("runtime", tree(entries))]);
    let new = facets(vec![(
        "runtime",
        tree(vec![dir("/usr"), file("/usr/c", b"c")]),
    )]);
    let Delta { kept, removes } = delta(&base, &new).unwrap();
    assert!(kept.is_empty());
    let mut expected: Vec<&str> = odd.to_vec();
    expected.sort_unstable();
    assert_eq!(removed_paths(&removes), [owned("runtime", &expected)]);
}
