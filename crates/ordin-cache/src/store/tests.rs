// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

use ordin_core::Digest;

use super::*;

#[test]
fn the_file_used_longest_ago_goes_first() {
    let mut index = Index::default();
    for (name, size) in [("a", 1), ("b", 2), ("c", 3)] {
        index.insert(PathBuf::from(name), size);
    }
    assert_eq!(index.total, 6);
    index.touch(Path::new("a"));
    // Touching what isn't kept changes nothing.
    index.touch(Path::new("z"));
    assert_eq!(index.oldest(), Some(PathBuf::from("b")));
    assert_eq!(index.oldest(), Some(PathBuf::from("c")));
    assert_eq!(index.total, 1);
    // Kept again, a file counts once, at its new size.
    index.insert(PathBuf::from("a"), 5);
    assert_eq!(index.total, 5);
    index.remove(Path::new("a"));
    index.remove(Path::new("a"));
    assert_eq!((index.total, index.oldest()), (0, None));
    // Only what is over the limit goes.
    index.insert(PathBuf::from("x"), 3);
    index.insert(PathBuf::from("y"), 3);
    assert_eq!(index.over(6), None);
    assert_eq!(index.over(5), Some(PathBuf::from("x")));
    assert_eq!(index.over(5), None);
    assert_eq!(index.over(0), Some(PathBuf::from("y")));
    assert_eq!(index.over(0), None);
}

#[test]
fn files_named_by_a_digest_are_shared_and_metadata_is_by_repository() {
    let key = "0123456789abcdef0123456789abcdef";
    let object = Served::Object(Digest::blake3(b"x"));
    let root = Served::Metadata {
        version: 1,
        role: "root",
    };
    let object_at = place(key, &object);
    let root_at = place(key, &root);
    assert_eq!(object_at, Path::new("shared").join(object.path()));
    assert_eq!(
        root_at,
        Path::new("repos").join(key).join("metadata/1.root.json")
    );
    assert!(kept(&object_at));
    assert!(kept(&root_at));
    for not in [
        "shared/metadata/1.root.json".to_owned(),
        "shared/stray".to_owned(),
        format!("repos/{key}/{}", object.path()),
        format!("repos/{key}/metadata/timestamp.json"),
        format!("repos/{}/metadata/1.root.json", key.to_uppercase()),
        "repos/short/metadata/1.root.json".to_owned(),
        format!("repos/{key}"),
        "repos".to_owned(),
        "other/x".to_owned(),
    ] {
        assert!(!kept(Path::new(&not)), "{not}");
    }
}
