// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 The Ordin Authors

use super::*;

fn stat(mode: u16) -> Stat {
    Stat {
        mode,
        ..Stat::default()
    }
}

#[test]
fn a_tree_is_checked_as_it_is_built() {
    let mut fs = FileSystem::new(stat(0o755)).unwrap();
    fs.add_dir("/bin", stat(0o755)).unwrap();
    assert_eq!(
        fs.add_dir("/bin", stat(0o755)),
        Err(Error::Exists("/bin".to_owned()))
    );
    assert_eq!(
        fs.add_dir("/", stat(0o755)),
        Err(Error::Exists("/".to_owned()))
    );
    for bad in ["bin", "/a//b", "/a/.", "/a/..", "/a\0b", ""] {
        assert_eq!(
            fs.add_dir(bad, stat(0o755)),
            Err(Error::BadPath(bad.to_owned())),
            "{bad:?}"
        );
    }
    let long = format!("/{}", "x".repeat(MAX_NAME + 1));
    assert_eq!(
        fs.add_dir(&long, stat(0o755)),
        Err(Error::BadPath(long.clone()))
    );
    assert!(fs.add_dir(&long[..=MAX_NAME], stat(0o755)).is_ok());
    assert_eq!(
        fs.add_dir("/none/x", stat(0o755)),
        Err(Error::NoParent("/none/x".to_owned()))
    );
    let file = fs
        .add_leaf("/bin/sh", stat(0o755), Content::Inline(b"#!".to_vec()))
        .unwrap();
    assert_eq!(
        fs.add_dir("/bin/sh/x", stat(0o755)),
        Err(Error::NoParent("/bin/sh/x".to_owned()))
    );
    assert_eq!(
        fs.add_dir("/x", stat(0o10_755)),
        Err(Error::BadMode("/x".to_owned(), 0o10_755))
    );
    assert_eq!(
        fs.add_leaf(
            "/big",
            stat(0o644),
            Content::Inline(vec![0; MAX_INLINE + 1])
        ),
        Err(Error::TooLargeInline("/big".to_owned(), MAX_INLINE + 1))
    );
    assert!(
        fs.add_leaf("/max", stat(0o644), Content::Inline(vec![0; MAX_INLINE]))
            .is_ok()
    );
    let object = |size| Content::Object {
        fsverity: [0; 32],
        size,
    };
    assert_eq!(
        fs.add_leaf("/huge", stat(0o644), object(MAX_SIZE + 1)),
        Err(Error::TooLargeFile("/huge".to_owned(), MAX_SIZE + 1))
    );
    assert!(fs.add_leaf("/huge", stat(0o644), object(MAX_SIZE)).is_ok());
    assert_eq!(MAX_SIZE, 9_007_199_254_740_991);
    // An empty object is an empty file.
    let empty = fs.add_leaf("/empty", stat(0o644), object(0)).unwrap();
    assert_eq!(
        fs.leaves[empty.0].content,
        LeafContent::User(Content::Inline(Vec::new()))
    );
    for target in [Vec::new(), vec![b'a'; MAX_SYMLINK + 1], b"a\0b".to_vec()] {
        assert_eq!(
            fs.add_leaf("/l", stat(0o777), Content::Symlink(target)),
            Err(Error::BadSymlink("/l".to_owned()))
        );
    }
    assert!(
        fs.add_leaf("/l", stat(0o777), Content::Symlink(vec![b'a'; MAX_SYMLINK]))
            .is_ok()
    );
    fs.add_link("/bin/sh2", file).unwrap();
    assert_eq!(
        fs.add_link("/x", LeafId(99)),
        Err(Error::NoSuchFile("/x".to_owned()))
    );
    assert_eq!(
        fs.add_link("/bin/sh2", file),
        Err(Error::Exists("/bin/sh2".to_owned()))
    );
}

#[test]
fn extended_attributes_are_checked() {
    let with = |name: &[u8], value: Vec<u8>| Stat {
        mode: 0o644,
        xattrs: BTreeMap::from([(name.to_vec(), value)]),
        ..Stat::default()
    };
    let mut fs = FileSystem::new(stat(0o755)).unwrap();
    let cases: [(&[u8], Vec<u8>, &str); 4] = [
        (b"", Vec::new(), "bad name"),
        (b"user.a\0b", Vec::new(), "bad name"),
        (b"user.x", vec![0; MAX_XATTR_VALUE + 1], "value too large"),
        // Escaped, the name gains "overlay.": too long once stored.
        (
            &[b"trusted.overlay.".as_slice(), &[b'x'; 240]].concat(),
            Vec::new(),
            "bad name",
        ),
    ];
    for (name, value, why) in cases {
        let shown = String::from_utf8_lossy(name).into_owned();
        assert_eq!(
            fs.add_dir("/d", with(name, value)),
            Err(Error::BadXattr("/d".to_owned(), shown, why))
        );
    }
    let suffix = [b"user.".as_slice(), &[b'x'; MAX_NAME]].concat();
    assert!(
        fs.add_dir("/ok", with(&suffix, vec![0; MAX_XATTR_VALUE]))
            .is_ok()
    );
    // As many as allowed.
    let most = Stat {
        mode: 0o644,
        xattrs: (0..MAX_XATTRS)
            .map(|i| (format!("user.{i}").into_bytes(), Vec::new()))
            .collect(),
        ..Stat::default()
    };
    assert!(FileSystem::new(most).is_ok());
    let many = Stat {
        mode: 0o644,
        xattrs: (0..=MAX_XATTRS)
            .map(|i| (format!("user.{i}").into_bytes(), Vec::new()))
            .collect(),
        ..Stat::default()
    };
    assert_eq!(
        FileSystem::new(many),
        Err(Error::BadXattr(
            "/".to_owned(),
            String::new(),
            "too many extended attributes"
        ))
    );
}

#[test]
fn the_same_tree_gives_the_same_image() {
    let mut fs = FileSystem::new(stat(0o755)).unwrap();
    fs.add_dir("/bin", stat(0o755)).unwrap();
    fs.add_leaf("/bin/a", stat(0o644), Content::Inline(b"hello".to_vec()))
        .unwrap();
    let image = fs.write().unwrap();
    assert_eq!(image, fs.clone().write().unwrap());
    assert_eq!(image.len() % format::BLOCK_SIZE, 0);
    assert_eq!(&image[1024..1028], &0xE0F5_E1E2u32.to_le_bytes());
}
