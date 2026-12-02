// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! Every image the writer makes is byte for byte what C `mkcomposefs`
//! (composefs 1.0.8, `--min-version=1`) makes of the same tree.
//!
//! Each case is a list of entries. It becomes a [`FileSystem`] to write
//! and a composefs dump file, kept as the insta snapshot
//! `tests/data/<case>.snap`, from which `mkcomposefs` made
//! `tests/data/<case>.erofs` (see `tests/data/README.md`).

#[cfg(test)]
mod golden {
    use std::collections::BTreeMap;
    use std::fmt::Write as _;

    use ordin_composefs::{Content, FileSystem, LeafId, Stat};

    #[derive(Clone)]
    enum What {
        Dir,
        /// A file or symlink; entries with the same number are one file.
        Leaf(usize, Content),
    }

    #[derive(Clone)]
    struct Item {
        path: String,
        stat: Stat,
        what: What,
    }

    fn stat(mode: u16, uid: u32, gid: u32, xattrs: &[(&[u8], &[u8])]) -> Stat {
        Stat {
            mode,
            uid,
            gid,
            xattrs: xattrs
                .iter()
                .map(|(k, v)| (k.to_vec(), v.to_vec()))
                .collect(),
        }
    }

    fn dir(path: &str) -> Item {
        Item {
            path: path.to_owned(),
            stat: stat(0o755, 0, 0, &[]),
            what: What::Dir,
        }
    }

    fn leaf(path: &str, id: usize, mode: u16, content: Content) -> Item {
        Item {
            path: path.to_owned(),
            stat: stat(mode, 0, 0, &[]),
            what: What::Leaf(id, content),
        }
    }

    fn inline(path: &str, id: usize, data: &[u8]) -> Item {
        leaf(path, id, 0o644, Content::Inline(data.to_vec()))
    }

    fn object(path: &str, id: usize, seed: u8, size: u64) -> Item {
        let mut fsverity = [0u8; 32];
        for (i, b) in fsverity.iter_mut().enumerate() {
            *b = seed.wrapping_mul(31).wrapping_add(i as u8 * 7);
        }
        leaf(path, id, 0o644, Content::Object { fsverity, size })
    }

    fn symlink(path: &str, id: usize, target: &[u8]) -> Item {
        leaf(path, id, 0o777, Content::Symlink(target.to_vec()))
    }

    /// The path's names, for sorting depth first.
    fn names(path: &str) -> Vec<&str> {
        path.split('/').filter(|n| !n.is_empty()).collect()
    }

    /// The root and the items, sorted depth first, as a [`FileSystem`].
    fn build(root: &Stat, items: &[Item]) -> FileSystem {
        let mut fs = FileSystem::new(root.clone()).unwrap();
        let mut leaves: BTreeMap<usize, LeafId> = BTreeMap::new();
        for item in sorted(items) {
            match &item.what {
                What::Dir => fs.add_dir(&item.path, item.stat.clone()).unwrap(),
                What::Leaf(id, content) => match leaves.get(id) {
                    Some(leaf) => fs.add_link(&item.path, *leaf).unwrap(),
                    None => {
                        let leaf = fs
                            .add_leaf(&item.path, item.stat.clone(), content.clone())
                            .unwrap();
                        leaves.insert(*id, leaf);
                    }
                },
            }
        }
        fs
    }

    fn sorted(items: &[Item]) -> Vec<&Item> {
        let mut out: Vec<&Item> = items.iter().collect();
        out.sort_by(|a, b| names(&a.path).cmp(&names(&b.path)));
        out
    }

    /// A field of a dump file, escaped: backslashes, and bytes outside
    /// printable ASCII, and `=` in an attribute's name.
    fn escape(bytes: &[u8], key: bool) -> String {
        if bytes == b"-" {
            return "\\x2d".to_owned();
        }
        let mut out = String::new();
        for &b in bytes {
            if b == b'\\' {
                out.push_str("\\\\");
            } else if !(0x21..0x7f).contains(&b) || (key && b == b'=') {
                write!(out, "\\x{b:02x}").unwrap();
            } else {
                out.push(char::from(b));
            }
        }
        out
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn xattrs(stat: &Stat) -> String {
        stat.xattrs
            .iter()
            .map(|(k, v)| format!(" {}={}", escape(k, true), escape(v, false)))
            .collect()
    }

    /// The dump file of the root and the items.
    fn dump(root: &Stat, items: &[Item]) -> String {
        let items = sorted(items);
        let subdirs = |path: &str| {
            let depth = names(path).len();
            items
                .iter()
                .filter(|i| {
                    matches!(i.what, What::Dir)
                        && names(&i.path).len() == depth + 1
                        && names(&i.path).starts_with(&names(path))
                })
                .count()
        };
        let mut first: BTreeMap<usize, &str> = BTreeMap::new();
        let mut links: BTreeMap<usize, usize> = BTreeMap::new();
        for item in &items {
            if let What::Leaf(id, _) = item.what {
                *links.entry(id).or_default() += 1;
            }
        }
        let mut out = format!(
            "/ 0 {:o} {} {} {} 0 0.0 - - -{}\n",
            0o040_000 | u32::from(root.mode),
            2 + subdirs("/"),
            root.uid,
            root.gid,
            xattrs(root)
        );
        for item in &items {
            let path = escape(item.path.as_bytes(), false);
            let s = &item.stat;
            match &item.what {
            What::Dir => writeln!(
                out,
                "{path} 0 {:o} {} {} {} 0 0.0 - - -{}",
                0o040_000 | u32::from(s.mode),
                2 + subdirs(&item.path),
                s.uid,
                s.gid,
                xattrs(s)
            ),
            What::Leaf(id, content) => {
                let nlink = links[id];
                let (size, kind, payload, data, digest) = match content {
                    Content::Inline(d) if d.is_empty() => {
                        (0, 0o100_000, "-".to_owned(), "-".to_owned(), "-".to_owned())
                    }
                    Content::Inline(d) => (
                        d.len() as u64,
                        0o100_000,
                        "-".to_owned(),
                        escape(d, false),
                        "-".to_owned(),
                    ),
                    Content::Object { fsverity, size } => {
                        let h = hex(fsverity);
                        (
                            *size,
                            0o100_000,
                            format!("{}/{}", &h[..2], &h[2..]),
                            "-".to_owned(),
                            h,
                        )
                    }
                    Content::Symlink(t) => (
                        t.len() as u64,
                        0o120_000,
                        escape(t, false),
                        "-".to_owned(),
                        "-".to_owned(),
                    ),
                };
                match first.get(id) {
                    Some(target) => writeln!(
                        out,
                        "{path} {size} @{:o} {nlink} {} {} 0 0.0 {} {data} {digest}{}",
                        kind | u32::from(s.mode),
                        s.uid,
                        s.gid,
                        escape(target.as_bytes(), false),
                        xattrs(s)
                    ),
                    None => {
                        first.insert(*id, &item.path);
                        writeln!(
                            out,
                            "{path} {size} {:o} {nlink} {} {} 0 0.0 {payload} {data} {digest}{}",
                            kind | u32::from(s.mode),
                            s.uid,
                            s.gid,
                            xattrs(s)
                        )
                    }
                }
            }
        }
        .unwrap();
        }
        out
    }

    /// A case's golden image.
    macro_rules! golden {
        ($case:literal) => {
            include_bytes!(concat!("data/", $case, ".erofs"))
        };
    }

    fn check(case: &str, golden: &[u8], root: &Stat, items: &[Item]) {
        let text = dump(root, items);
        insta::with_settings!({
            snapshot_path => "data",
            prepend_module_to_snapshot => false,
            omit_expression => true,
        }, {
            insta::assert_snapshot!(case, text);
        });
        let image = build(root, items).write().unwrap();
        if image != golden {
            let at = image
                .iter()
                .zip(golden)
                .position(|(a, b)| a != b)
                .unwrap_or(image.len().min(golden.len()));
            panic!(
                "{case}: differs from mkcomposefs at byte {at} (0x{at:x}); ours {} bytes, theirs {}",
                image.len(),
                golden.len()
            );
        }
    }

    fn root() -> Stat {
        stat(0o755, 0, 0, &[])
    }

    #[test]
    fn empty() {
        check("empty", golden!("empty"), &root(), &[]);
    }

    #[test]
    fn basic() {
        check(
            "basic",
            golden!("basic"),
            &root(),
            &[
                dir("/bin"),
                dir("/lib"),
                dir("/share"),
                dir("/share/doc"),
                inline("/bin/hello", 1, b"#!/bin/sh\necho hello\n"),
                inline("/share/doc/empty", 2, b""),
                inline("/share/doc/max", 3, &[b'x'; 64]),
                object("/bin/big", 4, 1, 65),
                object("/lib/libc.so.6", 5, 2, 2_000_000),
                symlink("/lib/libc.so", 6, b"libc.so.6"),
                symlink("/bin/sh", 7, b"/usr/bin/dash"),
            ],
        );
    }

    #[test]
    fn owners_and_modes() {
        let mut items = vec![
            dir("/d"),
            inline("/d/setuid", 1, b"x"),
            inline("/d/games", 2, b"y"),
            inline("/d/big-uid", 3, b"z"),
            object("/d/big-gid", 4, 3, 10_000),
            dir("/tmp"),
        ];
        items[1].stat = stat(0o4755, 0, 0, &[]);
        items[2].stat = stat(0o2755, 0, 60, &[]);
        items[3].stat = stat(0o644, 70_000, 0, &[]);
        items[4].stat = stat(0o600, 1000, 100_000, &[]);
        items[5].stat = stat(0o1777, 0, 0, &[]);
        check("owners", golden!("owners"), &stat(0o755, 0, 0, &[]), &items);
    }

    #[test]
    fn extended_attributes() {
        let cap: &[u8] = &[1, 0, 0, 2, 0, 32, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let mut items = vec![
            dir("/a"),
            inline("/a/one", 1, b"1"),
            inline("/a/two", 2, b"2"),
            object("/a/ping", 3, 9, 70_000),
            inline("/a/escaped", 4, b"e"),
            dir("/b"),
            inline("/a/acl", 5, b"acl"),
        ];
        // user::rwx, group::r-x, other::r-x.
        let acl: Vec<u8> = [
            &2u32.to_le_bytes()[..],
            &[1, 0, 7, 0, 255, 255, 255, 255],
            &[4, 0, 5, 0, 255, 255, 255, 255],
            &[32, 0, 5, 0, 255, 255, 255, 255],
        ]
        .concat();
        items[6].stat = stat(0o755, 0, 0, &[(b"system.posix_acl_access", &acl)]);
        items[1].stat = stat(
            0o644,
            0,
            0,
            &[(b"user.mime", b"text/plain"), (b"user.only", b"1")],
        );
        items[2].stat = stat(
            0o644,
            0,
            0,
            &[(b"user.mime", b"text/plain"), (b"user.x=y", b"a b")],
        );
        items[3].stat = stat(0o755, 0, 0, &[(b"security.capability", cap)]);
        items[4].stat = stat(0o644, 0, 0, &[(b"trusted.overlay.redirect", b"/nowhere")]);
        items[5].stat = stat(0o755, 0, 0, &[(b"user.mime", b"text/plain")]);
        let root = stat(
            0o755,
            0,
            0,
            &[(b"security.selinux", b"system_u:object_r:usr_t:s0\0")],
        );
        check("xattrs", golden!("xattrs"), &root, &items);
    }

    #[test]
    fn hard_links() {
        check(
            "links",
            golden!("links"),
            &root(),
            &[
                dir("/a"),
                dir("/b"),
                dir("/b/c"),
                inline("/a/x", 1, b"one"),
                inline("/a/y", 1, b"one"),
                object("/b/c/big", 2, 4, 100_000),
                object("/a/big", 2, 4, 100_000),
                object("/b/big", 2, 4, 100_000),
                symlink("/b/c/l1", 3, b"target"),
                symlink("/a/l2", 3, b"target"),
            ],
        );
    }

    #[test]
    fn large_directories() {
        let mut items = vec![dir("/many"), dir("/half")];
        for i in 0..400 {
            let name = format!("/many/{}-{i}", "n".repeat(i % 37));
            items.push(inline(&name, 1000 + i, b"x"));
        }
        // Just over half a block of entries: a block of its own.
        for i in 0..90 {
            items.push(inline(&format!("/half/f{i:04}"), 2000 + i, b"y"));
        }
        check("large-dirs", golden!("large-dirs"), &root(), &items);
    }

    #[test]
    fn long_symlinks() {
        let mut items = vec![dir("/l")];
        for (i, len) in [1, 100, 1000, 2000, 2047, 2048, 3000, 4000, 4030, 4050, 4095]
            .iter()
            .enumerate()
        {
            items.push(symlink(
                &format!("/l/s{i:02}"),
                i,
                &vec![b'a' + (i as u8); *len],
            ));
        }
        // Moved to a data block, with an attribute.
        // At 4,060 bytes, its attributes decide that it moves.
        let mut tagged = symlink("/l/tagged", 99, &[b'z'; 4060]);
        tagged.stat = stat(0o777, 0, 0, &[(b"user.k", b"v")]);
        items.push(tagged);
        check("symlinks", golden!("symlinks"), &root(), &items);
    }

    #[test]
    fn object_sizes() {
        let mut items = vec![dir("/o")];
        for (i, size) in [
            0u64,
            1,
            65,
            4095,
            4096,
            4097,
            1 << 20,
            (1 << 32) - 1,
            1 << 32,
            (1 << 43) + 1,
            1 << 44,
            (1 << 52) + 5,
            (1 << 53) - 1,
        ]
        .iter()
        .enumerate()
        {
            items.push(object(&format!("/o/f{i:02}"), i, i as u8, *size));
        }
        check("objects", golden!("objects"), &root(), &items);
    }

    #[test]
    fn deep_and_odd_names() {
        let mut items = Vec::new();
        let mut path = String::new();
        for i in 0..20 {
            path.push_str(&format!("/d{i}"));
            items.push(dir(&path));
        }
        items.push(inline(&format!("{path}/leaf"), 1, b"deep"));
        items.push(dir("/odd"));
        for (i, name) in ["a b", "x=y", "back\\slash", "new\nline", "é", "-", "0a"]
            .iter()
            .enumerate()
        {
            items.push(inline(&format!("/odd/{name}"), 10 + i, name.as_bytes()));
        }
        // A name the whiteout stubs would use: the stub is left out.
        items.push(inline("/0a", 100, b"mine"));
        check("names", golden!("names"), &root(), &items);
    }

    #[test]
    fn symlinks_whose_inodes_cross_blocks() {
        let mut items = vec![dir("/l")];
        for i in 0..60usize {
            // Every tenth too long to stay inline.
            let len = if i % 10 == 7 {
                4080
            } else {
                600 + (i * 37) % 1400
            };
            items.push(symlink(
                &format!("/l/s{i:02}"),
                i,
                &vec![b'a' + (i % 26) as u8; len],
            ));
        }
        check("symlink-pack", golden!("symlink-pack"), &root(), &items);
    }

    #[test]
    fn chunk_indexes_that_cross_blocks() {
        let mut items = vec![dir("/o")];
        for (i, chunks) in [
            10u64, 200, 500, 300, 700, 900, 1000, 1010, 1020, 800, 600, 100,
        ]
        .iter()
        .enumerate()
        {
            items.push(object(
                &format!("/o/f{i:02}"),
                i,
                i as u8,
                ((chunks - 1) << 43) + 1,
            ));
            items.push(inline(&format!("/o/g{i:02}"), 100 + i, &vec![b'x'; i * 5]));
        }
        // 1,024 chunks, and attributes of 192 bytes: the index fills the
        // rest of a block exactly, so it stays inline.
        let mut full = object("/o/full", 200, 99, (1023 << 43) + 1);
        full.stat = stat(0o644, 0, 0, &[(b"user.a", &[b'v'; 31])]);
        items.push(full);
        check("object-tails", golden!("object-tails"), &root(), &items);
    }

    #[test]
    fn a_directory_of_exactly_half_a_block() {
        // "." and ".." are 27 bytes, and 43 entries of 47: 2,048 in all,
        // which stays inline.
        let mut items = vec![dir("/d")];
        for i in 0..43 {
            items.push(inline(&format!("/d/{i:0>35}"), i, b"x"));
        }
        check("dir-2048", golden!("dir-2048"), &root(), &items);
    }

    #[test]
    fn inodes_of_every_small_size() {
        let mut items = vec![dir("/p")];
        for i in 1..=300usize {
            items.push(symlink(&format!("/p/s{i:03}"), i, &vec![b'a'; i]));
            items.push(inline(
                &format!("/p/f{i:03}"),
                1000 + i,
                &vec![b'b'; i % 64 + 1],
            ));
        }
        check("packing", golden!("packing"), &root(), &items);
    }

    /// Leaves of one kind and size, in one directory.
    fn row(n: usize, leaf: impl Fn(&str, usize) -> Item) -> Vec<Item> {
        let mut items = vec![dir("/p")];
        items.extend((0..n).map(|i| leaf(&format!("/p/e{i:03}"), i)));
        items
    }

    #[test]
    fn an_inline_symlink_that_ends_on_a_block() {
        // Found by search: one of these ends exactly at a block's end, so
        // the next starts at a block.
        let items = row(35, |p, i| symlink(p, i, &[b'a'; 32]));
        check("exact-symlink", golden!("exact-symlink"), &root(), &items);
    }

    #[test]
    fn an_inline_symlink_with_attributes_near_a_blocks_end() {
        // Found by search: one of these needs its attributes counted to
        // be moved to the next block.
        let items = row(37, |p, i| {
            let mut l = symlink(p, i, b"a");
            l.stat = stat(0o777, 0, 0, &[(b"user.k", b"v")]);
            l
        });
        check(
            "exact-symlink-xattr",
            golden!("exact-symlink-xattr"),
            &root(),
            &items,
        );
    }

    #[test]
    fn an_inline_file_that_ends_on_a_block() {
        // Found by search: one of these has exactly its 32 bytes left in
        // its block.
        let items = row(35, |p, i| inline(p, i, &[b'b'; 32]));
        check("exact-inline", golden!("exact-inline"), &root(), &items);
    }

    /// A deterministic pseudo-random tree.
    fn random(seed: u64, n: usize) -> Vec<Item> {
        let mut state = seed;
        let mut next = move |m: u64| {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            (state >> 33) % m
        };
        let mut dirs = vec![String::new()];
        let mut items = Vec::new();
        let mut leaves: Vec<(usize, Content, Stat)> = Vec::new();
        for i in 0..n {
            let parent = dirs[next(dirs.len() as u64) as usize].clone();
            let path = format!("{parent}/e{i}");
            let mut s = stat(
                [0o644, 0o755, 0o600, 0o4755][next(4) as usize],
                [0, 0, 1000, 70_000][next(4) as usize],
                [0, 0, 100][next(3) as usize],
                &[],
            );
            if next(4) == 0 {
                s.xattrs.insert(
                    format!("user.k{}", next(3)).into_bytes(),
                    format!("v{}", next(2)).into_bytes(),
                );
            }
            let item = match next(7) {
                0 | 1 => {
                    dirs.push(path.clone());
                    Item {
                        path,
                        stat: s,
                        what: What::Dir,
                    }
                }
                2 => {
                    let data = vec![b'a' + next(26) as u8; next(65) as usize];
                    leaves.push((i, Content::Inline(data.clone()), s.clone()));
                    Item {
                        path,
                        stat: s,
                        what: What::Leaf(i, Content::Inline(data)),
                    }
                }
                3 => {
                    let target = vec![b'/'; 1 + next(300) as usize];
                    s.mode = 0o777;
                    Item {
                        path,
                        stat: s,
                        what: What::Leaf(i, Content::Symlink(target)),
                    }
                }
                4 if !leaves.is_empty() => {
                    let (id, content, s) = leaves[next(leaves.len() as u64) as usize].clone();
                    Item {
                        path,
                        stat: s,
                        what: What::Leaf(id, content),
                    }
                }
                _ => {
                    let mut fsverity = [0u8; 32];
                    for b in &mut fsverity {
                        *b = next(256) as u8;
                    }
                    let content = Content::Object {
                        fsverity,
                        size: 65 + next(1 << 24),
                    };
                    leaves.push((i, content.clone(), s.clone()));
                    Item {
                        path,
                        stat: s,
                        what: What::Leaf(i, content),
                    }
                }
            };
            items.push(item);
        }
        items
    }

    #[test]
    fn random_trees() {
        check("random-1", golden!("random-1"), &root(), &random(1, 50));
        check("random-2", golden!("random-2"), &root(), &random(2, 300));
        check("random-3", golden!("random-3"), &root(), &random(3, 1500));
    }
}
