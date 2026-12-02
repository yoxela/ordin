// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! The composefs writer (ORD-220), on trees built from arbitrary bytes.
//! Building may refuse a step; writing must never panic, and must give
//! the same bytes twice, whole blocks, starting with the composefs magic.

#![no_main]

use libfuzzer_sys::fuzz_target;
use ordin_composefs::{Content, FileSystem, LeafId, Stat};

/// Reads bytes one at a time, zero when there are none left.
struct Input<'a>(&'a [u8]);

impl Input<'_> {
    fn byte(&mut self) -> u8 {
        match self.0.split_first() {
            Some((b, rest)) => {
                self.0 = rest;
                *b
            }
            None => 0,
        }
    }

    fn bytes(&mut self, max: usize) -> Vec<u8> {
        let n = usize::from(self.byte()) % (max + 1);
        (0..n).map(|_| self.byte()).collect()
    }

    fn u32(&mut self) -> u32 {
        u32::from_le_bytes([self.byte(), self.byte(), self.byte(), self.byte()])
    }
}

fuzz_target!(|data: &[u8]| {
    let mut input = Input(data);
    let names = ["a", "b", "00", "ff", "dir", "x y", "é"];
    let stat = |input: &mut Input<'_>| {
        let mut s = Stat {
            mode: u16::from(input.byte()) << 4 | u16::from(input.byte()),
            uid: if input.byte() % 4 == 0 {
                input.u32()
            } else {
                0
            },
            gid: if input.byte() % 4 == 0 {
                input.u32()
            } else {
                0
            },
            ..Stat::default()
        };
        for _ in 0..input.byte() % 4 {
            let prefix = ["user.", "security.", "trusted.overlay.", "trusted.", ""]
                [usize::from(input.byte()) % 5];
            let mut name = prefix.as_bytes().to_vec();
            name.extend(input.bytes(8));
            s.xattrs.insert(name, input.bytes(40));
        }
        s
    };
    let Ok(mut fs) = FileSystem::new(stat(&mut input)) else {
        return;
    };
    let mut dirs = vec![String::new()];
    let mut leaves: Vec<LeafId> = Vec::new();
    for _ in 0..usize::from(input.byte()) {
        if input.0.is_empty() {
            break;
        }
        let parent = dirs[usize::from(input.byte()) % dirs.len()].clone();
        let path = format!(
            "{parent}/{}",
            names[usize::from(input.byte()) % names.len()]
        );
        let s = stat(&mut input);
        match input.byte() % 5 {
            0 => {
                if fs.add_dir(&path, s).is_ok() {
                    dirs.push(path);
                }
            }
            1 => {
                if let Ok(id) = fs.add_leaf(&path, s, Content::Inline(input.bytes(70))) {
                    leaves.push(id);
                }
            }
            2 => {
                let mut fsverity = [0u8; 32];
                fsverity[0] = input.byte();
                let size = u64::from(input.u32()) << (input.byte() % 24);
                if let Ok(id) = fs.add_leaf(&path, s, Content::Object { fsverity, size }) {
                    leaves.push(id);
                }
            }
            3 => {
                let len = usize::from(input.byte()) * 17;
                let target = vec![b'/'.max(input.byte()); len];
                let _ = fs.add_leaf(&path, s, Content::Symlink(target));
            }
            _ => {
                if !leaves.is_empty() {
                    let leaf = leaves[usize::from(input.byte()) % leaves.len()];
                    let _ = fs.add_link(&path, leaf);
                }
            }
        }
    }
    let Ok(image) = fs.write() else {
        return;
    };
    assert_eq!(fs.write().ok(), Some(image.clone()));
    assert_eq!(image.len() % 4096, 0);
    assert_eq!(&image[..4], &0xd078_629a_u32.to_le_bytes());
});
