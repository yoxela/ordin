// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

use std::path::PathBuf;

use ordin_core::Arch;
use ordin_image::{Guid, Guids};

use super::*;
use crate::install::{Install, Outcome};
use crate::resolve::Origin;

fn layout(arch: Arch) -> Layout {
    let guids = Guids {
        disk: Guid::from_bytes([1; 16]),
        esp: Guid::from_bytes([2; 16]),
        root: Guid::from_bytes([3; 16]),
    };
    Layout::new(4 << 30, 1 << 30, arch, guids).unwrap()
}

/// An image of `layout` whose install found the request can't be met:
/// the disk's lines don't depend on the install.
fn image(layout: Option<Layout>) -> Image {
    Image {
        out: PathBuf::from("out/disk\u{1b}.raw"),
        layout,
        install: Install {
            root: PathBuf::from("out/disk.raw, partition 2"),
            origin: Origin::Dir {
                from: PathBuf::from("pkgs"),
                offered: 2,
                skipped: Vec::new(),
            },
            outcome: Outcome::Unsolvable("nothing provides app".to_owned()),
        },
        warnings: vec!["the loop device /dev/loop7 was still in use".to_owned()],
    }
}

#[test]
fn the_disk_is_shown_before_the_install() {
    let text = image_text(&image(Some(layout(Arch::X86_64))));
    assert_eq!(
        text,
        "disk image out/disk\\u{1b}.raw: 4 GiB, disk 01010101-0101-0101-0101-010101010101\n  \
         partition 1 (esp): 1 GiB from 1 MiB, EFI system partition, FAT32, 02020202-0202-0202-0202-020202020202\n  \
         partition 2 (root): 3070 MiB from 1025 MiB, root for x86_64, ext4 with fs-verity, 03030303-0303-0303-0303-030303030303\n\
         from pkgs: 2 packages offered, 0 files skipped\n"
    );
    let arm = image_text(&image(Some(layout(Arch::Aarch64))));
    assert!(
        arm.contains(", root for aarch64, ext4 with fs-verity, "),
        "{arm}"
    );
    // No disk was made: only the install's lines.
    assert_eq!(
        image_text(&image(None)),
        "from pkgs: 2 packages offered, 0 files skipped\n"
    );
}

#[test]
fn the_json_has_the_disk_its_partitions_and_the_install() {
    let out = image_json(&image(Some(layout(Arch::Aarch64))));
    let v = json::parse(&out).unwrap();
    assert_eq!(json::canonical(&v), out);
    let esp = format!(
        r#"{{"name":"esp","number":1,"offset":1048576,"size":1073741824,"type":"{}","uuid":"02020202-0202-0202-0202-020202020202"}}"#,
        Guid::ESP
    );
    let root = format!(
        r#"{{"name":"root","number":2,"offset":1074790400,"size":3219128320,"type":"{}","uuid":"03030303-0303-0303-0303-030303030303"}}"#,
        Guid::ROOT_AARCH64
    );
    let expected = format!(
        r#"{{"disk":{{"arch":"aarch64","guid":"01010101-0101-0101-0101-010101010101","partitions":[{esp},{root}],"size":4294967296}},"install":{{"skipped":[],"unsolvable":"nothing provides app"}},"out":"out/disk\u001b.raw","warnings":["the loop device /dev/loop7 was still in use"]}}"#
    );
    assert_eq!(v, json::parse(&expected).unwrap());
    let none = json::parse(&image_json(&image(None))).unwrap();
    let Value::Object(top) = none else {
        panic!("an object")
    };
    assert_eq!(top["disk"], Value::Null);
}
