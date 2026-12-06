// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

use super::*;

const GIB: u64 = 1 << 30;

fn guids() -> Guids {
    Guids {
        disk: Guid::from_bytes([1; 16]),
        esp: Guid::from_bytes([2; 16]),
        root: Guid::from_bytes([3; 16]),
    }
}

fn layout() -> Layout {
    Layout::new(4 * GIB, GIB, Arch::X86_64, guids()).unwrap()
}

fn u32_at(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().unwrap())
}

fn u64_at(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().unwrap())
}

#[test]
fn guids_are_written_as_text_and_stored_mixed_endian() {
    assert_eq!(
        Guid::ESP.to_string(),
        "C12A7328-F81F-11D2-BA4B-00A0C93EC93B"
    );
    assert_eq!(
        Guid::ROOT_X86_64.to_string(),
        "4F68BCE3-E8CD-4DB1-96E7-FBCAF984B709"
    );
    assert_eq!(
        Guid::ROOT_AARCH64.to_string(),
        "B921B045-1DF0-41C3-AF44-4C6F280D3FAE"
    );
    assert_eq!(
        Guid::ESP.to_disk(),
        [
            0x28, 0x73, 0x2a, 0xc1, 0x1f, 0xf8, 0xd2, 0x11, 0xba, 0x4b, 0x00, 0xa0, 0xc9, 0x3e,
            0xc9, 0x3b
        ]
    );
}

#[test]
fn a_random_guid_is_version_4() {
    let a = Guid::random().unwrap();
    let b = Guid::random().unwrap();
    assert_ne!(a, b);
    for g in [a, b] {
        let text = g.to_string();
        assert_eq!(&text[14..15], "4", "{text}");
        assert!(matches!(&text[19..20], "8" | "9" | "A" | "B"), "{text}");
    }
    let g = Guids::random().unwrap();
    assert!(g.disk != g.esp && g.esp != g.root && g.disk != g.root);
}

#[test]
fn a_disk_has_its_esp_then_its_root_on_mib_boundaries() {
    let l = layout();
    assert_eq!(l.sectors, 4 * GIB / SECTOR);
    assert_eq!(l.arch, Arch::X86_64);
    assert_eq!(l.size(), 4 * GIB);
    assert_eq!(l.disk, Guid::from_bytes([1; 16]));
    assert_eq!(
        l.esp,
        Partition {
            kind: Guid::ESP,
            uuid: Guid::from_bytes([2; 16]),
            name: "esp",
            first: 2048,
            last: 2048 + 2 * 1024 * 1024 - 1,
        }
    );
    assert_eq!((l.esp.offset(), l.esp.size()), (MIB, GIB));
    assert_eq!(l.root.kind, Guid::ROOT_X86_64);
    assert_eq!(l.root.uuid, Guid::from_bytes([3; 16]));
    assert_eq!(l.root.name, "root");
    assert_eq!(l.root.first, l.esp.last + 1);
    assert_eq!(l.root.offset(), MIB + GIB);
    // The rest but the last MiB.
    assert_eq!(l.root.size(), 3 * GIB - 2 * MIB);
    assert_eq!(l.root.last, l.sectors - 2048 - 1);
    let arm = Layout::new(4 * GIB, GIB, Arch::Aarch64, guids()).unwrap();
    assert_eq!(arm.root.kind, Guid::ROOT_AARCH64);
    assert_eq!(arm.arch, Arch::Aarch64);
}

#[test]
fn a_disk_that_cant_be_laid_out_is_refused() {
    let new = |disk, esp, arch| Layout::new(disk, esp, arch, guids());
    assert_eq!(
        new(4 * GIB, GIB, Arch::Noarch),
        Err(LayoutError::Arch(Arch::Noarch))
    );
    assert_eq!(
        new(4 * GIB + 512, GIB, Arch::X86_64),
        Err(LayoutError::Unaligned("disk"))
    );
    assert_eq!(
        new(4 * GIB, GIB + 512, Arch::X86_64),
        Err(LayoutError::Unaligned("EFI system partition"))
    );
    assert_eq!(
        new(4 * GIB, MIN_ESP - MIB, Arch::X86_64),
        Err(LayoutError::SmallEsp)
    );
    // The smallest disk that has room: both minimums and a MiB each end.
    let least = MIN_ESP + MIN_ROOT + 2 * MIB;
    let l = new(least, MIN_ESP, Arch::X86_64).unwrap();
    assert_eq!((l.esp.size(), l.root.size()), (MIN_ESP, MIN_ROOT));
    for disk in [
        least - MIB,
        MIN_ESP + 2 * MIB,
        MIN_ESP + MIB,
        MIN_ESP - MIB,
        0,
    ] {
        assert_eq!(
            new(disk, MIN_ESP, Arch::X86_64),
            Err(LayoutError::SmallRoot),
            "{disk}"
        );
    }
    assert_eq!(
        LayoutError::SmallEsp.to_string(),
        "the EFI system partition must be at least 64 MiB"
    );
    assert_eq!(
        LayoutError::SmallRoot.to_string(),
        "the disk leaves the root partition less than 256 MiB"
    );
    assert_eq!(
        LayoutError::Arch(Arch::Noarch).to_string(),
        "a disk is for x86_64 or aarch64, not noarch"
    );
}

#[test]
fn the_protective_mbr_covers_the_disk() {
    let mbr = layout().mbr();
    assert!(mbr[..446].iter().all(|b| *b == 0));
    assert_eq!(
        mbr[446..462],
        [
            0x00, 0x00, 0x02, 0x00, 0xee, 0xff, 0xff, 0xff, 0x01, 0x00, 0x00, 0x00, 0xff, 0xff,
            0x7f, 0x00
        ]
    );
    assert!(mbr[462..510].iter().all(|b| *b == 0));
    assert_eq!(mbr[510..], [0x55, 0xaa]);
    // A disk past 2 TiB is named as far as an MBR can.
    let big = Layout::new(4 << 40, GIB, Arch::X86_64, guids()).unwrap();
    assert_eq!(u32_at(&big.mbr(), 458), u32::MAX);
    let edge = Layout::new((1 << 41) + MIB, GIB, Arch::X86_64, guids()).unwrap();
    assert_eq!(u32_at(&edge.mbr(), 458), u32::MAX);
    let under = Layout::new(1 << 41, GIB, Arch::X86_64, guids()).unwrap();
    assert_eq!(u32_at(&under.mbr(), 458), u32::MAX);
    let fits = Layout::new((1 << 41) - MIB, GIB, Arch::X86_64, guids()).unwrap();
    assert_eq!(u64::from(u32_at(&fits.mbr(), 458)), fits.sectors - 1);
}

#[test]
fn the_entries_hold_both_partitions_and_nothing_else() {
    let l = layout();
    let e = l.entries();
    assert_eq!(e.len(), 128 * 128);
    for (i, p) in [&l.esp, &l.root].into_iter().enumerate() {
        let entry = &e[i * 128..(i + 1) * 128];
        assert_eq!(entry[..16], p.kind.to_disk());
        assert_eq!(entry[16..32], p.uuid.to_disk());
        assert_eq!(u64_at(entry, 32), p.first);
        assert_eq!(u64_at(entry, 40), p.last);
        assert_eq!(u64_at(entry, 48), 0);
        let name: Vec<u16> = entry[56..]
            .chunks(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .take_while(|u| *u != 0)
            .collect();
        assert_eq!(String::from_utf16(&name).unwrap(), p.name);
    }
    assert!(e[256..].iter().all(|b| *b == 0));
}

#[test]
fn both_headers_point_at_each_other_and_check_out() {
    let l = layout();
    let last = l.sectors - 1;
    let entries_crc = crc32fast::hash(&l.entries());
    for (primary, me, other, entries) in [(true, 1, last, 2), (false, last, 1, last - 32)] {
        let h = l.header(primary);
        assert_eq!(&h[..8], b"EFI PART");
        assert_eq!(u32_at(&h, 8), 0x0001_0000);
        assert_eq!(u32_at(&h, 12), 92);
        let mut zeroed = h;
        zeroed[16..20].fill(0);
        assert_eq!(u32_at(&h, 16), crc32fast::hash(&zeroed[..92]));
        assert_eq!(u32_at(&h, 20), 0);
        assert_eq!(u64_at(&h, 24), me);
        assert_eq!(u64_at(&h, 32), other);
        assert_eq!(u64_at(&h, 40), 34);
        assert_eq!(u64_at(&h, 48), l.sectors - 34);
        assert_eq!(h[56..72], l.disk.to_disk());
        assert_eq!(u64_at(&h, 72), entries);
        assert_eq!(u32_at(&h, 80), 128);
        assert_eq!(u32_at(&h, 84), 128);
        assert_eq!(u32_at(&h, 88), entries_crc);
        assert!(h[92..].iter().all(|b| *b == 0));
    }
    // Every partition is within the usable sectors.
    assert!(l.esp.first >= 34 && l.root.last <= l.sectors - 34);
}

#[test]
fn the_writes_put_each_part_in_its_place() {
    let l = layout();
    let w = l.writes();
    let at: Vec<(u64, usize)> = w.iter().map(|(o, b)| (*o, b.len())).collect();
    let last = l.sectors - 1;
    assert_eq!(
        at,
        [
            (0, 512),
            (512, 512),
            (1024, 16384),
            ((last - 32) * 512, 16384),
            (last * 512, 512)
        ]
    );
    assert_eq!(w[0].1, l.mbr());
    assert_eq!(w[1].1, l.header(true));
    assert_eq!(w[2].1, l.entries());
    assert_eq!(w[3].1, l.entries());
    assert_eq!(w[4].1, l.header(false));
    // The backup table ends the disk, and no partition reaches it.
    assert_eq!((last + 1) * 512, l.size());
    assert!(l.root.last < last - 32);
}
