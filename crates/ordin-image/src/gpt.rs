// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! A disk's partition table: a protective MBR and a GUID partition table
//! (UEFI 2.10, chapter 5), with its backup at the end of the disk.
//!
//! The disk has 512-byte sectors and two partitions, each starting on a
//! MiB boundary: the EFI system partition first, then the root, which
//! takes the rest but the last MiB, where the backup table is. Their
//! types are the Discoverable Partitions Specification's, so systemd
//! finds them without an fstab. This module only lays the table out and
//! encodes it; it writes nothing.

use std::fmt;

use ordin_core::Arch;

/// A sector's size in bytes.
pub const SECTOR: u64 = 512;

/// A MiB in bytes.
pub const MIB: u64 = 1 << 20;

/// The sectors in a MiB, where every partition starts.
const ALIGN: u64 = MIB / SECTOR;

/// How many partition entries each table has room for: the most the
/// specification's minimum of 16 KiB holds.
const ENTRIES: u32 = 128;

/// A partition entry's size in bytes.
const ENTRY_SIZE: u32 = 128;

/// The sectors the entries take: 128 entries of 128 bytes.
const ENTRY_SECTORS: u64 = (ENTRIES as u64 * ENTRY_SIZE as u64) / SECTOR;

/// The size of a GPT header in bytes.
const HEADER_SIZE: u32 = 92;

/// The smallest EFI system partition: FAT32 needs 65525 clusters, and a
/// little more than that at 512 bytes each.
pub const MIN_ESP: u64 = 64 * MIB;

/// The smallest root partition.
pub const MIN_ROOT: u64 = 256 * MIB;

/// The most UTF-16 code units a partition's name holds.
const NAME_UNITS: usize = 36;

/// A GUID, its bytes in the order it is written as text.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Guid([u8; 16]);

impl Guid {
    /// The EFI system partition's type.
    pub const ESP: Self = Self([
        0xc1, 0x2a, 0x73, 0x28, 0xf8, 0x1f, 0x11, 0xd2, 0xba, 0x4b, 0x00, 0xa0, 0xc9, 0x3e, 0xc9,
        0x3b,
    ]);

    /// The type of an x86-64 root partition.
    pub const ROOT_X86_64: Self = Self([
        0x4f, 0x68, 0xbc, 0xe3, 0xe8, 0xcd, 0x4d, 0xb1, 0x96, 0xe7, 0xfb, 0xca, 0xf9, 0x84, 0xb7,
        0x09,
    ]);

    /// The type of a 64-bit Arm root partition.
    pub const ROOT_AARCH64: Self = Self([
        0xb9, 0x21, 0xb0, 0x45, 0x1d, 0xf0, 0x41, 0xc3, 0xaf, 0x44, 0x4c, 0x6f, 0x28, 0x0d, 0x3f,
        0xae,
    ]);

    /// The GUID with these bytes, in text order.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    /// A random GUID (version 4, RFC 9562), from the operating system.
    ///
    /// # Errors
    ///
    /// The operating system gives no random bytes.
    pub fn random() -> Result<Self, getrandom::Error> {
        let mut bytes = [0; 16];
        getrandom::fill(&mut bytes)?;
        // The version, 4, in the high bits the mask clears, and the
        // variant, 0b10.
        bytes[6] = (bytes[6] & 0x0f) + 0x40;
        bytes[8] = (bytes[8] & 0x3f) + 0x80;
        Ok(Self(bytes))
    }

    /// Its bytes as a GPT stores them: the first three fields little
    /// endian, the rest as they are.
    #[must_use]
    pub fn to_disk(self) -> [u8; 16] {
        let b = self.0;
        [
            b[3], b[2], b[1], b[0], b[5], b[4], b[7], b[6], b[8], b[9], b[10], b[11], b[12], b[13],
            b[14], b[15],
        ]
    }
}

impl fmt::Display for Guid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, b) in self.0.iter().enumerate() {
            if matches!(i, 4 | 6 | 8 | 10) {
                f.write_str("-")?;
            }
            write!(f, "{b:02X}")?;
        }
        Ok(())
    }
}

/// A partition: its type, identity, name and where it is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Partition {
    /// Its type.
    pub kind: Guid,
    /// Its own identity.
    pub uuid: Guid,
    /// Its name.
    pub name: &'static str,
    /// Its first sector.
    pub first: u64,
    /// Its last sector.
    pub last: u64,
}

impl Partition {
    /// Where it starts, in bytes.
    #[must_use]
    pub fn offset(&self) -> u64 {
        self.first * SECTOR
    }

    /// Its size in bytes.
    #[must_use]
    pub fn size(&self) -> u64 {
        (self.last - self.first + 1) * SECTOR
    }

    /// Its entry in the table.
    fn entry(&self) -> [u8; ENTRY_SIZE as usize] {
        let mut e = [0; ENTRY_SIZE as usize];
        e[0..16].copy_from_slice(&self.kind.to_disk());
        e[16..32].copy_from_slice(&self.uuid.to_disk());
        e[32..40].copy_from_slice(&self.first.to_le_bytes());
        e[40..48].copy_from_slice(&self.last.to_le_bytes());
        // No attributes.
        for (i, unit) in self.name.encode_utf16().take(NAME_UNITS).enumerate() {
            e[56 + 2 * i..58 + 2 * i].copy_from_slice(&unit.to_le_bytes());
        }
        e
    }
}

/// Why a disk can't be laid out.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum LayoutError {
    /// A size isn't a whole number of MiB.
    #[error("the {0} isn't a whole number of MiB")]
    Unaligned(&'static str),
    /// The EFI system partition is too small.
    #[error("the EFI system partition must be at least {} MiB", MIN_ESP / MIB)]
    SmallEsp,
    /// What is left for the root is too small.
    #[error("the disk leaves the root partition less than {} MiB", MIN_ROOT / MIB)]
    SmallRoot,
    /// There is no root partition type for the architecture.
    #[error("a disk is for x86_64 or aarch64, not {0}")]
    Arch(Arch),
}

/// A disk's layout: its size, its identity, and its two partitions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Layout {
    /// The disk's size in sectors.
    pub sectors: u64,
    /// The machine its root partition is for.
    pub arch: Arch,
    /// The disk's identity.
    pub disk: Guid,
    /// The EFI system partition, partition 1.
    pub esp: Partition,
    /// The root partition, partition 2.
    pub root: Partition,
}

/// The GUIDs a [`Layout`] needs: the disk's, and each partition's.
#[derive(Clone, Copy, Debug)]
pub struct Guids {
    /// The disk's.
    pub disk: Guid,
    /// The EFI system partition's.
    pub esp: Guid,
    /// The root partition's.
    pub root: Guid,
}

impl Guids {
    /// Three random GUIDs.
    ///
    /// # Errors
    ///
    /// The operating system gives no random bytes.
    pub fn random() -> Result<Self, getrandom::Error> {
        Ok(Self {
            disk: Guid::random()?,
            esp: Guid::random()?,
            root: Guid::random()?,
        })
    }
}

impl Layout {
    /// A disk of `disk` bytes, with an EFI system partition of `esp`
    /// bytes, and a root partition for `arch` in the rest but the last
    /// MiB.
    ///
    /// # Errors
    ///
    /// A size isn't a whole number of MiB, the EFI system partition or
    /// what is left for the root is too small, or `arch` is `noarch`.
    pub fn new(disk: u64, esp: u64, arch: Arch, guids: Guids) -> Result<Self, LayoutError> {
        let root_kind = match arch {
            Arch::X86_64 => Guid::ROOT_X86_64,
            Arch::Aarch64 => Guid::ROOT_AARCH64,
            Arch::Noarch => return Err(LayoutError::Arch(arch)),
        };
        if !disk.is_multiple_of(MIB) {
            return Err(LayoutError::Unaligned("disk"));
        }
        if !esp.is_multiple_of(MIB) {
            return Err(LayoutError::Unaligned("EFI system partition"));
        }
        if esp < MIN_ESP {
            return Err(LayoutError::SmallEsp);
        }
        // A MiB at each end: the table, and its backup.
        let root = disk
            .checked_sub(esp)
            .and_then(|r| r.checked_sub(2 * MIB))
            .filter(|r| *r >= MIN_ROOT)
            .ok_or(LayoutError::SmallRoot)?;
        let esp_first = ALIGN;
        let esp_last = esp_first + esp / SECTOR - 1;
        let root_first = esp_last + 1;
        let root_last = root_first + root / SECTOR - 1;
        Ok(Self {
            sectors: disk / SECTOR,
            arch,
            disk: guids.disk,
            esp: Partition {
                kind: Guid::ESP,
                uuid: guids.esp,
                name: "esp",
                first: esp_first,
                last: esp_last,
            },
            root: Partition {
                kind: root_kind,
                uuid: guids.root,
                name: "root",
                first: root_first,
                last: root_last,
            },
        })
    }

    /// The disk's size in bytes.
    #[must_use]
    pub fn size(&self) -> u64 {
        self.sectors * SECTOR
    }

    /// The protective MBR, sector 0: one partition of type `0xee` over the
    /// whole disk, or as much of it as an MBR can name.
    #[must_use]
    pub fn mbr(&self) -> [u8; SECTOR as usize] {
        let mut s = [0; SECTOR as usize];
        let p = &mut s[446..462];
        // Not bootable, starting at cylinder 0, head 0, sector 2.
        p[1..4].copy_from_slice(&[0x00, 0x02, 0x00]);
        p[4] = 0xee;
        p[5..8].copy_from_slice(&[0xff, 0xff, 0xff]);
        p[8..12].copy_from_slice(&1u32.to_le_bytes());
        let size = u32::try_from(self.sectors - 1).unwrap_or(u32::MAX);
        p[12..16].copy_from_slice(&size.to_le_bytes());
        s[510] = 0x55;
        s[511] = 0xaa;
        s
    }

    /// The partition entries, the same in both tables.
    #[must_use]
    pub fn entries(&self) -> Vec<u8> {
        let mut out = vec![0; (ENTRY_SECTORS * SECTOR) as usize];
        out[..ENTRY_SIZE as usize].copy_from_slice(&self.esp.entry());
        out[ENTRY_SIZE as usize..2 * ENTRY_SIZE as usize].copy_from_slice(&self.root.entry());
        out
    }

    /// The first sector of the backup table's entries.
    fn backup_entries(&self) -> u64 {
        self.sectors - 1 - ENTRY_SECTORS
    }

    /// A GPT header: the primary, in sector 1, or the backup, in the last.
    #[must_use]
    pub fn header(&self, primary: bool) -> [u8; SECTOR as usize] {
        let last = self.sectors - 1;
        let (me, other, entries) = if primary {
            (1, last, 2)
        } else {
            (last, 1, self.backup_entries())
        };
        let mut h = [0; SECTOR as usize];
        h[0..8].copy_from_slice(b"EFI PART");
        h[8..12].copy_from_slice(&0x0001_0000u32.to_le_bytes());
        h[12..16].copy_from_slice(&HEADER_SIZE.to_le_bytes());
        h[24..32].copy_from_slice(&me.to_le_bytes());
        h[32..40].copy_from_slice(&other.to_le_bytes());
        // The first and last sectors a partition may use.
        h[40..48].copy_from_slice(&(2 + ENTRY_SECTORS).to_le_bytes());
        h[48..56].copy_from_slice(&(self.backup_entries() - 1).to_le_bytes());
        h[56..72].copy_from_slice(&self.disk.to_disk());
        h[72..80].copy_from_slice(&entries.to_le_bytes());
        h[80..84].copy_from_slice(&ENTRIES.to_le_bytes());
        h[84..88].copy_from_slice(&ENTRY_SIZE.to_le_bytes());
        h[88..92].copy_from_slice(&crc32fast::hash(&self.entries()).to_le_bytes());
        let crc = crc32fast::hash(&h[..HEADER_SIZE as usize]);
        h[16..20].copy_from_slice(&crc.to_le_bytes());
        h
    }

    /// Every write that puts the table on the disk, as (byte offset,
    /// bytes): the protective MBR, the primary table, and the backup.
    #[must_use]
    pub fn writes(&self) -> Vec<(u64, Vec<u8>)> {
        vec![
            (0, self.mbr().to_vec()),
            (SECTOR, self.header(true).to_vec()),
            (2 * SECTOR, self.entries()),
            (self.backup_entries() * SECTOR, self.entries()),
            ((self.sectors - 1) * SECTOR, self.header(false).to_vec()),
        ]
    }
}

#[cfg(test)]
mod tests;
