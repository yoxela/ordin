// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 The Ordin Authors
// SPDX-FileCopyrightText: The composefs-rs contributors

//! The erofs and composefs structures an image is made of, written out as
//! little-endian bytes. The layouts follow the kernel's `erofs_fs.h` and
//! composefs-rs's `erofs/format.rs` (commit `424c820`).

/// log2 of the block size.
pub(crate) const BLOCK_BITS: u8 = 12;
/// The block size.
pub(crate) const BLOCK_SIZE: usize = 1 << BLOCK_BITS;
/// Inodes are placed at multiples of this, and a node ID counts them.
pub(crate) const INODE_SLOT: usize = 32;

/// The composefs header's magic number.
const COMPOSEFS_MAGIC: u32 = 0xd078_629a;
/// The composefs header's version.
const COMPOSEFS_HEADER_VERSION: u32 = 1;
/// The composefs format version written.
pub(crate) const COMPOSEFS_VERSION: u32 = 1;
/// The header flag for an image with POSIX ACLs.
pub(crate) const COMPOSEFS_HAS_ACL: u32 = 1;

/// The erofs superblock's magic number.
const EROFS_MAGIC: u32 = 0xE0F5_E1E2;
/// The compatible features: per-inode modification times (0x2) and the
/// extended attribute name filter (0x4).
const FEATURE_COMPAT: u32 = 0x6;

/// The size of a compact inode header.
pub(crate) const COMPACT_INODE: usize = 32;
/// The size of an extended inode header.
pub(crate) const EXTENDED_INODE: usize = 64;
/// The size of the header of an inode's extended attributes.
pub(crate) const XATTR_HEADER: usize = 12;
/// The size of a directory entry's header.
pub(crate) const DIRENT: usize = 12;
/// The seed of the extended attribute name filter.
pub(crate) const XATTR_FILTER_SEED: u32 = 0x25BB_E08F;

/// How an inode's data is laid out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DataLayout {
    FlatPlain = 0,
    FlatInline = 4,
    ChunkBased = 8,
}

/// A file type, as a directory entry records it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FileType {
    Regular = 1,
    Directory = 2,
    CharacterDevice = 3,
    Symlink = 7,
}

impl FileType {
    /// The file type bits of a mode.
    pub(crate) fn mode_bits(self) -> u16 {
        match self {
            Self::Regular => 0o100_000,
            Self::Directory => 0o040_000,
            Self::CharacterDevice => 0o020_000,
            Self::Symlink => 0o120_000,
        }
    }
}

/// The namespaces erofs abbreviates, by index. Lustre's (5) is never used
/// by composefs format version 1.
const XATTR_PREFIXES: [&[u8]; 7] = [
    b"",
    b"user.",
    b"system.posix_acl_access",
    b"system.posix_acl_default",
    b"trusted.",
    b"lustre.",
    b"security.",
];
const LUSTRE: usize = 5;

/// The POSIX ACL namespaces' indexes.
pub(crate) const XATTR_ACL: [u8; 2] = [2, 3];

/// What overlayfs reads as its own: an image's own `trusted.overlay.*`
/// attributes are escaped, so overlayfs shows them instead.
const OVERLAY_PREFIX: &[u8] = b"trusted.overlay.";
const OVERLAY_ESCAPED: &[u8] = b"trusted.overlay.overlay.";

pub(crate) const XATTR_METACOPY: &[u8] = b"trusted.overlay.metacopy";
pub(crate) const XATTR_REDIRECT: &[u8] = b"trusted.overlay.redirect";
pub(crate) const XATTR_OPAQUE_ROOT: &[u8] = b"trusted.overlay.opaque";
pub(crate) const XATTR_SELINUX: &[u8] = b"security.selinux";

/// The fs-verity algorithm number of SHA-256, as overlayfs records it.
const FSVERITY_SHA256: u8 = 1;

/// An attribute's name as stored: an image's own `trusted.overlay.*`
/// escaped.
pub(crate) fn stored_name(name: &[u8]) -> Vec<u8> {
    match name.strip_prefix(OVERLAY_PREFIX) {
        Some(rest) => [OVERLAY_ESCAPED, rest].concat(),
        None => name.to_vec(),
    }
}

/// The namespace index of a stored name and the rest of it: the
/// namespace it starts with, trying the last first, or none.
pub(crate) fn xattr_prefix(name: &[u8]) -> (u8, &[u8]) {
    // Index 0 is no namespace, the fallback below.
    for (index, prefix) in XATTR_PREFIXES.iter().enumerate().skip(1).rev() {
        if index == LUSTRE {
            continue;
        }
        if let Some(rest) = name.strip_prefix(*prefix) {
            // At most 7 namespaces.
            return (index as u8, rest);
        }
    }
    (0, name)
}

/// The rest of a name, as stored, without its namespace.
pub(crate) fn xattr_suffix(name: &[u8]) -> Vec<u8> {
    let stored = stored_name(name);
    xattr_prefix(&stored).1.to_vec()
}

/// The full name of a namespace index and the rest of a name.
pub(crate) fn full_name(prefix: u8, suffix: &[u8]) -> Vec<u8> {
    let namespace = XATTR_PREFIXES
        .get(usize::from(prefix))
        .copied()
        .unwrap_or_default();
    [namespace, suffix].concat()
}

/// The value of `trusted.overlay.metacopy` for a file with this fs-verity
/// digest: version 0, its length, no flags, SHA-256, the digest.
pub(crate) fn metacopy(fsverity: &[u8; 32]) -> Vec<u8> {
    let mut out = vec![0, 36, 0, FSVERITY_SHA256];
    out.extend_from_slice(fsverity);
    out
}

/// The value of `trusted.overlay.redirect`: the object's path below the
/// store, `/xx/rest`.
pub(crate) fn redirect(fsverity: &[u8; 32]) -> Vec<u8> {
    let hex: String = fsverity.iter().map(|b| format!("{b:02x}")).collect();
    format!("/{}/{}", &hex[..2], &hex[2..]).into_bytes()
}

/// Little-endian writing into a buffer.
pub(crate) struct Bytes(pub(crate) Vec<u8>);

impl Bytes {
    pub(crate) fn u8(&mut self, v: u8) {
        self.0.push(v);
    }
    pub(crate) fn u16(&mut self, v: u16) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }
    pub(crate) fn u32(&mut self, v: u32) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }
    pub(crate) fn u64(&mut self, v: u64) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }
    pub(crate) fn zeros(&mut self, n: usize) {
        self.0.resize(self.0.len() + n, 0);
    }
}

/// The composefs header, 32 bytes.
pub(crate) fn composefs_header(flags: u32) -> Vec<u8> {
    let mut b = Bytes(Vec::with_capacity(32));
    b.u32(COMPOSEFS_MAGIC);
    b.u32(COMPOSEFS_HEADER_VERSION);
    b.u32(flags);
    b.u32(COMPOSEFS_VERSION);
    b.zeros(16);
    b.0
}

/// What a superblock records.
pub(crate) struct Superblock {
    pub(crate) root_nid: u16,
    pub(crate) inos: u64,
    pub(crate) blocks: u32,
    pub(crate) xattr_blkaddr: u32,
}

/// The erofs superblock, 128 bytes. Every modification time is zero, so
/// the build time is too.
pub(crate) fn superblock(sb: &Superblock) -> Vec<u8> {
    let mut b = Bytes(Vec::with_capacity(128));
    b.u32(EROFS_MAGIC);
    b.u32(0); // checksum
    b.u32(FEATURE_COMPAT);
    b.u8(BLOCK_BITS);
    b.u8(0); // extslots
    b.u16(sb.root_nid);
    b.u64(sb.inos);
    b.u64(0); // build time
    b.u32(0); // build time, nanoseconds
    b.u32(sb.blocks);
    b.u32(0); // meta_blkaddr
    b.u32(sb.xattr_blkaddr);
    b.zeros(16); // uuid
    b.zeros(16); // volume name
    b.u32(0); // feature_incompat
    b.u16(0); // available_compr_algs
    b.u16(0); // extra_devices
    b.u16(0); // devt_slotoff
    b.u8(0); // dirblkbits
    b.u8(0); // xattr_prefix_count
    b.u32(0); // xattr_prefix_start
    b.u64(0); // packed_nid
    b.u8(0); // xattr_filter_reserved
    b.zeros(23);
    b.0
}

/// What an inode header records.
pub(crate) struct InodeHeader {
    pub(crate) compact: bool,
    pub(crate) layout: DataLayout,
    pub(crate) xattr_icount: u16,
    pub(crate) mode: u16,
    pub(crate) nlink: u32,
    pub(crate) size: u64,
    pub(crate) u: u32,
    pub(crate) ino: u32,
    pub(crate) uid: u32,
    pub(crate) gid: u32,
}

/// An inode header: compact (32 bytes) or extended (64 bytes). The caller
/// has checked that a compact one's fields fit.
pub(crate) fn inode_header(h: &InodeHeader) -> Vec<u8> {
    let layout = h.layout as u16;
    let mut b = Bytes(Vec::with_capacity(EXTENDED_INODE));
    if h.compact {
        b.u16(layout);
        b.u16(h.xattr_icount);
        b.u16(h.mode);
        b.u16(h.nlink as u16);
        b.u32(h.size as u32);
        b.u32(0);
        b.u32(h.u);
        b.u32(h.ino);
        b.u16(h.uid as u16);
        b.u16(h.gid as u16);
        b.zeros(4);
    } else {
        // Bit 0 is the extended layout; the data layout's bits are above.
        b.u16(layout + 1);
        b.u16(h.xattr_icount);
        b.u16(h.mode);
        b.u16(0);
        b.u64(h.size);
        b.u32(h.u);
        b.u32(h.ino);
        b.u32(h.uid);
        b.u32(h.gid);
        b.u64(0); // mtime
        b.u32(0); // mtime, nanoseconds
        b.u32(h.nlink);
        b.zeros(16);
    }
    b.0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn overlay_attributes_are_escaped_and_namespaces_abbreviated() {
        assert_eq!(
            stored_name(b"trusted.overlay.x"),
            b"trusted.overlay.overlay.x"
        );
        assert_eq!(stored_name(b"user.x"), b"user.x");
        assert_eq!(xattr_prefix(b"user.mime"), (1, &b"mime"[..]));
        assert_eq!(
            xattr_prefix(b"security.capability"),
            (6, &b"capability"[..])
        );
        assert_eq!(xattr_prefix(b"trusted.overlay.x"), (4, &b"overlay.x"[..]));
        assert_eq!(xattr_prefix(b"system.posix_acl_access"), (2, &b""[..]));
        // Lustre's namespace is never abbreviated.
        assert_eq!(xattr_prefix(b"lustre.x"), (0, &b"lustre.x"[..]));
        assert_eq!(xattr_prefix(b"other.x"), (0, &b"other.x"[..]));
        assert_eq!(xattr_suffix(b"trusted.overlay.x"), b"overlay.overlay.x");
        assert_eq!(full_name(6, b"capability"), b"security.capability");
        assert_eq!(full_name(9, b"x"), b"x");
    }

    #[test]
    fn an_object_is_named_by_its_digest() {
        let mut digest = [0u8; 32];
        digest[0] = 0xab;
        digest[31] = 0x01;
        let r = redirect(&digest);
        assert!(r.starts_with(b"/ab/00"));
        assert!(r.ends_with(b"01"));
        assert_eq!(r.len(), 1 + 2 + 1 + 62);
        let m = metacopy(&digest);
        assert_eq!(&m[..4], &[0, 36, 0, 1]);
        assert_eq!(&m[4..], &digest);
    }

    #[test]
    fn structures_have_their_sizes() {
        assert_eq!(composefs_header(0).len(), 32);
        let sb = Superblock {
            root_nid: 36,
            inos: 1,
            blocks: 1,
            xattr_blkaddr: 0,
        };
        assert_eq!(superblock(&sb).len(), 128);
        let mut h = InodeHeader {
            compact: true,
            layout: DataLayout::FlatInline,
            xattr_icount: 0,
            mode: 0o040_755,
            nlink: 2,
            size: 0,
            u: 0,
            ino: 0,
            uid: 0,
            gid: 0,
        };
        assert_eq!(inode_header(&h).len(), COMPACT_INODE);
        h.compact = false;
        assert_eq!(inode_header(&h).len(), EXTENDED_INODE);
    }
}
