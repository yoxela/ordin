// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 The Ordin Authors
// SPDX-FileCopyrightText: The composefs-rs contributors

//! The image writer: a port of composefs-rs's `erofs/writer.rs` (commit
//! `424c820`), format version 1 only, without devices, FIFOs, sockets,
//! sparse files, user whiteouts or modification times.
//!
//! Its layout is C `mkcomposefs`'s:
//!
//! 1. the composefs header, padded to 1 KiB, then the erofs superblock;
//! 2. the inodes, in breadth-first order from the root, each at a multiple
//!    of 32 bytes, compact where the inode fits, with its extended
//!    attributes and any inline data after it;
//! 3. the extended attributes several inodes share;
//! 4. from the next block on, the directory and data blocks.
//!
//! Node IDs and block addresses are known only once everything before
//! them is placed, so the writer runs twice over the same inodes: the
//! first pass measures, the second writes with the first's offsets.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};

use crate::format::{
    self, BLOCK_SIZE, Bytes, COMPACT_INODE, DIRENT, DataLayout, EXTENDED_INODE, FileType,
    INODE_SLOT, XATTR_HEADER,
};
use crate::xxh32::xxh32;
use crate::{Content, Directory, Error, FileSystem, Leaf, LeafContent, LeafId, Node, Stat};

/// The number of chunk index entries an object's inode gets when they
/// don't fit inline: one block's worth.
const MAX_NONINLINE_CHUNKS: usize = 1024;

/// An extended attribute, with its namespace abbreviated.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct XAttr {
    prefix: u8,
    suffix: Vec<u8>,
    value: Vec<u8>,
}

impl XAttr {
    /// The order composefs sorts attributes in: by full name, then by the
    /// value's length, then by the value.
    fn cmp_full(&self, other: &Self) -> std::cmp::Ordering {
        format::full_name(self.prefix, &self.suffix)
            .cmp(&format::full_name(other.prefix, &other.suffix))
            .then_with(|| self.value.len().cmp(&other.value.len()))
            .then_with(|| self.value.cmp(&other.value))
    }

    fn write(&self, out: &mut impl Output) {
        let mut b = Bytes(Vec::new());
        // Names and values are checked against these limits when a tree
        // is built.
        b.u8(self.suffix.len() as u8);
        b.u8(self.prefix);
        b.u16(self.value.len() as u16);
        out.write(&b.0);
        out.write(&self.suffix);
        out.write(&self.value);
        out.pad(4);
    }
}

#[derive(Clone, Debug, Default)]
struct InodeXAttrs {
    /// Indexes into the shared attributes.
    shared: Vec<usize>,
    local: Vec<XAttr>,
    filter: u32,
}

impl InodeXAttrs {
    fn add(&mut self, name: &[u8], value: &[u8]) {
        let (prefix, suffix) = format::xattr_prefix(name);
        let bit = xxh32(
            suffix,
            format::XATTR_FILTER_SEED.wrapping_add(u32::from(prefix)),
        ) % 32;
        self.filter |= 1 << bit;
        self.local.push(XAttr {
            prefix,
            suffix: suffix.to_vec(),
            value: value.to_vec(),
        });
    }

    fn byte_size(&self) -> usize {
        let mut counter = FirstPass::default();
        self.write(&mut counter, None);
        counter.offset
    }

    fn write(&self, out: &mut impl Output, layout: Option<&Layout>) {
        if self.filter == 0 {
            return;
        }
        let mut b = Bytes(Vec::new());
        b.u32(!self.filter);
        // At most MAX_XATTRS attributes, plus composefs's own.
        b.u8(self.shared.len() as u8);
        b.zeros(7);
        out.write(&b.0);
        for idx in &self.shared {
            let reference = xattr_ref(layout, *idx);
            out.write(&reference.to_le_bytes());
        }
        for attr in &self.local {
            attr.write(out);
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum Ref {
    Known(usize),
    Deferred(LeafId),
}

#[derive(Debug)]
struct DirEnt<'a> {
    name: &'a [u8],
    inode: Ref,
    file_type: FileType,
}

#[derive(Debug, Default)]
struct Dir<'a> {
    blocks: Vec<Vec<DirEnt<'a>>>,
    inline: Vec<DirEnt<'a>>,
    size: u64,
    nlink: usize,
}

#[derive(Debug)]
struct LeafInfo<'a> {
    content: &'a LeafContent,
    nlink: usize,
    n_data_blocks: u32,
    tail: usize,
}

#[derive(Debug)]
enum InodeContent<'a> {
    Dir(Dir<'a>),
    Leaf(LeafInfo<'a>),
}

struct Inode<'a> {
    stat: &'a Stat,
    xattrs: InodeXAttrs,
    content: InodeContent<'a>,
}

/// What an inode header needs besides the stat.
struct Meta {
    layout: DataLayout,
    u: u32,
    size: u64,
    nlink: usize,
}

fn too_large(what: &'static str) -> Error {
    Error::TooLarge(what)
}

/// Bytes from `pos` to the next block boundary; none at one.
fn to_boundary(pos: usize) -> Option<usize> {
    match pos % BLOCK_SIZE {
        0 => None,
        offset => Some(BLOCK_SIZE - offset),
    }
}

/// Padding to the next multiple of the inode slot size.
fn slot_padding(remainder: usize) -> usize {
    remainder.div_ceil(INODE_SLOT) * INODE_SLOT
}

impl<'a> Dir<'a> {
    /// Directory entries into full blocks, with what is left inline if
    /// it's at most half a block.
    fn from_entries(entries: Vec<DirEnt<'a>>) -> Self {
        let mut blocks = Vec::new();
        let mut rest = Vec::new();
        let mut n_bytes = 0usize;
        let mut nlink = 0;
        for entry in entries {
            let size = DIRENT + entry.name.len();
            if entry.file_type == FileType::Directory {
                nlink += 1;
            }
            n_bytes += size;
            if n_bytes <= BLOCK_SIZE {
                rest.push(entry);
            } else {
                blocks.push(std::mem::take(&mut rest));
                rest.push(entry);
                n_bytes = size;
            }
        }
        if n_bytes > BLOCK_SIZE / 2 {
            blocks.push(std::mem::take(&mut rest));
            n_bytes = 0;
        }
        let size = (BLOCK_SIZE * blocks.len() + n_bytes) as u64;
        Self {
            blocks,
            inline: rest,
            size,
            nlink,
        }
    }

    fn write_block(out: &mut impl Output, layout: Option<&Layout>, block: &[DirEnt<'_>]) {
        let mut name_offset = DIRENT * block.len();
        for entry in block {
            let nid = match entry.inode {
                Ref::Known(idx) => nid(layout, idx),
                // Every reference is resolved before writing.
                Ref::Deferred(_) => 0,
            };
            let mut b = Bytes(Vec::with_capacity(DIRENT));
            b.u64(nid);
            // A block is at most 4 KiB.
            b.u16(name_offset as u16);
            b.u8(entry.file_type as u8);
            b.u8(0);
            out.write(&b.0);
            name_offset += entry.name.len();
        }
        for entry in block {
            out.write(entry.name);
        }
    }

    fn write_blocks(&self, out: &mut impl Output, layout: Option<&Layout>) {
        for block in &self.blocks {
            Self::write_block(out, layout, block);
            out.pad(BLOCK_SIZE);
        }
    }

    fn meta(&self, block_start: usize) -> Result<Meta, Error> {
        let blkaddr = u32::try_from(block_start / BLOCK_SIZE).map_err(|_| too_large("blocks"))?;
        let (layout, u) = if self.inline.is_empty() {
            (DataLayout::FlatPlain, blkaddr)
        } else if !self.blocks.is_empty() {
            (DataLayout::FlatInline, blkaddr)
        } else {
            (DataLayout::FlatInline, 0)
        };
        Ok(Meta {
            layout,
            u,
            size: self.size,
            nlink: self.nlink,
        })
    }
}

/// log2 of the chunk size for a file of `size` bytes: the smallest power
/// of two that holds it, at least a block, at most 2⁴³.
fn chunk_bits(size: u64) -> u32 {
    let bits = 64 - size.saturating_sub(1).leading_zeros();
    bits.clamp(
        u32::from(format::BLOCK_BITS),
        31 + u32::from(format::BLOCK_BITS),
    )
}

fn chunk_count(size: u64) -> u64 {
    size.div_ceil(1u64 << chunk_bits(size))
}

impl LeafInfo<'_> {
    fn file_type(&self) -> FileType {
        match self.content {
            LeafContent::User(Content::Symlink(_)) => FileType::Symlink,
            LeafContent::User(_) => FileType::Regular,
            LeafContent::Whiteout => FileType::CharacterDevice,
        }
    }

    fn meta(&self, block_start: usize) -> Result<Meta, Error> {
        let blkaddr = || u32::try_from(block_start / BLOCK_SIZE).map_err(|_| too_large("blocks"));
        let (layout, u, size) = match self.content {
            LeafContent::User(Content::Inline(data)) if data.is_empty() => {
                (DataLayout::FlatPlain, 0, 0)
            }
            LeafContent::User(Content::Inline(data)) => {
                (DataLayout::FlatInline, 0, data.len() as u64)
            }
            LeafContent::User(Content::Object { size, .. }) => {
                let format = chunk_bits(*size) - u32::from(format::BLOCK_BITS);
                let u = if self.n_data_blocks > 0 {
                    // The low bits are the format, which is under 32.
                    (blkaddr()? & 0xFFFF_0000) + format
                } else {
                    format
                };
                (DataLayout::ChunkBased, u, *size)
            }
            LeafContent::User(Content::Symlink(target)) if self.n_data_blocks > 0 => {
                (DataLayout::FlatPlain, blkaddr()?, target.len() as u64)
            }
            LeafContent::User(Content::Symlink(target)) => {
                (DataLayout::FlatInline, 0, target.len() as u64)
            }
            LeafContent::Whiteout => (DataLayout::FlatPlain, 0, 0),
        };
        Ok(Meta {
            layout,
            u,
            size,
            nlink: self.nlink,
        })
    }

    fn write_inline(&self, out: &mut impl Output) {
        match self.content {
            LeafContent::User(Content::Inline(data)) => out.write(data),
            LeafContent::User(Content::Object { .. }) => {
                for _ in 0..self.tail / 4 {
                    out.write(&[0xff; 4]);
                }
            }
            LeafContent::User(Content::Symlink(target)) if self.n_data_blocks == 0 => {
                out.write(target);
            }
            _ => {}
        }
    }

    fn write_blocks(&self, out: &mut impl Output) {
        if self.n_data_blocks == 0 {
            return;
        }
        match self.content {
            LeafContent::User(Content::Symlink(target)) => {
                out.write(target);
                out.pad(BLOCK_SIZE);
            }
            LeafContent::User(Content::Object { .. }) => {
                for _ in 0..MAX_NONINLINE_CHUNKS {
                    out.write(&[0xff; 4]);
                }
            }
            _ => {}
        }
    }
}

impl Inode<'_> {
    fn file_type(&self) -> FileType {
        match &self.content {
            InodeContent::Dir(_) => FileType::Directory,
            InodeContent::Leaf(leaf) => leaf.file_type(),
        }
    }

    fn tail(&self) -> usize {
        match &self.content {
            InodeContent::Leaf(leaf) => leaf.tail,
            InodeContent::Dir(_) => 0,
        }
    }

    /// Whether the compact header can hold it. Every modification time is
    /// zero, so it only depends on the sizes.
    fn compact(&self, size: u64, nlink: usize) -> bool {
        nlink <= usize::from(u16::MAX)
            && self.stat.uid <= u32::from(u16::MAX)
            && self.stat.gid <= u32::from(u16::MAX)
            && size <= u64::from(u32::MAX)
    }

    fn header_size(compact: bool) -> usize {
        if compact {
            COMPACT_INODE
        } else {
            EXTENDED_INODE
        }
    }

    fn write(
        &self,
        out: &mut impl Output,
        layout: Option<&Layout>,
        idx: usize,
    ) -> Result<(), Error> {
        let start = block_start(layout, idx);
        let meta = match &self.content {
            InodeContent::Dir(dir) => dir.meta(start)?,
            InodeContent::Leaf(leaf) => leaf.meta(start)?,
        };
        let xattr_size = self.xattrs.byte_size();
        let compact = self.compact(meta.size, meta.nlink);
        let header = Self::header_size(compact);
        out.pad(INODE_SLOT);
        let file_type = self.file_type();

        // A symbolic link or chunk index moved to a data block starts at
        // the next block: mkcomposefs counts the link's whole target as
        // part of its inode, which then always crosses a block.
        let moved = match &self.content {
            InodeContent::Leaf(leaf) => leaf.n_data_blocks > 0,
            InodeContent::Dir(_) => false,
        };
        if moved {
            if let Some(pad) = to_boundary(out.len()) {
                out.zeros(pad);
            }
        } else if meta.layout == DataLayout::ChunkBased {
            let start = out.len() + header + xattr_size;
            if let Some(remainder) = to_boundary(start)
                && remainder < self.tail()
            {
                out.zeros(slot_padding(remainder));
            }
        }
        if meta.layout == DataLayout::FlatInline {
            let inline = (meta.size % BLOCK_SIZE as u64) as usize;
            let pos = out.len();
            if file_type == FileType::Symlink {
                if pos % BLOCK_SIZE + header + xattr_size + inline > BLOCK_SIZE
                    && let Some(pad) = to_boundary(pos)
                {
                    out.zeros(pad);
                }
            } else if let Some(remainder) = to_boundary(pos + header + xattr_size)
                && remainder < inline
            {
                out.zeros(slot_padding(remainder));
            }
        }

        let xattr_icount = match xattr_size {
            0 => 0,
            n => u16::try_from(1 + (n - XATTR_HEADER) / 4)
                .map_err(|_| too_large("an inode's extended attributes"))?,
        };
        out.note_inode();
        let nlink = u32::try_from(meta.nlink).map_err(|_| too_large("links"))?;
        let ino = u32::try_from(idx).map_err(|_| too_large("inodes"))?;
        out.write(&format::inode_header(&format::InodeHeader {
            compact,
            layout: meta.layout,
            xattr_icount,
            // The type's bits and the permissions don't overlap.
            mode: file_type.mode_bits() + self.stat.mode,
            nlink,
            size: meta.size,
            u: meta.u,
            ino,
            uid: self.stat.uid,
            gid: self.stat.gid,
        }));
        self.xattrs.write(out, layout);
        match &self.content {
            InodeContent::Dir(dir) => Dir::write_block(out, layout, &dir.inline),
            InodeContent::Leaf(leaf) => leaf.write_inline(out),
        }
        out.pad(INODE_SLOT);
        Ok(())
    }

    fn write_blocks(&self, out: &mut impl Output, layout: Option<&Layout>) {
        match &self.content {
            InodeContent::Dir(dir) => dir.write_blocks(out, layout),
            InodeContent::Leaf(leaf) => leaf.write_blocks(out),
        }
    }
}

/// Collects the inodes of a tree in breadth-first order.
struct Collector<'a> {
    fs: &'a FileSystem,
    inodes: Vec<Inode<'a>>,
    /// The inode of each hard-linked leaf, once it has one.
    hardlinks: HashMap<LeafId, usize>,
    nlinks: Vec<usize>,
}

/// How many names each leaf has.
fn nlinks(fs: &FileSystem) -> Vec<usize> {
    fn walk(dir: &Directory, counts: &mut [usize]) {
        for node in dir.entries.values() {
            match node {
                Node::Dir(d) => walk(d, counts),
                Node::Leaf(id) => {
                    if let Some(count) = counts.get_mut(id.0) {
                        *count += 1;
                    }
                }
            }
        }
    }
    let mut counts = vec![0; fs.leaves.len()];
    walk(&fs.root, &mut counts);
    counts
}

/// For each leaf, the directory that holds its first name in depth-first
/// order: its inode is placed when that directory is. Only a hard-linked
/// leaf has another.
fn canonical_dirs(
    dir: &Directory,
    seen: &mut HashSet<LeafId>,
    out: &mut HashMap<LeafId, *const Directory>,
) {
    for node in dir.entries.values() {
        match node {
            Node::Dir(d) => canonical_dirs(d, seen, out),
            Node::Leaf(id) => {
                if seen.insert(*id) {
                    out.insert(*id, std::ptr::from_ref(dir));
                }
            }
        }
    }
}

impl<'a> Collector<'a> {
    fn push(&mut self, stat: &'a Stat, content: InodeContent<'a>) -> usize {
        let mut xattrs = InodeXAttrs::default();
        if let InodeContent::Leaf(LeafInfo {
            content: LeafContent::User(Content::Object { fsverity, .. }),
            ..
        }) = &content
        {
            xattrs.add(format::XATTR_METACOPY, &format::metacopy(fsverity));
            xattrs.add(format::XATTR_REDIRECT, &format::redirect(fsverity));
        }
        for (name, value) in &stat.xattrs {
            xattrs.add(&format::stored_name(name), value);
        }
        self.inodes.push(Inode {
            stat,
            xattrs,
            content,
        });
        self.inodes.len() - 1
    }

    fn leaf(&mut self, id: LeafId) -> Option<usize> {
        // Another name of a hard-linked leaf already placed.
        if let Some(inode) = self.hardlinks.get(&id) {
            return Some(*inode);
        }
        let nlink = self.nlinks.get(id.0).copied().unwrap_or(0);
        let Leaf { stat, content } = self.fs.leaves.get(id.0)?;
        // What follows the inode and may be moved to a data block. An
        // inline file's data stays inline, and an object has at least a
        // byte (an empty one is an empty inline file).
        let tail = match content {
            LeafContent::User(Content::Symlink(target)) => target.len(),
            // One chunk index entry per chunk.
            LeafContent::User(Content::Object { size, .. }) => {
                usize::try_from(chunk_count(*size)).ok()? * 4
            }
            _ => 0,
        };
        let inode = self.push(
            stat,
            InodeContent::Leaf(LeafInfo {
                content,
                nlink,
                n_data_blocks: 0,
                tail,
            }),
        );
        self.hardlinks.insert(id, inode);
        Some(inode)
    }

    fn collect(&mut self) -> Result<(), Error> {
        let fs = self.fs;
        let mut canonical = HashMap::new();
        canonical_dirs(&fs.root, &mut HashSet::new(), &mut canonical);
        let root = self.push(&fs.root.stat, InodeContent::Dir(Dir::default()));
        let mut queue: VecDeque<(&'a Directory, usize, usize)> = VecDeque::new();
        queue.push_back((&fs.root, root, root));
        let mut listings: Vec<(usize, Vec<DirEnt<'a>>)> = Vec::new();
        while let Some((dir, parent, me)) = queue.pop_front() {
            let mut entries = vec![
                DirEnt {
                    name: b".",
                    inode: Ref::Known(me),
                    file_type: FileType::Directory,
                },
                DirEnt {
                    name: b"..",
                    inode: Ref::Known(parent),
                    file_type: FileType::Directory,
                },
            ];
            for (name, node) in &dir.entries {
                match node {
                    Node::Dir(sub) => {
                        let child = self.push(&sub.stat, InodeContent::Dir(Dir::default()));
                        queue.push_back((sub, me, child));
                        entries.push(DirEnt {
                            name,
                            inode: Ref::Known(child),
                            file_type: FileType::Directory,
                        });
                    }
                    Node::Leaf(id) => {
                        let here = canonical
                            .get(id)
                            .is_none_or(|d| std::ptr::eq(*d, std::ptr::from_ref(dir)));
                        let inode = if here {
                            Ref::Known(self.leaf(*id).ok_or_else(|| too_large("files"))?)
                        } else if let Some(inode) = self.hardlinks.get(id) {
                            Ref::Known(*inode)
                        } else {
                            Ref::Deferred(*id)
                        };
                        let file_type = match inode {
                            Ref::Known(i) => self
                                .inodes
                                .get(i)
                                .map_or(FileType::Regular, Inode::file_type),
                            Ref::Deferred(_) => FileType::Regular,
                        };
                        entries.push(DirEnt {
                            name,
                            inode,
                            file_type,
                        });
                    }
                }
            }
            entries.sort_unstable_by_key(|e| e.name);
            listings.push((me, entries));
        }
        for (me, mut entries) in listings {
            for entry in &mut entries {
                if let Ref::Deferred(id) = entry.inode {
                    let inode = *self.hardlinks.get(&id).ok_or_else(|| too_large("links"))?;
                    entry.inode = Ref::Known(inode);
                    entry.file_type = self
                        .inodes
                        .get(inode)
                        .map_or(FileType::Regular, Inode::file_type);
                }
            }
            if let Some(inode) = self.inodes.get_mut(me) {
                inode.content = InodeContent::Dir(Dir::from_entries(entries));
            }
        }
        Ok(())
    }
}

/// Moves attributes several inodes have to the shared table, and returns
/// it. The table is sorted by full name, last first, as `mkcomposefs`
/// writes it.
fn share_xattrs(inodes: &mut [Inode<'_>]) -> Vec<XAttr> {
    for inode in inodes.iter_mut() {
        inode.xattrs.local.sort_by(XAttr::cmp_full);
    }
    let mut counts: BTreeMap<XAttr, usize> = BTreeMap::new();
    for inode in inodes.iter() {
        for attr in &inode.xattrs.local {
            *counts.entry(attr.clone()).or_default() += 1;
        }
    }
    let mut shared: Vec<XAttr> = counts
        .into_iter()
        .filter(|(_, n)| *n > 1)
        .map(|(a, _)| a)
        .collect();
    shared.sort_by(XAttr::cmp_full);
    let n = shared.len();
    let index: BTreeMap<XAttr, usize> = shared
        .iter()
        .enumerate()
        .map(|(i, a)| (a.clone(), n - 1 - i))
        .collect();
    shared.reverse();
    for inode in inodes.iter_mut() {
        let xattrs = &mut inode.xattrs;
        xattrs.local.retain(|attr| match index.get(attr) {
            Some(i) => {
                xattrs.shared.push(*i);
                false
            }
            None => true,
        });
    }
    shared
}

/// Moves to a data block what doesn't fit inline: a symbolic link whose
/// inode would fill a block, or an object's chunk index that would cross
/// one.
fn fix_data_blocks(inodes: &mut [Inode<'_>]) {
    for inode in inodes.iter_mut() {
        let xattr_size = inode.xattrs.byte_size();
        let move_out = match &inode.content {
            InodeContent::Leaf(leaf) => match leaf.content {
                LeafContent::User(Content::Symlink(_)) => {
                    let header = Inode::header_size(inode.compact(leaf.tail as u64, leaf.nlink));
                    header + xattr_size + leaf.tail >= BLOCK_SIZE
                }
                LeafContent::User(Content::Object { .. }) => {
                    leaf.tail + xattr_size % INODE_SLOT > BLOCK_SIZE
                }
                _ => false,
            },
            _ => false,
        };
        if move_out && let InodeContent::Leaf(leaf) = &mut inode.content {
            leaf.n_data_blocks = 1;
            leaf.tail = 0;
        }
    }
}

/// Where things land, as the first pass finds them.
#[derive(Default)]
struct Layout {
    inodes: Vec<usize>,
    inodes_end: usize,
    xattrs: Vec<usize>,
    blocks: Vec<usize>,
    end: usize,
}

trait Output {
    fn write(&mut self, data: &[u8]);
    fn len(&self) -> usize;
    fn pad(&mut self, alignment: usize) {
        let padding = self.len().next_multiple_of(alignment) - self.len();
        self.zeros(padding);
    }
    fn zeros(&mut self, n: usize);
    fn note_inode(&mut self);
    fn note_inodes_end(&mut self);
    fn note_xattr(&mut self);
    fn note_block(&mut self);
    fn note_end(&mut self);
}

/// A node's ID: its offset in inode slots, once the first pass placed it.
fn nid(layout: Option<&Layout>, idx: usize) -> u64 {
    layout
        .and_then(|l| l.inodes.get(idx))
        .map_or(0, |offset| (offset / INODE_SLOT) as u64)
}

/// A shared attribute's reference: its offset, in 4-byte words, from the
/// start of the block the inodes end in.
fn xattr_ref(layout: Option<&Layout>, idx: usize) -> u32 {
    layout
        .and_then(|l| {
            let offset = l.xattrs.get(idx)?;
            let words = (l.inodes_end % BLOCK_SIZE + offset - l.inodes_end) / 4;
            u32::try_from(words).ok()
        })
        .unwrap_or(0)
}

/// Where an inode's blocks start.
fn block_start(layout: Option<&Layout>, idx: usize) -> usize {
    layout.and_then(|l| l.blocks.get(idx).copied()).unwrap_or(0)
}

#[derive(Default)]
struct FirstPass {
    offset: usize,
    layout: Layout,
}

impl Output for FirstPass {
    fn write(&mut self, data: &[u8]) {
        self.offset += data.len();
    }
    fn len(&self) -> usize {
        self.offset
    }
    fn zeros(&mut self, n: usize) {
        self.offset += n;
    }
    fn note_inode(&mut self) {
        self.layout.inodes.push(self.offset);
    }
    fn note_inodes_end(&mut self) {
        self.layout.inodes_end = self.offset;
    }
    fn note_xattr(&mut self) {
        self.layout.xattrs.push(self.offset);
    }
    fn note_block(&mut self) {
        self.layout.blocks.push(self.offset);
    }
    fn note_end(&mut self) {
        self.layout.end = self.offset;
    }
}

struct SecondPass {
    out: Vec<u8>,
}

impl Output for SecondPass {
    fn write(&mut self, data: &[u8]) {
        self.out.extend_from_slice(data);
    }
    fn len(&self) -> usize {
        self.out.len()
    }
    fn zeros(&mut self, n: usize) {
        self.out.resize(self.out.len() + n, 0);
    }
    fn note_inode(&mut self) {}
    fn note_inodes_end(&mut self) {}
    fn note_xattr(&mut self) {}
    fn note_block(&mut self) {}
    fn note_end(&mut self) {}
}

/// Writes the image; on the first pass with no `layout`, on the second
/// with the first's.
fn write_image(
    out: &mut impl Output,
    layout: Option<&Layout>,
    inodes: &[Inode<'_>],
    shared: &[XAttr],
    flags: u32,
) -> Result<(), Error> {
    out.write(&format::composefs_header(flags));
    out.pad(1024);
    let (root_nid, blocks, xattr_blkaddr) = match layout {
        Some(l) => (
            u16::try_from(nid(layout, 0)).map_err(|_| too_large("the root's place"))?,
            u32::try_from(l.end / BLOCK_SIZE).map_err(|_| too_large("blocks"))?,
            u32::try_from(l.inodes_end / BLOCK_SIZE).map_err(|_| too_large("blocks"))?,
        ),
        None => (0, 0, 0),
    };
    out.write(&format::superblock(&format::Superblock {
        root_nid,
        inos: inodes.len() as u64,
        blocks,
        xattr_blkaddr,
    }));
    for (idx, inode) in inodes.iter().enumerate() {
        inode.write(out, layout, idx)?;
    }
    out.pad(INODE_SLOT);
    out.note_inodes_end();
    for attr in shared {
        out.note_xattr();
        attr.write(out);
    }
    out.pad(BLOCK_SIZE);
    for inode in inodes {
        out.note_block();
        inode.write_blocks(out, layout);
    }
    out.note_end();
    Ok(())
}

/// The tree with format version 1's whiteout stubs: a character device
/// 0:0 named `00` to `ff` at the root, where nothing has that name, with
/// the root's owner and SELinux label.
fn with_whiteouts(fs: &FileSystem) -> FileSystem {
    let mut fs = fs.clone();
    let mut xattrs = BTreeMap::new();
    if let Some(label) = fs.root.stat.xattrs.get(format::XATTR_SELINUX) {
        xattrs.insert(format::XATTR_SELINUX.to_vec(), label.clone());
    }
    let stat = Stat {
        mode: 0o644,
        uid: fs.root.stat.uid,
        gid: fs.root.stat.gid,
        xattrs,
    };
    for i in 0..=255u8 {
        let name = format!("{i:02x}").into_bytes();
        if fs.root.entries.contains_key(&name) {
            continue;
        }
        let id = LeafId(fs.leaves.len());
        fs.leaves.push(Leaf {
            stat: stat.clone(),
            content: LeafContent::Whiteout,
        });
        fs.root.entries.insert(name, Node::Leaf(id));
    }
    fs
}

pub(crate) fn write(fs: &FileSystem) -> Result<Vec<u8>, Error> {
    let fs = with_whiteouts(fs);
    let mut collector = Collector {
        fs: &fs,
        inodes: Vec::new(),
        hardlinks: HashMap::new(),
        nlinks: nlinks(&fs),
    };
    collector.collect()?;
    let mut inodes = collector.inodes;
    if let Some(root) = inodes.first_mut() {
        root.xattrs.add(format::XATTR_OPAQUE_ROOT, b"y");
    }
    let has_acl = inodes.iter().any(|inode| {
        inode
            .xattrs
            .local
            .iter()
            .any(|a| format::XATTR_ACL.contains(&a.prefix))
    });
    let flags = if has_acl {
        format::COMPOSEFS_HAS_ACL
    } else {
        0
    };
    let shared = share_xattrs(&mut inodes);
    fix_data_blocks(&mut inodes);

    let mut first = FirstPass::default();
    write_image(&mut first, None, &inodes, &shared, flags)?;
    let mut second = SecondPass {
        out: Vec::with_capacity(first.offset),
    };
    write_image(&mut second, Some(&first.layout), &inodes, &shared, flags)?;
    Ok(second.out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_chunk_index_in_a_data_block_far_into_the_image_names_its_block() {
        // Only an image over 256 MiB reaches a block address with high
        // bits, which the format keeps beside the chunk format.
        let content = LeafContent::User(Content::Object {
            fsverity: [0; 32],
            size: 1 << 20,
        });
        let mut leaf = LeafInfo {
            content: &content,
            nlink: 1,
            n_data_blocks: 1,
            tail: 0,
        };
        let format = chunk_bits(1 << 20) - u32::from(format::BLOCK_BITS);
        let far = 0x1_2345 * BLOCK_SIZE;
        assert_eq!(leaf.meta(far).unwrap().u, 0x1_0000 + format);
        assert_eq!(leaf.meta(BLOCK_SIZE).unwrap().u, format);
        leaf.n_data_blocks = 0;
        assert_eq!(leaf.meta(far).unwrap().u, format);
        assert_eq!(chunk_bits(0), 12);
        assert_eq!(chunk_bits(1), 12);
        assert_eq!(chunk_bits((1 << 13) + 1), 14);
    }
}
