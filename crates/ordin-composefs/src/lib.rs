// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! Writing composefs images (ORD-220).
//!
//! A composefs image is an erofs file system that holds only metadata:
//! directories, symlinks, owners, modes and extended attributes, small
//! files inline, and for every other regular file an overlayfs redirect to
//! an object named by its fs-verity digest, with that digest, so the
//! kernel checks each file as it reads it. Mounted over the object store
//! with overlayfs, it is the whole tree.
//!
//! [`FileSystem`] is the tree to write, and [`FileSystem::write`] writes it
//! as a composefs image of format version 1, byte for byte what C
//! `mkcomposefs --min-version=1` writes for the same tree. The writer
//! follows composefs-rs (<https://github.com/composefs/composefs-rs>,
//! commit `424c820`, MIT OR Apache-2.0), cut down to what Ordin needs:
//! directories, regular files, symbolic links and hard links, all with
//! modification time zero. The same tree always gives the same bytes.
//!
//! A tree is checked as it is built, and the writer returns an error
//! rather than panic on anything the format can't hold.

mod format;
mod writer;
mod xxh32;

use std::collections::BTreeMap;

/// The largest file kept inline in the image rather than as an object, as
/// composefs does it.
pub const MAX_INLINE: usize = 64;

/// The longest symbolic link target.
pub const MAX_SYMLINK: usize = 4095;

/// The longest name of a directory entry, and of an extended attribute
/// without its namespace.
pub const MAX_NAME: usize = 255;

/// The largest value of an extended attribute.
pub const MAX_XATTR_VALUE: usize = 65535;

/// The most extended attributes one inode may have.
pub const MAX_XATTRS: usize = 64;

/// The largest file, as Ordin's trees and `mkcomposefs` both allow:
/// 2⁵³−1 bytes.
pub const MAX_SIZE: u64 = (1 << 53) - 1;

/// Why a tree can't be built or written.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// A path isn't absolute, or a name in it is empty, `.`, `..`, too
    /// long, or holds a NUL.
    #[error("{0:?} isn't a valid path in an image")]
    BadPath(String),
    /// A path's parent isn't there, or isn't a directory.
    #[error("{0}: its parent directory isn't in the image")]
    NoParent(String),
    /// Something is at the path already.
    #[error("{0}: something is there already")]
    Exists(String),
    /// A mode has bits besides the permissions, setuid, setgid and sticky.
    #[error("{0}: mode {1:o} has bits besides permissions, setuid, setgid and sticky")]
    BadMode(String, u32),
    /// An inline file is larger than [`MAX_INLINE`].
    #[error("{0}: {1} bytes is too large to keep inline")]
    TooLargeInline(String, usize),
    /// A file is larger than [`MAX_SIZE`].
    #[error("{0}: {1} bytes is larger than a file may be")]
    TooLargeFile(String, u64),
    /// A symbolic link's target is empty, longer than [`MAX_SYMLINK`], or
    /// holds a NUL.
    #[error("{0}: a symbolic link's target must be 1 to {MAX_SYMLINK} bytes, without NUL")]
    BadSymlink(String),
    /// An extended attribute can't be stored.
    #[error("{0}: extended attribute {1:?}: {2}")]
    BadXattr(String, String, &'static str),
    /// A hard link names a file that isn't in the image.
    #[error("{0}: a hard link to a file that isn't in the image")]
    NoSuchFile(String),
    /// The image would exceed one of the format's limits.
    #[error("the image is too large: {0}")]
    TooLarge(&'static str),
}

/// Who owns an inode, its permissions, and its extended attributes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Stat {
    /// Permission bits, setuid, setgid and sticky.
    pub mode: u16,
    /// The owning user.
    pub uid: u32,
    /// The owning group.
    pub gid: u32,
    /// Extended attributes, by full name.
    pub xattrs: BTreeMap<Vec<u8>, Vec<u8>>,
}

/// What a regular file or symbolic link holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Content {
    /// A file kept in the image itself: at most [`MAX_INLINE`] bytes.
    Inline(Vec<u8>),
    /// A file kept as an object, named by its fs-verity digest (SHA-256,
    /// 4 KiB blocks, no salt), of `size` bytes.
    Object {
        /// The fs-verity digest.
        fsverity: [u8; 32],
        /// The size in bytes.
        size: u64,
    },
    /// A symbolic link to this target.
    Symlink(Vec<u8>),
}

/// A file or symbolic link, by its place among the tree's leaves.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LeafId(usize);

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum LeafContent {
    User(Content),
    /// One of the 256 whiteout stubs format version 1 adds at the root: a
    /// character device 0:0.
    Whiteout,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Leaf {
    pub(crate) stat: Stat,
    pub(crate) content: LeafContent,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Node {
    Dir(Directory),
    Leaf(LeafId),
}

/// A directory and what it holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Directory {
    pub(crate) stat: Stat,
    pub(crate) entries: BTreeMap<Vec<u8>, Node>,
}

/// A tree to write as an image. Its root is the image's root: the mount
/// point.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileSystem {
    pub(crate) root: Directory,
    pub(crate) leaves: Vec<Leaf>,
}

/// The names in an absolute path; none for the root.
fn names(path: &str) -> Result<Vec<&[u8]>, Error> {
    let bad = || Error::BadPath(path.to_owned());
    let rest = path.strip_prefix('/').ok_or_else(bad)?;
    if rest.is_empty() {
        return Ok(Vec::new());
    }
    rest.split('/')
        .map(|name| {
            let ok = !name.is_empty()
                && name != "."
                && name != ".."
                && name.len() <= MAX_NAME
                && !name.contains('\0');
            if ok { Ok(name.as_bytes()) } else { Err(bad()) }
        })
        .collect()
}

fn check_stat(path: &str, stat: &Stat) -> Result<(), Error> {
    if stat.mode & !0o7777 != 0 {
        return Err(Error::BadMode(path.to_owned(), u32::from(stat.mode)));
    }
    if stat.xattrs.len() > MAX_XATTRS {
        return Err(Error::BadXattr(
            path.to_owned(),
            String::new(),
            "too many extended attributes",
        ));
    }
    for (name, value) in &stat.xattrs {
        let shown = || String::from_utf8_lossy(name).into_owned();
        let suffix = format::xattr_suffix(name).len();
        if name.is_empty() || suffix > MAX_NAME || name.contains(&0) {
            return Err(Error::BadXattr(path.to_owned(), shown(), "bad name"));
        }
        if value.len() > MAX_XATTR_VALUE {
            return Err(Error::BadXattr(path.to_owned(), shown(), "value too large"));
        }
    }
    Ok(())
}

impl FileSystem {
    /// An empty tree whose root has `root`.
    ///
    /// # Errors
    ///
    /// Returns an error if `root` has bits besides permissions in its
    /// mode, or an extended attribute the format can't hold.
    pub fn new(root: Stat) -> Result<Self, Error> {
        check_stat("/", &root)?;
        Ok(Self {
            root: Directory {
                stat: root,
                entries: BTreeMap::new(),
            },
            leaves: Vec::new(),
        })
    }

    /// The directory `names` leads to, if it is one.
    fn dir_mut(&mut self, names: &[&[u8]]) -> Option<&mut Directory> {
        let mut dir = &mut self.root;
        for name in names {
            match dir.entries.get_mut(*name) {
                Some(Node::Dir(d)) => dir = d,
                _ => return None,
            }
        }
        Some(dir)
    }

    /// Puts `node` at `path`, whose parent must be a directory.
    fn insert(&mut self, path: &str, node: Node) -> Result<(), Error> {
        let names = names(path)?;
        let Some((last, parents)) = names.split_last() else {
            return Err(Error::Exists(path.to_owned()));
        };
        let parent = self
            .dir_mut(parents)
            .ok_or_else(|| Error::NoParent(path.to_owned()))?;
        if parent.entries.contains_key(*last) {
            return Err(Error::Exists(path.to_owned()));
        }
        parent.entries.insert(last.to_vec(), node);
        Ok(())
    }

    /// Adds a directory at `path`.
    ///
    /// # Errors
    ///
    /// Returns an error if the path isn't valid, its parent isn't a
    /// directory in the tree, something is there already, or `stat` can't
    /// be stored.
    pub fn add_dir(&mut self, path: &str, stat: Stat) -> Result<(), Error> {
        check_stat(path, &stat)?;
        self.insert(
            path,
            Node::Dir(Directory {
                stat,
                entries: BTreeMap::new(),
            }),
        )
    }

    /// Adds a regular file or symbolic link at `path`, and returns it for
    /// hard links.
    ///
    /// # Errors
    ///
    /// As [`FileSystem::add_dir`], and if inline content is larger than
    /// [`MAX_INLINE`], an object larger than [`MAX_SIZE`], or a symbolic
    /// link's target isn't 1 to [`MAX_SYMLINK`] bytes without NUL.
    pub fn add_leaf(&mut self, path: &str, stat: Stat, content: Content) -> Result<LeafId, Error> {
        check_stat(path, &stat)?;
        match &content {
            Content::Inline(data) if data.len() > MAX_INLINE => {
                return Err(Error::TooLargeInline(path.to_owned(), data.len()));
            }
            Content::Object { size, .. } if *size > MAX_SIZE => {
                return Err(Error::TooLargeFile(path.to_owned(), *size));
            }
            Content::Symlink(target)
                if target.is_empty() || target.len() > MAX_SYMLINK || target.contains(&0) =>
            {
                return Err(Error::BadSymlink(path.to_owned()));
            }
            _ => {}
        }
        // An empty file has nothing to point at, so it is written like
        // an empty inline one, as mkcomposefs does.
        let content = match content {
            Content::Object { size: 0, .. } => Content::Inline(Vec::new()),
            other => other,
        };
        let id = LeafId(self.leaves.len());
        self.insert(path, Node::Leaf(id))?;
        self.leaves.push(Leaf {
            stat,
            content: LeafContent::User(content),
        });
        Ok(id)
    }

    /// Adds another name for `leaf` at `path`: a hard link.
    ///
    /// # Errors
    ///
    /// As [`FileSystem::add_dir`], and if `leaf` isn't in this tree.
    pub fn add_link(&mut self, path: &str, leaf: LeafId) -> Result<(), Error> {
        if leaf.0 >= self.leaves.len() {
            return Err(Error::NoSuchFile(path.to_owned()));
        }
        self.insert(path, Node::Leaf(leaf))
    }

    /// The tree as a composefs image, format version 1.
    ///
    /// # Errors
    ///
    /// Returns [`Error::TooLarge`] if the image would exceed a limit of
    /// the format.
    pub fn write(&self) -> Result<Vec<u8>, Error> {
        writer::write(self)
    }
}

#[cfg(test)]
mod tests;
