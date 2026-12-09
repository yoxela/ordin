// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! Disk images (ORD-231): a raw disk with a GUID partition table, an
//! empty EFI system partition, and a root file system holding a first
//! generation, ready for boot entries (milestone 4).
//!
//! [`image`] creates the file, which must not exist, at the size asked
//! for (sparse), and then:
//!
//! 1. formats the EFI system partition as FAT32 (`mkfs.fat`) and the
//!    root as ext4 with fs-verity (`mke2fs`), each at its offset in the
//!    file, which needs no root;
//! 2. writes the partition table ([`gpt`]): the partitions' types are the
//!    Discoverable Partitions Specification's, so no fstab is needed;
//! 3. attaches the root partition to a loop device (`losetup`), checks the
//!    device is backed by the image, and mounts it detached ([`disk`]);
//! 4. makes `/efi`, the EFI system partition's mount point, and installs
//!    the first generation into the root with `ordin_install::install_at`,
//!    with fs-verity required and owners set;
//! 5. syncs, unmounts and detaches, and waits up to five seconds for the
//!    kernel to let the loop device go: something else, such as udev,
//!    may still have it open for a moment. If it hasn't by then, it says
//!    so in a warning; the kernel detaches it by itself.
//!
//! Mounting needs root, and so does an install a system can boot from
//! (owners, and fs-verity on the image's file system), so [`image`] runs
//! only as root. If anything fails, it unmounts, detaches and removes the
//! file, or says what it couldn't.
//!
//! The programs it runs are found only in the system's own directories
//! and checked first ([`tools`]).

use std::fmt;
use std::path::Path;
use std::str::FromStr;

use ordin_install::{Installed, LocalDir, Options, Owners, Trust, Verity, install_at};
use ordin_solve::Request;

pub mod gpt;
pub mod tools;

mod disk;

pub use gpt::{Guid, Guids, Layout, LayoutError, MIB, Partition};
pub use tools::{DIRS, Tool, Tools};

use disk::{Created, Loop, make_efi, mount, prepare, reopen, sync};

/// A size on the command line: a whole number of MiB, GiB or TiB, such as
/// `512M`, `4G` or `1T` (`MiB`, `GiB` and `TiB` work too).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Size(u64);

impl Size {
    /// The size of `bytes` bytes.
    #[must_use]
    pub const fn new(bytes: u64) -> Self {
        Self(bytes)
    }

    /// The size of `n` MiB, if it fits.
    #[must_use]
    pub fn mib(n: u64) -> Option<Self> {
        n.checked_mul(MIB).map(Self)
    }

    /// The size in bytes.
    #[must_use]
    pub const fn bytes(self) -> u64 {
        self.0
    }
}

/// A size that isn't one.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
#[error("give a size as a whole number of M, G or T, such as 512M, 4G or 1T")]
pub struct SizeError;

impl FromStr for Size {
    type Err = SizeError;

    fn from_str(s: &str) -> Result<Self, SizeError> {
        let split = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
        let (digits, unit) = s.split_at(split);
        let shift = match unit {
            "M" | "MiB" => 20,
            "G" | "GiB" => 30,
            "T" | "TiB" => 40,
            _ => return Err(SizeError),
        };
        // Nothing, or too many digits, doesn't parse.
        let n: u64 = digits.parse().map_err(|_| SizeError)?;
        n.checked_mul(1 << shift).map(Self).ok_or(SizeError)
    }
}

impl fmt::Display for Size {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if !self.0.is_multiple_of(MIB) {
            return write!(f, "{} bytes", self.0);
        }
        let (n, unit) = [(40, "TiB"), (30, "GiB")]
            .into_iter()
            .find(|(shift, _)| self.0 != 0 && self.0.is_multiple_of(1 << shift))
            .map_or((self.0 / MIB, "MiB"), |(shift, unit)| {
                (self.0 >> shift, unit)
            });
        write!(f, "{n} {unit}")
    }
}

/// Why an image wasn't made.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Not run as root.
    #[error(
        "making a disk image needs root: its root partition is mounted to install into, with owners and fs-verity"
    )]
    NotRoot,
    /// The disk can't be laid out as asked.
    #[error(transparent)]
    Layout(#[from] LayoutError),
    /// No random bytes for the disk's GUIDs.
    #[error("no random bytes for the disk's GUIDs: {0}")]
    Random(getrandom::Error),
    /// A program isn't there, isn't to be trusted, or failed.
    #[error("{tool} {why}")]
    Tool {
        /// The program.
        tool: &'static str,
        /// What went wrong.
        why: String,
    },
    /// The image file couldn't be created or written.
    #[error("{0}")]
    Out(String),
    /// The root partition couldn't be attached or mounted.
    #[error("{0}")]
    Mount(String),
    /// The install into the root partition failed.
    #[error(transparent)]
    Install(#[from] ordin_install::Error),
    /// Making the image failed, and the kernel hadn't let its loop device
    /// go when this returned. Nothing is left to do: it detaches the
    /// device by itself.
    #[error("{error}; {warning}")]
    Lingered {
        /// Why it failed.
        error: Box<Error>,
        /// The loop device still in use.
        warning: String,
    },
    /// Making the image failed, and what was made couldn't all be undone.
    #[error("{error}; {left} is left, and must be removed by hand")]
    Unfinished {
        /// Why it failed.
        error: Box<Error>,
        /// What is left, and why.
        left: String,
    },
}

/// What [`image`] made.
#[derive(Debug)]
pub struct Imaged {
    /// The disk's layout.
    pub layout: Layout,
    /// What was installed into its root partition.
    pub installed: Installed,
    /// Warnings: that the kernel hadn't let the loop device go yet.
    pub warnings: Vec<String>,
}

/// What an image's root partition is called in messages.
#[must_use]
pub fn root_shown(out: &Path) -> String {
    format!("{}, partition 2", out.display())
}

/// Makes the disk image `out`, `size` bytes with an EFI system partition
/// of `esp`, and installs what `request` asks for, from `source`, into its
/// root partition, as [`ordin_install::install`] would. The root
/// partition's type is for `request.arch`.
///
/// # Errors
///
/// Not run as root, a program is missing or not to be trusted, the sizes
/// don't make a disk, `out` is there already or can't be created; and,
/// having removed it again, if a partition can't be formatted, attached
/// or mounted, or the install fails ([`Error::Install`]).
pub fn image(
    out: &Path,
    size: Size,
    esp: Size,
    source: &LocalDir,
    request: &Request,
    trust: &Trust<'_>,
) -> Result<Imaged, Error> {
    let guids = Guids::random().map_err(Error::Random)?;
    let layout = Layout::new(size.bytes(), esp.bytes(), request.arch, guids)?;
    if !rustix::process::geteuid().is_root() {
        return Err(Error::NotRoot);
    }
    let dirs = DIRS.map(Path::new);
    let tools = Tools::find(&dirs)?;
    let created = Created::new(out)?;
    let shown = root_shown(out);
    let options = Options {
        verity: Verity::Require,
        owners: Owners::Set,
    };
    match fill(&created, &tools, &layout, |root| {
        install_at(root, &shown, source, request, trust, options)
    }) {
        Ok((installed, warnings)) => Ok(Imaged {
            layout,
            installed,
            warnings,
        }),
        Err(e) => Err(created.remove(e)),
    }
}

/// Sizes, formats, partitions and fills the image `created`; `install`
/// installs into its root file system, opened. Gives what was installed,
/// and a warning if the kernel hadn't let the loop device go yet.
fn fill<F>(
    created: &Created,
    tools: &Tools,
    layout: &Layout,
    install: F,
) -> Result<(Installed, Vec<String>), Error>
where
    F: FnOnce(std::os::fd::OwnedFd) -> Result<Installed, ordin_install::Error>,
{
    prepare(created, tools, layout)?;
    let attached = Loop::attach(tools, created, &layout.root)?;
    let installed = match into(&attached.dev, install) {
        Ok(installed) => installed,
        Err(e) => return Err(attached.detach_after(e)),
    };
    let warnings = attached.detach()?.into_iter().collect();
    created
        .file
        .sync_all()
        .map_err(|e| Error::Out(format!("syncing {}: {e}", created.shown)))?;
    Ok((installed, warnings))
}

/// Mounts the root file system on `dev`, makes `/efi` and installs into
/// it, and syncs it; it is unmounted on return, whatever happened.
fn into<F>(dev: &str, install: F) -> Result<Installed, Error>
where
    F: FnOnce(std::os::fd::OwnedFd) -> Result<Installed, ordin_install::Error>,
{
    let mounted = mount(dev)?;
    make_efi(&mounted)?;
    let installed = install(reopen(&mounted)?)?;
    sync(&mounted)?;
    Ok(installed)
}

#[cfg(test)]
mod tests;
