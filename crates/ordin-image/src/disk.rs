// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! The image file, and what is done to it: formatting its partitions,
//! writing its table, attaching its root partition to a loop device and
//! mounting it.
//!
//! **Never through its name.** The file is created new (`O_EXCL`,
//! `O_NOFOLLOW`), and from then on every program reaches it through this
//! process's open descriptor (`/proc/PID/fd/N`), so swapping its name for
//! a link to something else, between two steps, changes nothing.
//! `losetup` resolves that to a name again before it opens it, so the
//! loop device it attaches is checked to be backed by this very file, at
//! the partition's offset and size, before anything is written through
//! it.
//!
//! **Mounted nowhere.** The root file system is mounted with `fsmount`,
//! detached: it has no path, nobody else can reach it, and it is
//! unmounted when its descriptors are closed, however this process ends.

use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use rustix::fs::{self as sys, AtFlags, Mode, OFlags};
use rustix::io::Errno;
use rustix::mount::{
    FsMountFlags, FsOpenFlags, MountAttrFlags, fsconfig_create, fsconfig_set_string, fsmount,
    fsopen,
};

use ordin_core::json::{self, Value};

use crate::Error;
use crate::gpt::{Layout, Partition};
use crate::tools::Tools;

/// The image file's mode: it holds a whole system, so only its owner
/// reads it.
const IMAGE_MODE: u32 = 0o600;

/// The mode of the mount point made for the EFI system partition.
const DIR_MODE: u32 = 0o755;

/// How the root file system is mounted: no set-user-ID files, devices or
/// programs.
const MOUNT_ATTRS: MountAttrFlags = MountAttrFlags::MOUNT_ATTR_NOSUID
    .union(MountAttrFlags::MOUNT_ATTR_NODEV)
    .union(MountAttrFlags::MOUNT_ATTR_NOEXEC);

/// How a directory is opened: to read, and not inherited.
const DIR_OPEN: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::CLOEXEC);

/// Where the EFI system partition is mounted, in the root file system.
pub(crate) const EFI: &str = "efi";

/// An image file this process created, and so may remove again.
#[derive(Debug)]
pub(crate) struct Created {
    /// The directory it is in.
    dir: OwnedFd,
    /// Its name there.
    name: OsString,
    /// The file.
    pub(crate) file: File,
    /// Its path, as given, for messages.
    pub(crate) shown: String,
    /// Its device and inode, to tell it from anything put in its place.
    id: (u64, u64),
}

impl Created {
    /// Creates the file `out`, which must not be there yet.
    ///
    /// # Errors
    ///
    /// `out` names no file, its directory can't be opened, something is
    /// there already, or it can't be created.
    pub(crate) fn new(out: &Path) -> Result<Self, Error> {
        let shown = out.display().to_string();
        let name = out
            .file_name()
            .ok_or_else(|| Error::Out(format!("{shown} names no file")))?;
        let parent = match out.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        };
        let dir = sys::open(parent, DIR_OPEN, Mode::empty())
            .map_err(|e| Error::Out(format!("opening {}: {e}", parent.display())))?;
        let fd = sys::openat(
            &dir,
            name,
            OFlags::RDWR | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(IMAGE_MODE),
        )
        .map_err(|e| match e {
            Errno::EXIST => Error::Out(format!("{shown} is there already")),
            e => Error::Out(format!("creating {shown}: {e}")),
        })?;
        let stat = sys::fstat(&fd).map_err(|e| Error::Out(format!("checking {shown}: {e}")))?;
        Ok(Self {
            dir,
            name: name.to_owned(),
            file: File::from(fd),
            shown,
            id: (stat.st_dev, stat.st_ino),
        })
    }

    /// A path by which another program opens this very file.
    pub(crate) fn path(&self) -> PathBuf {
        PathBuf::from(format!(
            "/proc/{}/fd/{}",
            std::process::id(),
            self.file.as_raw_fd()
        ))
    }

    /// Removes the file after `error`, if its name still names it, and
    /// returns `error`, or says what couldn't be removed.
    pub(crate) fn remove(self, error: Error) -> Error {
        let why = match sys::statat(&self.dir, &self.name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) if (stat.st_dev, stat.st_ino) == self.id => {
                match sys::unlinkat(&self.dir, &self.name, AtFlags::empty()) {
                    Ok(()) => return error,
                    Err(why) => why,
                }
            }
            // Gone, or something else is there now: not this file to
            // remove.
            Ok(_) | Err(Errno::NOENT) => return error,
            Err(why) => why,
        };
        Error::Unfinished {
            error: Box::new(error),
            left: format!("{} ({why})", self.shown),
        }
    }
}

/// Formats both partitions of the image at `path`: FAT32 for the EFI
/// system partition, ext4 with fs-verity for the root.
///
/// # Errors
///
/// `mkfs.fat` or `mke2fs` fails.
pub(crate) fn format(tools: &Tools, path: &Path, layout: &Layout) -> Result<(), Error> {
    let esp = &layout.esp;
    let (first, offset, size) = (
        esp.first.to_string(),
        format!("--offset={}", esp.first),
        (esp.size() / 1024).to_string(),
    );
    // No fake MBR in its boot sector; its hidden sectors are those before
    // it, as firmware expects of a partition.
    tools.mkfs_fat.run(&[
        OsStr::new("-F"),
        OsStr::new("32"),
        OsStr::new("-n"),
        OsStr::new("ESP"),
        OsStr::new("--mbr=n"),
        OsStr::new("-h"),
        OsStr::new(&first),
        OsStr::new(&offset),
        path.as_os_str(),
        OsStr::new(&size),
    ])?;
    let root = &layout.root;
    let (options, size) = (
        format!("offset={},nodiscard", root.offset()),
        format!("{}k", root.size() / 1024),
    );
    tools.mke2fs.run(&[
        OsStr::new("-q"),
        OsStr::new("-F"),
        OsStr::new("-t"),
        OsStr::new("ext4"),
        OsStr::new("-O"),
        OsStr::new("verity"),
        OsStr::new("-L"),
        OsStr::new("root"),
        OsStr::new("-E"),
        OsStr::new(&options),
        path.as_os_str(),
        OsStr::new(&size),
    ])?;
    Ok(())
}

/// Sizes the image (sparse), formats both partitions and writes the
/// table: all that needs no root.
///
/// # Errors
///
/// The file can't be sized or written, or a program fails.
pub(crate) fn prepare(created: &Created, tools: &Tools, layout: &Layout) -> Result<(), Error> {
    created
        .file
        .set_len(layout.size())
        .map_err(|e| Error::Out(format!("sizing {}: {e}", created.shown)))?;
    format(tools, &created.path(), layout)?;
    write_table(created, layout)
}

/// Writes the partition table, last, so that neither program formatting a
/// partition saw one, and syncs the file.
///
/// # Errors
///
/// The file can't be written.
pub(crate) fn write_table(created: &Created, layout: &Layout) -> Result<(), Error> {
    for (offset, bytes) in layout.writes() {
        created
            .file
            .write_all_at(&bytes, offset)
            .map_err(|e| Error::Out(format!("writing {}'s partition table: {e}", created.shown)))?;
    }
    created
        .file
        .sync_all()
        .map_err(|e| Error::Out(format!("syncing {}: {e}", created.shown)))
}

/// Whether `name` is a loop device's: `/dev/loop` and a number.
pub(crate) fn is_loop_name(name: &str) -> bool {
    name.strip_prefix("/dev/loop")
        .is_some_and(|n| !n.is_empty() && n.len() <= 10 && n.bytes().all(|b| b.is_ascii_digit()))
}

/// The columns `losetup --list` gives for [`parse_listing`].
pub(crate) const BACKING: &str = "BACK-INO,BACK-MAJ:MIN,OFFSET,SIZELIMIT";

/// What `losetup --list --json` says one loop device is backed by, from
/// the columns in [`BACKING`]: the backing file's inode, its device's
/// major and minor numbers, and the offset and size limit. `None` if it
/// isn't that.
///
/// JSON, because util-linux 2.39 (Ubuntu 24.04) has no separate
/// `BACK-MAJ` and `BACK-MIN` columns, and pads `BACK-MAJ:MIN` with
/// blanks (`"%8u:%-3u"`) even in its raw output, which escapes them;
/// 2.41 doesn't pad it. In JSON both give the inode, offset and size
/// limit as numbers and the device as a string, trimmed here.
pub(crate) fn parse_listing(out: &str) -> Option<[u64; 5]> {
    let Value::Object(mut top) = json::parse(out).ok()? else {
        return None;
    };
    let Some(Value::Array(devices)) = top.remove("loopdevices") else {
        return None;
    };
    let [Value::Object(device)] = devices.as_slice() else {
        return None;
    };
    let number = |key: &str| match device.get(key)? {
        Value::Int(n) => u64::try_from(*n).ok(),
        _ => None,
    };
    let Some(Value::Str(numbers)) = device.get("back-maj:min") else {
        return None;
    };
    let (major, minor) = numbers.trim().split_once(':')?;
    Some([
        number("back-ino")?,
        major.parse().ok()?,
        minor.parse().ok()?,
        number("offset")?,
        number("sizelimit")?,
    ])
}

/// How often a detach looks whether the kernel let the loop device go.
const RELEASE_POLL: Duration = Duration::from_millis(10);

/// Waits up to `wait` for `path` to be gone, and says whether it is.
/// Anything but "not found" counts as there.
fn gone_within(path: &Path, wait: Duration) -> bool {
    let start = Instant::now();
    loop {
        if std::fs::symlink_metadata(path).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
        {
            return true;
        }
        if start.elapsed() >= wait {
            return false;
        }
        std::thread::sleep(RELEASE_POLL);
    }
}

/// A loop device attached to the image's root partition.
#[derive(Debug)]
pub(crate) struct Loop<'t> {
    /// `losetup`, where the kernel shows block devices, and how long a
    /// detach waits there.
    tools: &'t Tools,
    /// The device.
    pub(crate) dev: String,
    /// Whether it is still to be detached.
    attached: bool,
}

impl<'t> Loop<'t> {
    /// Attaches `partition` of the image `created` to a free loop device,
    /// and checks the device is backed by it.
    ///
    /// # Errors
    ///
    /// `losetup` fails, names something that isn't a loop device, or the
    /// device isn't backed by the image at the partition's offset and
    /// size (it is detached again).
    pub(crate) fn attach(
        tools: &'t Tools,
        created: &Created,
        partition: &Partition,
    ) -> Result<Self, Error> {
        let (offset, size) = (partition.offset().to_string(), partition.size().to_string());
        let path = created.path();
        let out = tools.losetup.run(&[
            OsStr::new("--find"),
            OsStr::new("--show"),
            OsStr::new("--offset"),
            OsStr::new(&offset),
            OsStr::new("--sizelimit"),
            OsStr::new(&size),
            path.as_os_str(),
        ])?;
        let dev = out.trim();
        if !is_loop_name(dev) {
            return Err(Error::Mount(format!(
                "losetup attached {dev:?}, which isn't a loop device's name"
            )));
        }
        let attached = Self {
            tools,
            dev: dev.to_owned(),
            attached: true,
        };
        let expected = [
            created.id.1,
            u64::from(sys::major(created.id.0)),
            u64::from(sys::minor(created.id.0)),
            partition.offset(),
            partition.size(),
        ];
        match attached.backing() {
            Ok(found) if found == expected => Ok(attached),
            Ok(found) => {
                let e = Error::Mount(format!(
                    "{} is backed by inode {} on {}:{} from {} for {} bytes, not by {} at {} for {}",
                    attached.dev,
                    found[0],
                    found[1],
                    found[2],
                    found[3],
                    found[4],
                    created.shown,
                    partition.offset(),
                    partition.size()
                ));
                Err(attached.detach_after(e))
            }
            Err(e) => Err(attached.detach_after(e)),
        }
    }

    /// What the device is backed by, as [`parse_listing`] gives it.
    fn backing(&self) -> Result<[u64; 5], Error> {
        let out = self.tools.losetup.run(&[
            OsStr::new("--list"),
            OsStr::new("--json"),
            OsStr::new("--output"),
            OsStr::new(BACKING),
            OsStr::new(&self.dev),
        ])?;
        parse_listing(&out).ok_or_else(|| {
            Error::Mount(format!(
                "losetup's listing of {} isn't an inode, a device and two numbers: {:?}",
                self.dev,
                out.trim()
            ))
        })
    }

    /// Detaches the device, and waits up to
    /// [`RELEASE_WAIT`](crate::tools::RELEASE_WAIT) for the kernel to let
    /// it go: `None` if it did, or a warning that it hasn't yet.
    ///
    /// `losetup --detach` succeeds even while something else still has
    /// the device open, typically udev probing it after it was attached.
    /// The kernel then only marks it to be detached when its last user
    /// closes it, and lists it until then. So this waits until the
    /// device's `loop/backing_file` is gone. If it isn't by then, nothing
    /// is left for anyone to do: the kernel detaches it by itself.
    ///
    /// # Errors
    ///
    /// `losetup` fails.
    pub(crate) fn detach(mut self) -> Result<Option<String>, Error> {
        self.attached = false;
        let wait = self.tools.release_wait;
        self.tools
            .losetup
            .run(&[OsStr::new("--detach"), OsStr::new(&self.dev)])?;
        // The name was checked by `is_loop_name`: `loop` and digits.
        let name = self.dev.trim_start_matches("/dev/");
        let backing = self.tools.sys_block.join(name).join("loop/backing_file");
        Ok((!gone_within(&backing, wait)).then(|| {
            format!(
                "the loop device {} was still in use {wait:?} after it was detached; \
                 the kernel detaches it when its last user closes it",
                self.dev
            )
        }))
    }

    /// Detaches the device after `error`, and returns `error`, with the
    /// warning if the kernel hasn't let the device go yet, or says the
    /// device is left attached.
    pub(crate) fn detach_after(self, error: Error) -> Error {
        let dev = self.dev.clone();
        match self.detach() {
            Ok(None) => error,
            Ok(Some(warning)) => Error::Lingered {
                error: Box::new(error),
                warning,
            },
            Err(why) => Error::Unfinished {
                error: Box::new(error),
                left: format!("the loop device {dev} ({why})"),
            },
        }
    }
}

impl Drop for Loop<'_> {
    /// A last resort, if a panic unwinds past it: every path that can
    /// detaches it itself, and says if it couldn't.
    fn drop(&mut self) {
        if self.attached {
            let _ = self
                .tools
                .losetup
                .run(&[OsStr::new("--detach"), OsStr::new(&self.dev)]);
        }
    }
}

/// The root file system, mounted detached.
#[derive(Debug)]
pub(crate) struct Mounted {
    /// The mount, which ends when this and every descriptor opened below
    /// it are closed.
    _mount: OwnedFd,
    /// Its root directory, opened to read.
    pub(crate) root: OwnedFd,
}

/// Mounts the ext4 file system on the loop device `dev`, detached,
/// without set-user-ID files, devices or programs, and checks the file
/// system is the device's.
///
/// # Errors
///
/// The kernel refuses to mount it, or what it mounted isn't on `dev`.
pub(crate) fn mount(dev: &str) -> Result<Mounted, Error> {
    let failed = |what: &str, e: Errno| Error::Mount(format!("{what} {dev}: {e}"));
    let fs = fsopen("ext4", FsOpenFlags::FSOPEN_CLOEXEC).map_err(|e| failed("mounting", e))?;
    fsconfig_set_string(&fs, "source", dev).map_err(|e| failed("mounting", e))?;
    fsconfig_create(&fs).map_err(|e| failed("mounting", e))?;
    let mount = fsmount(&fs, FsMountFlags::FSMOUNT_CLOEXEC, MOUNT_ATTRS)
        .map_err(|e| failed("mounting", e))?;
    let root = sys::openat(&mount, ".", DIR_OPEN, Mode::empty())
        .map_err(|e| failed("opening the file system on", e))?;
    let device = sys::stat(dev).map_err(|e| failed("checking", e))?;
    let mounted = sys::fstat(&root).map_err(|e| failed("checking the file system on", e))?;
    same_device(dev, mounted.st_dev, device.st_rdev)?;
    Ok(Mounted {
        _mount: mount,
        root,
    })
}

/// Checks that a file system on device `on` is the one on `dev`, the
/// device `device`.
fn same_device(dev: &str, on: u64, device: u64) -> Result<(), Error> {
    if on == device {
        Ok(())
    } else {
        Err(Error::Mount(format!(
            "the file system mounted from {dev} is on another device"
        )))
    }
}

/// Opens the mounted root again, for an install to own.
///
/// # Errors
///
/// It can't be opened.
pub(crate) fn reopen(mounted: &Mounted) -> Result<OwnedFd, Error> {
    sys::openat(&mounted.root, ".", DIR_OPEN, Mode::empty())
        .map_err(|e| Error::Mount(format!("opening the root file system: {e}")))
}

/// Makes the EFI system partition's mount point in the root file system.
///
/// # Errors
///
/// It can't be made.
pub(crate) fn make_efi(mounted: &Mounted) -> Result<(), Error> {
    sys::mkdirat(&mounted.root, EFI, Mode::from_raw_mode(DIR_MODE))
        .map_err(|e| Error::Mount(format!("making /{EFI}: {e}")))
}

/// Writes everything on the mounted file system to its device.
///
/// # Errors
///
/// It can't be synced.
pub(crate) fn sync(mounted: &Mounted) -> Result<(), Error> {
    sys::syncfs(&mounted.root)
        .map_err(|e| Error::Mount(format!("syncing the root file system: {e}")))
}

#[cfg(test)]
pub(crate) mod tests;
