// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! Namespaces, Landlock and seccomp setup, shared by builds and scripts.
//!
//! [`enter`] confines the process that calls it, for good: Ordin's helpers
//! call it first thing, before they read anything they were sent. The
//! process confines itself, rather than being confined by whoever starts
//! it, because the step between two generations must start a helper with
//! no service manager to set one up (ORD-401).
//!
//! A confined process
//!
//! - has its own user, mount, IPC, UTS and cgroup namespaces, and a network
//!   namespace of its own unless it has network access;
//! - sees an empty, read-only file system, or, if it may write into a
//!   directory, that directory as its whole file system, unless it has
//!   network access, when it sees the system's but may read only what it
//!   was told it may;
//! - holds no capabilities, can't gain any, and can't be dumped or traced;
//! - lives within the limits it was given;
//! - may use, under Landlock, no file but those beneath the one directory
//!   it may write into, if any, or the paths it may read, no TCP port but
//!   those it may connect to, and no signal or abstract socket outside its
//!   sandbox;
//! - may make, under seccomp, only the system calls such work needs: never
//!   one that starts a program, makes a process or a namespace, mounts,
//!   traces, or changes who it is.
//!
//! Everything is required. A kernel older than Ordin's minimum, Linux 6.12
//! with Landlock ABI 6, is refused, never worked around.

use std::fs;
use std::io;
use std::os::fd::{AsRawFd, BorrowedFd, RawFd};
use std::path::Path;

use landlock::{
    ABI, Access, AccessFs, AccessNet, CompatLevel, Compatible, NetPort, PathBeneath, PathFd,
    Ruleset, RulesetAttr, RulesetCreatedAttr, RulesetStatus, Scope,
};
use nix::sched::CloneFlags;
use rustix::fs::{Dir, FileType, Mode, OFlags};
use rustix::mount::{MountFlags, MountPropagationFlags, UnmountFlags};
use rustix::process::{Resource, Rlimit};
use rustix::thread::{CapabilitySet, CapabilitySets};

mod filter;
mod status;
#[cfg(test)]
mod tests;

/// The Landlock ABI Ordin needs: Linux 6.12, its minimum kernel, has it.
/// It is the first that confines signals and abstract sockets.
const ABI_NEEDED: ABI = ABI::V6;

/// Where a new root is mounted, before the process moves into it. Any
/// directory would do; this one is on every system.
const NEW_ROOT_AT: &str = "/tmp";

// The flags each step uses, as constants: each is a set of separate bits.

/// The namespaces every confined process gets. Network access keeps the
/// system's network; every other kind gets its own as well.
const NAMESPACES: CloneFlags = CloneFlags::CLONE_NEWUSER
    .union(CloneFlags::CLONE_NEWNS)
    .union(CloneFlags::CLONE_NEWIPC)
    .union(CloneFlags::CLONE_NEWUTS)
    .union(CloneFlags::CLONE_NEWCGROUP);

/// How the open descriptors are listed.
const LISTING: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::CLOEXEC);

/// Every mount made private, so nothing the process mounts leaves it.
const PRIVATE: MountPropagationFlags =
    MountPropagationFlags::REC.union(MountPropagationFlags::PRIVATE);

/// The empty root can't be written, and nothing in it could be run or be a
/// device or a set-ID program.
const EMPTY_ROOT: MountFlags = MountFlags::RDONLY
    .union(MountFlags::NOSUID)
    .union(MountFlags::NODEV)
    .union(MountFlags::NOEXEC);

/// Nothing in a directory that is a process's root could be run or be a
/// device or a set-ID program. A bind remount keeps the mount's other
/// flags, among them any a user namespace may not change.
const OWN_ROOT: MountFlags = MountFlags::BIND
    .union(MountFlags::NOSUID)
    .union(MountFlags::NODEV)
    .union(MountFlags::NOEXEC);

/// What a process may do with the directory it may write into.
const WRITE_INTO: landlock::BitFlags<AccessFs> = landlock::make_bitflags!(AccessFs::{
    ReadFile | ReadDir | WriteFile | Truncate | MakeReg | MakeDir | RemoveFile | RemoveDir
});

/// What a process with network access may do with a directory it may read.
const READ_DIR: landlock::BitFlags<AccessFs> =
    landlock::make_bitflags!(AccessFs::{ReadFile | ReadDir});

/// What a confined process may do, beyond its own memory and the
/// descriptors it holds.
#[derive(Clone, Copy, Debug)]
pub enum Kind<'a> {
    /// Nothing: work on what it was given, and answer.
    Compute,
    /// Connect over TCP to these ports, at any address, and read these
    /// paths and what is beneath them, for name lookups and certificates.
    Network {
        /// The ports it may connect to.
        ports: &'a [u16],
        /// The paths it may read.
        read: &'a [&'a Path],
    },
    /// Make, write, read and remove files and directories beneath this
    /// directory, which becomes the process's root and working directory,
    /// so that every path, relative or absolute, names what is beneath it,
    /// and code that asks for the working directory gets `/`.
    WriteInto(BorrowedFd<'a>),
}

/// How much a confined process may use. Each is a hard limit it can't
/// raise.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Bytes of address space.
    pub memory: u64,
    /// Open descriptors.
    pub open_files: u64,
    /// Bytes in a file it writes. Past it, the kernel ends the process.
    pub file_size: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            memory: 4 << 30,
            open_files: 256,
            file_size: 4 << 30,
        }
    }
}

/// How to confine a process.
#[derive(Clone, Copy, Debug)]
pub struct Profile<'a> {
    /// What it may do.
    pub kind: Kind<'a>,
    /// The descriptors, besides standard input, output and error and the
    /// directory of [`Kind::WriteInto`], it may hold. Any other is refused.
    pub keep: &'a [BorrowedFd<'a>],
    /// How much it may use.
    pub limits: Limits,
}

/// Why a process couldn't be confined. Nothing was left half done: a
/// process that gets one of these must end.
///
/// Each message says the whole of what went wrong, its cause included, so
/// none returns its cause again as [`source`](std::error::Error::source).
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The kernel's account of the process couldn't be read.
    #[error("reading /proc/self/status: {0}")]
    Status(io::Error),
    /// The kernel's account of the process didn't make sense.
    #[error("/proc/self/status can't be read: {0}")]
    StatusFormat(String),
    /// The process has more than one thread.
    #[error("the process has {0} threads, and must have one to be confined")]
    Threads(u64),
    /// The process is root, or in root's group.
    #[error("a confined process is never root, nor in root's group")]
    Root,
    /// The process holds capabilities.
    #[error("a confined process holds no capabilities, and this one holds some")]
    Capabilities,
    /// A descriptor is open that wasn't expected.
    #[error("descriptor {0} is open, and wasn't expected")]
    Descriptor(RawFd),
    /// A step of confining failed.
    #[error("{step}: {cause}")]
    Step {
        /// What was being done.
        step: &'static str,
        /// Why it failed.
        cause: io::Error,
    },
    /// Landlock refused, or isn't what Ordin needs.
    #[error("Landlock: {0}")]
    Landlock(String),
    /// The system-call filter couldn't be made or installed.
    #[error("the system-call filter: {0}")]
    Seccomp(String),
}

fn step(step: &'static str) -> impl FnOnce(io::Error) -> Error {
    move |cause| Error::Step { step, cause }
}

fn errno(error: rustix::io::Errno) -> io::Error {
    io::Error::from_raw_os_error(error.raw_os_error())
}

/// Confines the calling process as `profile` says, for the rest of its
/// life. It must have one thread: call this before starting any.
///
/// # Errors
///
/// Returns why the process couldn't be confined. It must then end, since
/// it may be confined in part.
pub fn enter(profile: &Profile<'_>) -> Result<(), Error> {
    check_status()?;
    check_descriptors(profile)?;
    // The read paths are opened now, while the file system is still there.
    let read = match profile.kind {
        Kind::Network { read, .. } => read
            .iter()
            .map(|path| {
                PathFd::new(path)
                    .map_err(|e| Error::Landlock(format!("opening {}: {e}", path.display())))
            })
            .collect::<Result<Vec<_>, _>>()?,
        _ => Vec::new(),
    };
    let network = matches!(profile.kind, Kind::Network { .. });
    if let Kind::WriteInto(dir) = profile.kind {
        // The working directory goes with the process into its new mount
        // namespace, where it is mounted as the root.
        rustix::process::fchdir(dir)
            .map_err(|e| step("moving into the directory it may write into")(errno(e)))?;
    }
    namespaces(network)?;
    match profile.kind {
        Kind::Compute => empty_root()?,
        Kind::WriteInto(_) => own_root()?,
        Kind::Network { .. } => {}
    }
    drop_capabilities()?;
    limits(&profile.limits)?;
    rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable)
        .map_err(|e| step("turning off core dumps and tracing")(errno(e)))?;
    rustix::thread::set_no_new_privs(true)
        .map_err(|e| step("setting no new privileges")(errno(e)))?;
    landlock(&profile.kind, &read)?;
    drop(read);
    seccomp(network)
}

/// Marks every descriptor above standard error close-on-exec, so that no
/// program this process starts later inherits one it wasn't handed.
///
/// A confined process refuses any descriptor it wasn't told about (see
/// [`enter`]), so whatever starts helpers calls this first: a descriptor
/// it inherited without close-on-exec would otherwise reach every helper
/// it starts, and every one would refuse to run. Standard input, output
/// and error are left as they are. Descriptors opened afterwards are
/// unaffected: Rust's own are close-on-exec already.
///
/// # Errors
///
/// Returns why the kernel refused; Linux has had the call since 5.11.
pub fn close_on_exec_above_stdio() -> Result<(), Error> {
    let first = libc::c_long::from(3_u32);
    let last = libc::c_long::from(u32::MAX);
    let flags = libc::c_long::from(libc::CLOSE_RANGE_CLOEXEC);
    #[expect(
        unsafe_code,
        reason = "close_range with CLOSE_RANGE_CLOEXEC only sets a flag on descriptors: it \
                  closes none, so no descriptor owned elsewhere in the process becomes invalid"
    )]
    // SAFETY: the call takes three integers and reads or writes no memory
    // of this process. With CLOSE_RANGE_CLOEXEC it closes no descriptor,
    // so every `OwnedFd`, `File` and `BorrowedFd` stays valid. It goes
    // through `syscall` because musl has no `close_range` wrapper.
    let result = unsafe { libc::syscall(libc::SYS_close_range, first, last, flags) };
    if result == 0 {
        Ok(())
    } else {
        Err(step("marking descriptors close-on-exec")(
            io::Error::last_os_error(),
        ))
    }
}

/// Refuses a process with more than one thread, root's IDs or capabilities.
fn check_status() -> Result<(), Error> {
    let text = fs::read_to_string("/proc/self/status").map_err(Error::Status)?;
    let status = status::parse(&text).map_err(Error::StatusFormat)?;
    if status.threads != 1 {
        return Err(Error::Threads(status.threads));
    }
    if status.is_root() {
        return Err(Error::Root);
    }
    if status.has_capabilities() {
        return Err(Error::Capabilities);
    }
    Ok(())
}

/// Refuses any open descriptor the profile doesn't name.
fn check_descriptors(profile: &Profile<'_>) -> Result<(), Error> {
    let mut allowed: Vec<RawFd> = vec![0, 1, 2];
    allowed.extend(profile.keep.iter().map(AsRawFd::as_raw_fd));
    if let Kind::WriteInto(dir) = profile.kind {
        allowed.push(dir.as_raw_fd());
    }
    let listing = rustix::fs::open("/proc/self/fd", LISTING, Mode::empty())
        .map_err(|e| step("listing the open descriptors")(errno(e)))?;
    // The listing's own descriptor is in the listing.
    allowed.push(listing.as_raw_fd());
    let dir = Dir::new(listing).map_err(|e| step("listing the open descriptors")(errno(e)))?;
    for entry in dir {
        let entry = entry.map_err(|e| step("listing the open descriptors")(errno(e)))?;
        let name = entry.file_name().to_bytes();
        if name == b"." || name == b".." {
            continue;
        }
        let fd = std::str::from_utf8(name)
            .ok()
            .and_then(|n| n.parse::<RawFd>().ok())
            .ok_or_else(|| {
                Error::StatusFormat(format!(
                    "/proc/self/fd lists {:?}",
                    String::from_utf8_lossy(name)
                ))
            })?;
        if !allowed.contains(&fd) {
            return Err(Error::Descriptor(fd));
        }
    }
    Ok(())
}

/// Makes the namespaces, and maps the process's own user and group into
/// its user namespace, so that it is no one else in there.
fn namespaces(network: bool) -> Result<(), Error> {
    let uid = rustix::process::geteuid().as_raw();
    let gid = rustix::process::getegid().as_raw();
    let mut flags = NAMESPACES;
    if !network {
        flags |= CloneFlags::CLONE_NEWNET;
    }
    // Never CLONE_FILES, and the process has one thread (checked first), so
    // no other thread can be left with a descriptor table it doesn't share.
    nix::sched::unshare(flags)
        .map_err(|e| step("making the namespaces")(io::Error::from_raw_os_error(e as i32)))?;
    let map = step("mapping the user into its namespace");
    fs::write("/proc/self/setgroups", "deny")
        .and_then(|()| fs::write("/proc/self/uid_map", format!("{uid} {uid} 1\n")))
        .and_then(|()| fs::write("/proc/self/gid_map", format!("{gid} {gid} 1\n")))
        .map_err(map)?;
    rustix::mount::mount_change("/", PRIVATE)
        .map_err(|e| step("making the mounts private")(errno(e)))
}

/// Moves the process into an empty, read-only root, and lets go of the
/// system's.
fn empty_root() -> Result<(), Error> {
    rustix::mount::mount(
        "tmpfs",
        NEW_ROOT_AT,
        "tmpfs",
        EMPTY_ROOT,
        c"size=4k,nr_inodes=1,mode=0555",
    )
    .map_err(|e| step("mounting the empty root")(errno(e)))?;
    pivot("moving into the empty root")
}

/// Moves the process into its working directory, the one it may write
/// into, as its root, and lets go of the system's. Landlock, applied
/// after, still allows nothing but what is beneath the directory.
fn own_root() -> Result<(), Error> {
    rustix::mount::mount_bind(".", NEW_ROOT_AT)
        .map_err(|e| step("mounting its directory as its root")(errno(e)))?;
    rustix::mount::mount_remount(NEW_ROOT_AT, OWN_ROOT, "")
        .map_err(|e| step("making nothing in its root runnable")(errno(e)))?;
    pivot("moving into its directory")
}

/// Moves the process into the root mounted at [`NEW_ROOT_AT`], as the step
/// `what`, and lets go of the system's.
fn pivot(what: &'static str) -> Result<(), Error> {
    rustix::process::chdir(NEW_ROOT_AT).map_err(|e| step(what)(errno(e)))?;
    // With the old root stacked under the new one, both at ".", the old
    // one is then detached from beneath it.
    rustix::process::pivot_root(".", ".").map_err(|e| step(what)(errno(e)))?;
    rustix::mount::unmount(".", UnmountFlags::DETACH)
        .map_err(|e| step("letting go of the system's root")(errno(e)))?;
    rustix::process::chdir("/").map_err(|e| step(what)(errno(e)))
}

/// Gives up every capability, which in the new user namespace the process
/// has all of, and checks that none is left.
fn drop_capabilities() -> Result<(), Error> {
    let none = CapabilitySets {
        effective: CapabilitySet::empty(),
        permitted: CapabilitySet::empty(),
        inheritable: CapabilitySet::empty(),
    };
    rustix::thread::set_capabilities(None, none)
        .map_err(|e| step("dropping capabilities")(errno(e)))?;
    let held =
        rustix::thread::capabilities(None).map_err(|e| step("dropping capabilities")(errno(e)))?;
    if held == none {
        Ok(())
    } else {
        Err(Error::Capabilities)
    }
}

/// Sets each limit, hard and soft, never above the hard limit already set.
fn limits(limits: &Limits) -> Result<(), Error> {
    for (resource, limit, what) in [
        (Resource::Core, 0, "setting the limit on core dumps"),
        (Resource::As, limits.memory, "setting the limit on memory"),
        (
            Resource::Nofile,
            limits.open_files,
            "setting the limit on open files",
        ),
        (
            Resource::Fsize,
            limits.file_size,
            "setting the limit on file size",
        ),
    ] {
        let current = rustix::process::getrlimit(resource);
        let limit = current.maximum.map_or(limit, |max| max.min(limit));
        rustix::process::setrlimit(
            resource,
            Rlimit {
                current: Some(limit),
                maximum: Some(limit),
            },
        )
        .map_err(|e| step(what)(errno(e)))?;
    }
    Ok(())
}

/// Restricts files, ports, signals and abstract sockets with Landlock.
fn landlock(kind: &Kind<'_>, read: &[PathFd]) -> Result<(), Error> {
    let failed = |e: landlock::RulesetError| {
        Error::Landlock(format!(
            "{e} (Ordin needs Landlock ABI 6, which Linux 6.12 has)"
        ))
    };
    let mut ruleset = Ruleset::default()
        .set_compatibility(CompatLevel::HardRequirement)
        .handle_access(AccessFs::from_all(ABI_NEEDED))
        .map_err(failed)?
        .handle_access(AccessNet::from_all(ABI_NEEDED))
        .map_err(failed)?
        .scope(Scope::from_all(ABI_NEEDED))
        .map_err(failed)?
        .create()
        .map_err(failed)?;
    match *kind {
        Kind::Compute => {}
        Kind::WriteInto(dir) => {
            ruleset = ruleset
                .add_rule(PathBeneath::new(dir, WRITE_INTO))
                .map_err(failed)?;
        }
        Kind::Network { ports, .. } => {
            for fd in read {
                let stat = rustix::fs::fstat(fd)
                    .map_err(|e| step("reading what a readable path is")(errno(e)))?;
                let access = if FileType::from_raw_mode(stat.st_mode) == FileType::Directory {
                    READ_DIR
                } else {
                    AccessFs::ReadFile.into()
                };
                ruleset = ruleset
                    .add_rule(PathBeneath::new(fd, access))
                    .map_err(failed)?;
            }
            for &port in ports {
                ruleset = ruleset
                    .add_rule(NetPort::new(port, AccessNet::ConnectTcp))
                    .map_err(failed)?;
            }
        }
    }
    let status = ruleset.restrict_self().map_err(failed)?;
    if status.ruleset == RulesetStatus::FullyEnforced {
        Ok(())
    } else {
        Err(Error::Landlock(format!(
            "the kernel enforces it {:?}, not fully (Ordin needs ABI 6, which Linux 6.12 has)",
            status.ruleset
        )))
    }
}

/// Installs the system-call filters.
fn seccomp(network: bool) -> Result<(), Error> {
    let programs = filter::programs(network).map_err(|e| Error::Seccomp(e.to_string()))?;
    for program in &programs {
        seccompiler::apply_filter(program).map_err(|e| Error::Seccomp(e.to_string()))?;
    }
    Ok(())
}
