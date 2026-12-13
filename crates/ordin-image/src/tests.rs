// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

use std::fs;
use std::path::PathBuf;

use ordin_core::Arch;
use ordin_install::{LocalDir, Trust};

use super::*;

/// Writes the program `path` with `contents` and `mode`, so that it can be
/// run straight away: written to a temporary file, copied by `install`
/// to a new one and renamed into place. A file this process wrote itself
/// could fail to run with "text file busy", if another test's thread
/// forked while it was open for writing.
pub(crate) fn write_program(path: &Path, contents: &str, mode: u32) {
    let name = path.file_name().unwrap().to_string_lossy();
    let draft = path.with_file_name(format!("{name}.draft"));
    let new = path.with_file_name(format!("{name}.new"));
    fs::write(&draft, contents).unwrap();
    let status = std::process::Command::new("install")
        .arg("-m")
        .arg(format!("{mode:o}"))
        .arg(&draft)
        .arg(&new)
        .status()
        .unwrap();
    assert!(status.success());
    fs::remove_file(&draft).unwrap();
    fs::rename(&new, path).unwrap();
}

pub(crate) fn not_root() -> bool {
    !rustix::process::geteuid().is_root()
}

/// Where the tests look for programs: `ORDIN_TEST_TOOLS_DIR` first, if
/// set, then the system's own directories.
fn tool_dirs() -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = std::env::var_os("ORDIN_TEST_TOOLS_DIR")
        .map(PathBuf::from)
        .into_iter()
        .collect();
    dirs.extend(DIRS.map(PathBuf::from));
    dirs
}

/// The real programs, or `None` if one is missing, unless
/// `ORDIN_TEST_IMAGE_TOOLS_REQUIRED` is set (CI sets it).
pub(crate) fn real_tools() -> Option<Tools> {
    let dirs = tool_dirs();
    let dirs: Vec<&Path> = dirs.iter().map(PathBuf::as_path).collect();
    match Tools::find(&dirs) {
        Ok(tools) => Some(tools),
        Err(e) => {
            assert!(
                std::env::var_os("ORDIN_TEST_IMAGE_TOOLS_REQUIRED").is_none(),
                "{e}"
            );
            None
        }
    }
}

/// A program a test checks an image with.
pub(crate) fn checker(name: &'static str) -> Tool {
    let dirs = tool_dirs();
    let dirs: Vec<&Path> = dirs.iter().map(PathBuf::as_path).collect();
    tools::find(name, "the checks", &dirs).unwrap()
}

#[test]
fn sizes_are_whole_mib_gib_or_tib() {
    for (text, bytes) in [
        ("512M", 512 << 20),
        ("512MiB", 512 << 20),
        ("4G", 4 << 30),
        ("4GiB", 4 << 30),
        ("1T", 1 << 40),
        ("2TiB", 2 << 40),
        ("0M", 0),
        ("007G", 7 << 30),
    ] {
        assert_eq!(text.parse::<Size>().map(Size::bytes), Ok(bytes), "{text}");
    }
    for text in [
        "",
        "4",
        "G",
        "4g",
        "4m",
        "4K",
        "4GB",
        "4 G",
        " 4G",
        "4G ",
        "+4G",
        "-4G",
        "4.5G",
        "1e3M",
        "16777216T",
        "18446744073709551615M",
        "123456789012345678901M",
    ] {
        assert_eq!(text.parse::<Size>(), Err(SizeError), "{text}");
    }
    // The largest that fits.
    assert_eq!(
        "16777215T".parse::<Size>().map(Size::bytes),
        Ok(16_777_215 << 40)
    );
    assert_eq!(
        SizeError.to_string(),
        "give a size as a whole number of M, G or T, such as 512M, 4G or 1T"
    );
}

#[test]
fn a_size_is_shown_in_its_largest_whole_unit() {
    for (bytes, shown) in [
        (4 << 30, "4 GiB"),
        (1 << 40, "1 TiB"),
        (3 << 40, "3 TiB"),
        (1536 << 20, "1536 MiB"),
        (64 << 20, "64 MiB"),
        (1025 << 30, "1025 GiB"),
        (0, "0 MiB"),
        (MIB + 512, "1049088 bytes"),
        (512, "512 bytes"),
    ] {
        assert_eq!(Size(bytes).to_string(), shown, "{bytes}");
    }
    assert_eq!(Size::mib(64), Some(Size(64 << 20)));
    assert_eq!(Size::mib(u64::MAX), None);
    assert_eq!(Size::new(5).bytes(), 5);
}

#[test]
fn the_root_partition_is_named_by_the_image() {
    assert_eq!(
        root_shown(Path::new("out/disk.raw")),
        "out/disk.raw, partition 2"
    );
}

#[test]
fn an_image_needs_root() {
    if !not_root() {
        return;
    }
    let base = tempfile::tempdir().unwrap();
    let packages = base.path().join("packages");
    fs::create_dir(&packages).unwrap();
    let source = LocalDir::open(&packages, &Trust::Unchecked).unwrap();
    let request = Request::new(Arch::X86_64, vec!["app".parse().unwrap()]);
    let out = base.path().join("disk.raw");
    let e = image(
        &out,
        Size::new(4 << 30),
        Size::new(1 << 30),
        &Source::Dir(&source, Trust::Unchecked),
        &request,
    )
    .unwrap_err();
    assert!(matches!(e, Error::NotRoot), "{e}");
    assert_eq!(
        e.to_string(),
        "making a disk image needs root: its root partition is mounted to install into, with owners and fs-verity"
    );
    assert!(!out.exists());
}

/// Fake `mkfs.fat`, `mke2fs` and a `losetup` that attaches `/dev/loop7`,
/// backed by `backing`, and detaches with `detach`.
fn fakes(dir: &Path, backing: &str, detach: &str) -> Tools {
    let write = |name: &str, body: &str| {
        write_program(&dir.join(name), &format!("#!/bin/sh\n{body}\n"), 0o755);
    };
    write("mkfs.fat", "true");
    write("mke2fs", "true");
    write(
        "losetup",
        &format!(
            "case \"$1\" in --find) echo /dev/loop7;; --list) echo '{backing}';; --detach) {detach};; esac"
        ),
    );
    let mut tools = Tools::find(&[dir]).unwrap();
    tools.sys_block = dir.join("sys-block");
    tools
}

#[test]
fn a_failure_after_attaching_detaches_and_says_why() {
    if !not_root() {
        return;
    }
    let base = tempfile::tempdir().unwrap();
    let bin = base.path().join("bin");
    fs::create_dir(&bin).unwrap();
    let layout = Layout::new(322 * MIB, 64 * MIB, Arch::X86_64, Guids::random().unwrap()).unwrap();
    let out = base.path().join("disk.raw");
    let created = Created::new(&out).unwrap();
    let meta = created.file.metadata().unwrap();
    let backing = {
        use std::os::unix::fs::MetadataExt;
        crate::disk::tests::listed(
            meta.ino(),
            &format!(
                "{}:{}",
                rustix::fs::major(meta.dev()),
                rustix::fs::minor(meta.dev())
            ),
            layout.root.offset(),
            layout.root.size(),
        )
    };
    let never = |_| -> Result<Installed, ordin_install::Error> { panic!("installed") };
    // Mounting needs root: refused, and the device detached.
    let tools = fakes(&bin, &backing, "exit 0");
    let e = fill(&created, &tools, &layout, never).unwrap_err();
    assert!(e.to_string().starts_with("mounting /dev/loop7: "), "{e}");
    // The table was written before.
    assert_eq!(created.file.metadata().unwrap().len(), layout.size());
    // And if it won't detach, it says so.
    let tools = fakes(&bin, &backing, "exit 1");
    let e = fill(&created, &tools, &layout, never).unwrap_err();
    assert!(matches!(e, Error::Unfinished { .. }), "{e}");
    assert!(
        e.to_string()
            .contains("; the loop device /dev/loop7 (losetup failed"),
        "{e}"
    );
    // Removing it afterwards takes the image away.
    let e = created.remove(e);
    assert!(matches!(e, Error::Unfinished { .. }), "{e}");
    assert!(!out.exists());
}

#[test]
fn a_failure_before_attaching_attaches_nothing() {
    let base = tempfile::tempdir().unwrap();
    let bin = base.path().join("bin");
    fs::create_dir(&bin).unwrap();
    let tools = fakes(&bin, "", "exit 0");
    write_program(&bin.join("mke2fs"), "#!/bin/sh\nexit 1\n", 0o755);
    let layout = Layout::new(322 * MIB, 64 * MIB, Arch::X86_64, Guids::random().unwrap()).unwrap();
    let created = Created::new(&base.path().join("disk.raw")).unwrap();
    let never = |_| -> Result<Installed, ordin_install::Error> { panic!("installed") };
    let e = fill(&created, &tools, &layout, never).unwrap_err();
    assert_eq!(e.to_string(), "mke2fs failed (exit status: 1): ");
}

#[test]
fn an_unfinished_image_says_what_is_left() {
    let e = Error::Unfinished {
        error: Box::new(Error::Mount("mounting /dev/loop7: busy".to_owned())),
        left: "disk.raw (Permission denied)".to_owned(),
    };
    assert_eq!(
        e.to_string(),
        "mounting /dev/loop7: busy; disk.raw (Permission denied) is left, and must be removed by hand"
    );
    assert_eq!(
        Error::Layout(LayoutError::SmallEsp).to_string(),
        "the EFI system partition must be at least 64 MiB"
    );
}

/// With the real programs, as for any user: the image is sized, formatted
/// and partitioned.
#[test]
fn preparing_needs_no_root() {
    let Some(tools) = real_tools() else {
        return;
    };
    let base = tempfile::tempdir().unwrap();
    let layout = Layout::new(322 * MIB, 64 * MIB, Arch::Aarch64, Guids::random().unwrap()).unwrap();
    let created = Created::new(&base.path().join("disk.raw")).unwrap();
    prepare(&created, &tools, &layout).unwrap();
    let path = created.path();
    let out = checker("sfdisk")
        .run(&[std::ffi::OsStr::new("--verify"), path.as_os_str()])
        .unwrap();
    assert!(out.contains("No errors detected."), "{out}");
    let at = format!("{}?offset={}", path.display(), layout.root.offset());
    checker("e2fsck").run(&["-fn", at.as_str()]).unwrap();
}
