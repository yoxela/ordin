// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::time::{Duration, Instant};

use ordin_core::Arch;
use ordin_core::json::{self, Value};

use super::*;
use crate::gpt::{Guid, Guids, MIB, SECTOR};
use crate::tests::{checker, not_root, real_tools};

/// The smallest disk: a 64 MiB EFI system partition and a 256 MiB root.
fn small() -> Layout {
    let guids = Guids {
        disk: Guid::from_bytes([1; 16]),
        esp: Guid::from_bytes([2; 16]),
        root: Guid::from_bytes([3; 16]),
    };
    Layout::new(322 * MIB, 64 * MIB, Arch::X86_64, guids).unwrap()
}

fn out_why(e: Error) -> String {
    match e {
        Error::Out(why) => why,
        e => panic!("not an output error: {e}"),
    }
}

#[test]
fn the_image_is_created_new_and_only_its_owner_reads_it() {
    let base = tempfile::tempdir().unwrap();
    let out = base.path().join("disk.raw");
    let created = Created::new(&out).unwrap();
    let meta = fs::symlink_metadata(&out).unwrap();
    assert!(meta.is_file());
    assert_eq!(meta.mode() & 0o7777, 0o600);
    assert_eq!(meta.len(), 0);
    assert_eq!(created.shown, out.display().to_string());
    assert_eq!(created.id, (meta.dev(), meta.ino()));
    // Never an existing file, nor through a link.
    let e = out_why(Created::new(&out).unwrap_err());
    assert_eq!(e, format!("{} is there already", out.display()));
    let target = base.path().join("target");
    fs::write(&target, "kept").unwrap();
    let link = base.path().join("link.raw");
    symlink(&target, &link).unwrap();
    let e = out_why(Created::new(&link).unwrap_err());
    assert_eq!(e, format!("{} is there already", link.display()));
    assert_eq!(fs::read(&target).unwrap(), b"kept");
    // A relative name is in the current directory, the crate's in tests.
    let e = out_why(Created::new(Path::new("Cargo.toml")).unwrap_err());
    assert_eq!(e, "Cargo.toml is there already");
    // No file named, or nowhere to put it.
    let e = out_why(Created::new(Path::new("/")).unwrap_err());
    assert_eq!(e, "/ names no file");
    let missing = base.path().join("missing/disk.raw");
    let e = out_why(Created::new(&missing).unwrap_err());
    assert!(
        e.starts_with(&format!(
            "opening {}: ",
            base.path().join("missing").display()
        )),
        "{e}"
    );
    if not_root() {
        let locked = base.path().join("locked");
        fs::create_dir(&locked).unwrap();
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o555)).unwrap();
        let e = out_why(Created::new(&locked.join("disk.raw")).unwrap_err());
        assert!(e.starts_with("creating "), "{e}");
    }
}

#[test]
fn a_program_reaches_the_image_whatever_its_name_now_names() {
    let base = tempfile::tempdir().unwrap();
    let out = base.path().join("disk.raw");
    let created = Created::new(&out).unwrap();
    let path = created.path();
    assert_eq!(
        path,
        PathBuf::from(format!(
            "/proc/{}/fd/{}",
            std::process::id(),
            created.file.as_raw_fd()
        ))
    );
    created.file.write_all_at(b"ours", 0).unwrap();
    fs::rename(&out, base.path().join("moved")).unwrap();
    fs::write(&out, "theirs").unwrap();
    assert_eq!(fs::read(&path).unwrap(), b"ours");
}

#[test]
fn removing_takes_only_the_image_made() {
    let base = tempfile::tempdir().unwrap();
    let out = base.path().join("disk.raw");
    let why = || Error::Mount("why".to_owned());
    // Removed.
    let e = Created::new(&out).unwrap().remove(why());
    assert_eq!(e.to_string(), "why");
    assert!(!out.exists());
    // Something else is there now: kept.
    let created = Created::new(&out).unwrap();
    fs::remove_file(&out).unwrap();
    fs::write(&out, "theirs").unwrap();
    assert_eq!(created.remove(why()).to_string(), "why");
    assert_eq!(fs::read(&out).unwrap(), b"theirs");
    fs::remove_file(&out).unwrap();
    // Gone already.
    let created = Created::new(&out).unwrap();
    fs::remove_file(&out).unwrap();
    assert_eq!(created.remove(why()).to_string(), "why");
    if not_root() {
        // Can't be removed, or can't even be looked at.
        for mode in [0o555, 0o600] {
            let created = Created::new(&out).unwrap();
            fs::set_permissions(base.path(), fs::Permissions::from_mode(mode)).unwrap();
            let e = created.remove(why());
            fs::set_permissions(base.path(), fs::Permissions::from_mode(0o755)).unwrap();
            assert!(matches!(&e, Error::Unfinished { .. }), "{e}");
            assert!(
                e.to_string()
                    .starts_with(&format!("why; {} (Permission denied", out.display())),
                "{e}"
            );
            assert!(
                e.to_string()
                    .ends_with(") is left, and must be removed by hand")
            );
            fs::remove_file(&out).unwrap();
        }
    }
}

#[test]
fn only_a_loop_device_is_one() {
    for name in ["/dev/loop0", "/dev/loop7", "/dev/loop1234567890"] {
        assert!(is_loop_name(name), "{name}");
    }
    for name in [
        "/dev/loop",
        "/dev/loop12345678901",
        "/dev/loop1p2",
        "/dev/loop-control",
        "/dev/sda",
        "dev/loop0",
        " /dev/loop0",
        "",
    ] {
        assert!(!is_loop_name(name), "{name}");
    }
}

/// What `losetup --list --json` says about a device backed by inode
/// `inode` of device `device` (`BACK-MAJ:MIN` as losetup formats it), at
/// `offset` for `size`.
pub(crate) fn listed(inode: u64, device: &str, offset: u64, size: u64) -> String {
    format!(
        "{{\n   \"loopdevices\": [\n      {{\n         \"back-ino\": {inode},\n         \"back-maj:min\": \"{device}\",\n         \"offset\": {offset},\n         \"sizelimit\": {size}\n      }}\n   ]\n}}\n"
    )
}

#[test]
fn a_loop_listing_is_five_numbers() {
    // util-linux 2.41, and 2.39's padded device.
    let expected = Some([12, 259, 3, 1_074_790_400, 3_219_128_320]);
    assert_eq!(
        parse_listing(&listed(12, "259:3", 1_074_790_400, 3_219_128_320)),
        expected
    );
    assert_eq!(
        parse_listing(&listed(12, "     259:3  ", 1_074_790_400, 3_219_128_320)),
        expected
    );
    let device = |fields: &str| format!(r#"{{"loopdevices":[{{{fields}}}]}}"#);
    let good = r#""back-ino":1,"back-maj:min":"2:3","offset":4,"sizelimit":5"#;
    assert_eq!(parse_listing(&device(good)), Some([1, 2, 3, 4, 5]));
    for bad in [
        String::new(),
        "NAME?".to_owned(),
        "[]".to_owned(),
        "{}".to_owned(),
        r#"{"loopdevices":{}}"#.to_owned(),
        r#"{"loopdevices":[]}"#.to_owned(),
        format!(r#"{{"loopdevices":[{{{good}}},{{{good}}}]}}"#),
        r#"{"loopdevices":[[]]}"#.to_owned(),
        device(&good.replace("back-ino", "inode")),
        device(&good.replace("back-maj:min", "device")),
        device(&good.replace("offset", "start")),
        device(&good.replace("sizelimit", "size")),
        device(&good.replace(r#""back-ino":1"#, r#""back-ino":"1""#)),
        device(&good.replace(r#""back-ino":1"#, r#""back-ino":-1"#)),
        device(&good.replace(r#""back-ino":1"#, r#""back-ino":null"#)),
        device(&good.replace(r#""offset":4"#, r#""offset":-4"#)),
        device(&good.replace(r#""sizelimit":5"#, r#""sizelimit":-5"#)),
        device(&good.replace(r#""2:3""#, "2")),
        device(&good.replace("2:3", "2")),
        device(&good.replace("2:3", "2::3")),
        device(&good.replace("2:3", "x:3")),
        device(&good.replace("2:3", "2:x")),
        device(&good.replace("2:3", "2 :3")),
    ] {
        assert_eq!(parse_listing(&bad), None, "{bad}");
    }
}

/// Fake programs in a directory: each logs its arguments to `log`, one
/// line per run, and does what its script says.
struct Fakes {
    dir: tempfile::TempDir,
}

impl Fakes {
    fn new() -> Self {
        let f = Self {
            dir: tempfile::tempdir().unwrap(),
        };
        for name in ["mkfs.fat", "mke2fs", "losetup"] {
            f.set(name, "true");
        }
        f
    }

    fn set(&self, name: &str, body: &str) {
        let log = self.dir.path().join("log");
        let path = self.dir.path().join(name);
        crate::tests::write_program(
            &path,
            &format!(
                "#!/bin/sh\nprintf '%s' '{name}' >> '{}'\nfor a in \"$@\"; do printf ' %s' \"$a\" >> '{}'; done\necho >> '{}'\n{body}\n",
                log.display(),
                log.display(),
                log.display()
            ),
            0o755,
        );
    }

    /// The programs, with a block device directory of their own, where
    /// no loop device is shown.
    fn tools(&self) -> Tools {
        let mut tools = Tools::find(&[self.dir.path()]).unwrap();
        tools.sys_block = self.dir.path().join("sys-block");
        tools
    }

    fn log(&self) -> Vec<String> {
        fs::read_to_string(self.dir.path().join("log"))
            .unwrap_or_default()
            .lines()
            .map(str::to_owned)
            .collect()
    }
}

#[test]
fn formatting_runs_each_program_on_its_partition() {
    let fakes = Fakes::new();
    let path = Path::new("/proc/1/fd/3");
    format(&fakes.tools(), path, &small()).unwrap();
    assert_eq!(
        fakes.log(),
        [
            "mkfs.fat -F 32 -n ESP --mbr=n -h 2048 --offset=2048 /proc/1/fd/3 65536",
            "mke2fs -q -F -t ext4 -O verity -L root -E offset=68157440,nodiscard /proc/1/fd/3 262144k",
        ]
    );
    // Either failing stops it.
    let fakes = Fakes::new();
    fakes.set("mkfs.fat", "echo 'no room' >&2; exit 1");
    let e = format(&fakes.tools(), path, &small()).unwrap_err();
    assert_eq!(e.to_string(), "mkfs.fat failed (exit status: 1): no room");
    assert_eq!(fakes.log().len(), 1);
    let fakes = Fakes::new();
    fakes.set("mke2fs", "exit 2");
    let e = format(&fakes.tools(), path, &small()).unwrap_err();
    assert_eq!(e.to_string(), "mke2fs failed (exit status: 2): ");
}

#[test]
fn the_table_is_written_where_the_layout_says() {
    let base = tempfile::tempdir().unwrap();
    let created = Created::new(&base.path().join("disk.raw")).unwrap();
    let layout = small();
    created.file.set_len(layout.size()).unwrap();
    write_table(&created, &layout).unwrap();
    let bytes = fs::read(created.path()).unwrap();
    for (offset, written) in layout.writes() {
        let at = usize::try_from(offset).unwrap();
        assert_eq!(&bytes[at..at + written.len()], written, "{offset}");
    }
    // A file that can't be written.
    let read_only = File::open(created.path()).unwrap();
    let broken = Created {
        file: read_only,
        ..Created::new(&base.path().join("other.raw")).unwrap()
    };
    let e = out_why(write_table(&broken, &layout).unwrap_err());
    assert!(e.starts_with("writing "), "{e}");
    assert!(e.contains("other.raw's partition table: "), "{e}");
    // Nor sized: nothing is formatted.
    let fakes = Fakes::new();
    let e = out_why(prepare(&broken, &fakes.tools(), &layout).unwrap_err());
    assert!(e.starts_with("sizing "), "{e}");
    assert!(e.contains("other.raw: "), "{e}");
    assert!(fakes.log().is_empty());
}

#[test]
fn preparing_sizes_formats_then_partitions() {
    let base = tempfile::tempdir().unwrap();
    let created = Created::new(&base.path().join("disk.raw")).unwrap();
    let layout = small();
    let fakes = Fakes::new();
    prepare(&created, &fakes.tools(), &layout).unwrap();
    assert_eq!(created.file.metadata().unwrap().len(), layout.size());
    assert_eq!(fakes.log().len(), 2);
    assert!(fakes.log()[0].starts_with("mkfs.fat "));
    assert!(fakes.log()[1].starts_with("mke2fs "));
    let path = created.path().display().to_string();
    assert!(fakes.log().iter().all(|l| l.contains(&path)));
    assert_eq!(read_at(&created, 0, 512), layout.mbr());
    // A program failing stops it before the table.
    let created = Created::new(&base.path().join("other.raw")).unwrap();
    fakes.set("mke2fs", "exit 1");
    assert!(prepare(&created, &fakes.tools(), &layout).is_err());
    assert_eq!(read_at(&created, 0, 512), [0; 512]);
}

/// What `losetup --list` would say about `created`'s `partition`.
fn listing(created: &Created, partition: &Partition) -> String {
    listed(
        created.id.1,
        &device(created),
        partition.offset(),
        partition.size(),
    )
}

/// `created`'s device, as losetup lists it.
fn device(created: &Created) -> String {
    format!("{}:{}", sys::major(created.id.0), sys::minor(created.id.0))
}

/// A fake `losetup` that attaches `/dev/loop7` and lists `list`.
fn losetup(fakes: &Fakes, attach: &str, list: &str) {
    fakes.set(
        "losetup",
        &format!(
            "case \"$1\" in --find) echo '{attach}';; --list) echo '{list}';; --detach) exit 0;; esac"
        ),
    );
}

#[test]
fn a_loop_device_is_used_only_if_the_image_backs_it() {
    let base = tempfile::tempdir().unwrap();
    let created = Created::new(&base.path().join("disk.raw")).unwrap();
    let layout = small();
    let root = &layout.root;
    let fakes = Fakes::new();
    let tools = fakes.tools();
    let path = created.path().display().to_string();
    let attach_line =
        format!("losetup --find --show --offset 68157440 --sizelimit 268435456 {path}");
    let list_line =
        "losetup --list --json --output BACK-INO,BACK-MAJ:MIN,OFFSET,SIZELIMIT /dev/loop7";

    losetup(&fakes, "/dev/loop7", &listing(&created, root));
    let attached = Loop::attach(&tools, &created, root).unwrap();
    assert_eq!(attached.dev, "/dev/loop7");
    attached.detach().unwrap();
    assert_eq!(
        fakes.log(),
        [
            attach_line.as_str(),
            list_line,
            "losetup --detach /dev/loop7"
        ]
    );

    // Backed by anything else: detached again, and refused.
    for (i, list) in [
        listing(&created, &layout.esp),
        listed(1, &device(&created), root.offset(), root.size()),
        listed(created.id.1, "1:1", root.offset(), root.size()),
    ]
    .iter()
    .enumerate()
    {
        let fakes = Fakes::new();
        losetup(&fakes, "/dev/loop7", list);
        let e = Loop::attach(&fakes.tools(), &created, root).unwrap_err();
        let text = e.to_string();
        assert!(matches!(e, Error::Mount(_)), "{text}");
        assert!(
            text.starts_with("/dev/loop7 is backed by inode "),
            "{i}: {text}"
        );
        assert!(
            text.ends_with(&format!(
                "not by {} at 68157440 for 268435456",
                created.shown
            )),
            "{text}"
        );
        assert_eq!(fakes.log().last().unwrap(), "losetup --detach /dev/loop7");
    }
    // A listing that isn't one.
    let fakes = Fakes::new();
    losetup(&fakes, "/dev/loop7", "NAME?");
    let e = Loop::attach(&fakes.tools(), &created, root).unwrap_err();
    assert_eq!(
        e.to_string(),
        "losetup's listing of /dev/loop7 isn't an inode, a device and two numbers: \"NAME?\""
    );
    assert_eq!(fakes.log().len(), 3);
    // Something that isn't a loop device: nothing to detach.
    let fakes = Fakes::new();
    losetup(&fakes, "/dev/sda", "");
    let e = Loop::attach(&fakes.tools(), &created, root).unwrap_err();
    assert_eq!(
        e.to_string(),
        "losetup attached \"/dev/sda\", which isn't a loop device's name"
    );
    assert_eq!(fakes.log().len(), 1);
    // losetup fails to attach.
    let fakes = Fakes::new();
    fakes.set("losetup", "echo 'no free loop device' >&2; exit 1");
    let e = Loop::attach(&fakes.tools(), &created, root).unwrap_err();
    assert_eq!(
        e.to_string(),
        "losetup failed (exit status: 1): no free loop device"
    );
}

#[test]
fn a_loop_device_that_wont_detach_is_said_to_be_left() {
    let base = tempfile::tempdir().unwrap();
    let created = Created::new(&base.path().join("disk.raw")).unwrap();
    let layout = small();
    let fakes = Fakes::new();
    fakes.set(
        "losetup",
        &format!(
            "case \"$1\" in --find) echo /dev/loop7;; --list) echo '{}';; --detach) echo busy >&2; exit 1;; esac",
            listing(&created, &layout.root)
        ),
    );
    let tools = fakes.tools();
    let attached = Loop::attach(&tools, &created, &layout.root).unwrap();
    let e = attached.detach_after(Error::Mount("why".to_owned()));
    assert!(matches!(e, Error::Unfinished { .. }), "{e}");
    assert_eq!(
        e.to_string(),
        "why; the loop device /dev/loop7 (losetup failed (exit status: 1): busy) is left, and must be removed by hand"
    );
    let attached = Loop::attach(&tools, &created, &layout.root).unwrap();
    assert_eq!(
        attached.detach().unwrap_err().to_string(),
        "losetup failed (exit status: 1): busy"
    );
    // A device dropped attached, as a panic would, is detached then.
    let fakes = Fakes::new();
    losetup(&fakes, "/dev/loop7", &listing(&created, &layout.root));
    let tools = fakes.tools();
    drop(Loop::attach(&tools, &created, &layout.root).unwrap());
    assert_eq!(fakes.log().last().unwrap(), "losetup --detach /dev/loop7");
    assert_eq!(fakes.log().len(), 3);
}

#[test]
fn mounting_needs_root() {
    if !not_root() {
        return;
    }
    let e = mount("/dev/loop7").unwrap_err();
    assert!(matches!(e, Error::Mount(_)), "{e}");
    assert!(e.to_string().starts_with("mounting /dev/loop7: "), "{e}");
}

/// A directory standing in for a mounted file system.
fn stand_in(dir: &Path) -> Mounted {
    let open = || {
        sys::open(
            dir,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap()
    };
    Mounted {
        _mount: open(),
        root: open(),
    }
}

#[test]
fn the_mounted_root_gets_efi_and_is_opened_again_and_synced() {
    let base = tempfile::tempdir().unwrap();
    let mounted = stand_in(base.path());
    make_efi(&mounted).unwrap();
    let efi = fs::symlink_metadata(base.path().join("efi")).unwrap();
    assert!(efi.is_dir());
    assert_eq!(efi.mode() & 0o7777, 0o755);
    let e = make_efi(&mounted).unwrap_err();
    assert_eq!(e.to_string(), "making /efi: File exists (os error 17)");
    let again = reopen(&mounted).unwrap();
    assert_eq!(
        sys::fstat(&again).unwrap().st_ino,
        fs::metadata(base.path()).unwrap().ino()
    );
    sync(&mounted).unwrap();
    // Opened again to read, and not inherited.
    assert!(
        rustix::io::fcntl_getfd(&again)
            .unwrap()
            .contains(rustix::io::FdFlags::CLOEXEC)
    );
    assert!(sys::Dir::read_from(&again).is_ok());
    // A descriptor that names the file system but can't sync it.
    let path_only = Mounted {
        _mount: sys::open(base.path(), OFlags::PATH | OFlags::CLOEXEC, Mode::empty()).unwrap(),
        root: sys::open(base.path(), OFlags::PATH | OFlags::CLOEXEC, Mode::empty()).unwrap(),
    };
    let e = sync(&path_only).unwrap_err();
    assert!(
        e.to_string().starts_with("syncing the root file system: "),
        "{e}"
    );
    // A root this user may neither read nor change.
    if !not_root() {
        return;
    }
    let shut = base.path().join("shut");
    fs::create_dir(&shut).unwrap();
    let mounted = stand_in(&shut);
    fs::set_permissions(&shut, fs::Permissions::from_mode(0o000)).unwrap();
    let e = reopen(&mounted).unwrap_err();
    assert!(
        e.to_string().starts_with("opening the root file system: "),
        "{e}"
    );
    let e = make_efi(&mounted).unwrap_err();
    assert!(e.to_string().starts_with("making /efi: "), "{e}");
    fs::set_permissions(&shut, fs::Permissions::from_mode(0o755)).unwrap();
}

/// The image's bytes from `offset`.
fn read_at(created: &Created, offset: u64, len: usize) -> Vec<u8> {
    let mut buf = vec![0; len];
    created.file.read_exact_at(&mut buf, offset).unwrap();
    buf
}

fn field<'v>(v: &'v Value, key: &str) -> &'v Value {
    let Value::Object(map) = v else {
        panic!("not an object: {v:?}")
    };
    &map[key]
}

fn int(v: &Value) -> u64 {
    match v {
        Value::Int(n) => u64::try_from(*n).unwrap(),
        v => panic!("not an integer: {v:?}"),
    }
}

fn string(v: &Value) -> &str {
    match v {
        Value::Str(s) => s,
        v => panic!("not a string: {v:?}"),
    }
}

/// With the real programs: both partitions formatted and the table
/// written, as other tools read them.
#[test]
fn an_image_formats_and_partitions_as_other_tools_read_it() {
    let Some(tools) = real_tools() else {
        return;
    };
    let base = tempfile::tempdir().unwrap();
    let created = Created::new(&base.path().join("disk.raw")).unwrap();
    let layout = small();
    created.file.set_len(layout.size()).unwrap();
    let path = created.path();
    format(&tools, &path, &layout).unwrap();
    write_table(&created, &layout).unwrap();

    let sfdisk = checker("sfdisk");
    let verified = sfdisk
        .run(&[OsStr::new("--verify"), path.as_os_str()])
        .unwrap();
    assert!(verified.contains("No errors detected."), "{verified}");
    let table = json::parse(
        &sfdisk
            .run(&[OsStr::new("--json"), path.as_os_str()])
            .unwrap(),
    )
    .unwrap();
    let table = field(&table, "partitiontable");
    assert_eq!(string(field(table, "label")), "gpt");
    assert_eq!(string(field(table, "id")), layout.disk.to_string());
    assert_eq!(int(field(table, "sectorsize")), SECTOR);
    assert_eq!(int(field(table, "firstlba")), 34);
    assert_eq!(int(field(table, "lastlba")), layout.sectors - 34);
    let Value::Array(parts) = field(table, "partitions") else {
        panic!("no partitions")
    };
    assert_eq!(parts.len(), 2);
    for (found, p) in parts.iter().zip([&layout.esp, &layout.root]) {
        assert_eq!(int(field(found, "start")), p.first);
        assert_eq!(int(field(found, "size")) * SECTOR, p.size());
        assert_eq!(string(field(found, "type")), p.kind.to_string());
        assert_eq!(string(field(found, "uuid")), p.uuid.to_string());
        assert_eq!(string(field(found, "name")), p.name);
    }

    // The EFI system partition: FAT32, labelled, its hidden sectors those
    // before it, and no partition table of its own.
    let boot = read_at(&created, layout.esp.offset(), 512);
    assert_eq!(&boot[82..90], b"FAT32   ");
    assert_eq!(&boot[71..82], b"ESP        ");
    assert_eq!(u32::from_le_bytes(boot[28..32].try_into().unwrap()), 2048);
    assert!(boot[446..510].iter().all(|b| *b == 0));
    assert_eq!(&boot[510..], [0x55, 0xaa]);

    // The root: a clean ext4 with fs-verity, at its offset.
    let at = format!("{}?offset={}", path.display(), layout.root.offset());
    checker("e2fsck").run(&["-fn", at.as_str()]).unwrap();
    let features = checker("debugfs")
        .run(&["-R", "features", at.as_str()])
        .unwrap();
    assert!(
        features.split_ascii_whitespace().any(|f| f == "verity"),
        "{features}"
    );
    // Sparse: little of it is written.
    let meta = created.file.metadata().unwrap();
    assert_eq!(meta.len(), layout.size());
    assert!(meta.blocks() * 512 < 64 * MIB, "{}", meta.blocks());
}

#[test]
fn only_the_loop_device_s_file_system_is_installed_into() {
    assert!(same_device("/dev/loop7", 1793, 1793).is_ok());
    let e = same_device("/dev/loop7", 2049, 1793).unwrap_err();
    assert!(matches!(e, Error::Mount(_)), "{e}");
    assert_eq!(
        e.to_string(),
        "the file system mounted from /dev/loop7 is on another device"
    );
}

/// With the real `losetup`: it knows every column asked of it, which it
/// checks before it lists anything, with or without root.
#[test]
fn the_real_losetup_lists_the_backing_columns() {
    let Some(tools) = real_tools() else {
        return;
    };
    tools
        .losetup
        .run(&["--list", "--json", "--output", BACKING])
        .unwrap();
    let e = tools
        .losetup
        .run(&["--list", "--json", "--output", "NO-SUCH-COLUMN"])
        .unwrap_err();
    assert!(e.to_string().contains("NO-SUCH-COLUMN"), "{e}");
}

#[test]
fn a_detach_waits_for_the_kernel_to_let_the_device_go() {
    let base = tempfile::tempdir().unwrap();
    let created = Created::new(&base.path().join("disk.raw")).unwrap();
    let layout = small();
    let fakes = Fakes::new();
    losetup(&fakes, "/dev/loop7", &listing(&created, &layout.root));
    let mut tools = fakes.tools();
    tools.release_wait = Duration::from_secs(5);
    let shown = tools.sys_block.join("loop7/loop/backing_file");
    // Another device still shown is none of its business.
    let other = tools.sys_block.join("loop70/loop/backing_file");
    fs::create_dir_all(other.parent().unwrap()).unwrap();
    fs::write(&other, "/elsewhere\n").unwrap();

    // Not shown: let go already, so no wait.
    let attached = Loop::attach(&tools, &created, &layout.root).unwrap();
    let start = Instant::now();
    assert_eq!(attached.detach().unwrap(), None);
    assert!(start.elapsed() < Duration::from_secs(1));
    assert_eq!(fakes.log().last().unwrap(), "losetup --detach /dev/loop7");

    // Shown, and let go a moment after the detach: waited for.
    fs::create_dir_all(shown.parent().unwrap()).unwrap();
    fs::write(&shown, "/disk.raw\n").unwrap();
    let attached = Loop::attach(&tools, &created, &layout.root).unwrap();
    let gone = shown.clone();
    let start = Instant::now();
    let kernel = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(200));
        fs::remove_file(gone).unwrap();
    });
    assert_eq!(attached.detach().unwrap(), None);
    assert!(start.elapsed() >= Duration::from_millis(200));
    kernel.join().unwrap();

    // Still shown when the wait is over: a warning, and no error.
    fs::write(&shown, "/disk.raw\n").unwrap();
    tools.release_wait = Duration::from_millis(50);
    let warning = "the loop device /dev/loop7 was still in use 50ms after it was detached; \
                   the kernel detaches it when its last user closes it";
    let attached = Loop::attach(&tools, &created, &layout.root).unwrap();
    let start = Instant::now();
    assert_eq!(attached.detach().unwrap().as_deref(), Some(warning));
    assert!(start.elapsed() >= Duration::from_millis(50));
    // After a failure, the warning goes with the error.
    let attached = Loop::attach(&tools, &created, &layout.root).unwrap();
    let e = attached.detach_after(Error::Mount("why".to_owned()));
    assert!(matches!(&e, Error::Lingered { error, .. } if matches!(**error, Error::Mount(_))));
    assert_eq!(e.to_string(), format!("why; {warning}"));
    // Something there that can't be looked at counts as still there.
    fs::remove_file(&shown).unwrap();
    fs::create_dir_all(&shown).unwrap();
    fs::set_permissions(shown.parent().unwrap(), fs::Permissions::from_mode(0o000)).unwrap();
    let attached = Loop::attach(&tools, &created, &layout.root).unwrap();
    let left = attached.detach().unwrap();
    fs::set_permissions(shown.parent().unwrap(), fs::Permissions::from_mode(0o755)).unwrap();
    if not_root() {
        assert_eq!(left.as_deref(), Some(warning));
    }
}
