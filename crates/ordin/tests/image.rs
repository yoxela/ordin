// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! `ordin image --out FILE` (ORD-231), with packages made and signed with
//! `ordin pack` and `ordin sign`.
//!
//! Making an image needs root, so most tests check what comes before.
//! With `ORDIN_TEST_IMAGE_DIR`, run as root, one test makes an image
//! there and checks it as milestone 2 asks: its root partition mounts,
//! its composed `/usr` mounts with fs-verity, and `ordin verify --root`
//! passes, then fails once an object is altered. CI's fs-verity job sets
//! it, with `ORDIN_TEST_IMAGE_REQUIRED`, so a missing directory fails
//! rather than skips.

#[cfg(test)]
mod image {
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Output};
    use std::time::{Duration, Instant};

    use serde_json::Value;

    fn ordin(dir: &Path, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_ordin"))
            .current_dir(dir)
            .args(args)
            .output()
            .unwrap()
    }

    fn stdout(o: &Output) -> String {
        String::from_utf8(o.stdout.clone()).unwrap()
    }

    fn stderr(o: &Output) -> String {
        String::from_utf8(o.stderr.clone()).unwrap()
    }

    fn ok(o: &Output) {
        assert_eq!(o.status.code(), Some(0), "{}", stderr(o));
    }

    fn json(o: &Output) -> Value {
        serde_json::from_str(&stdout(o)).unwrap()
    }

    const README: &str =
        "a package for tests, long enough to be kept as a file object, not inline in the image\n";

    // Composing keeps a file of at most `ordin_composefs::MAX_INLINE`
    // (64) bytes inline in the `/usr` image, where altering its object
    // can't change what `/usr` reads. The shortest README ("app, ...")
    // must be longer.
    const _: () = assert!("app, ".len() + README.len() > 64);

    /// Packs and signs `pkgs/NAME.ordin`, requiring `requires`, with
    /// alice's key.
    fn pack(dir: &Path, name: &str, requires: &str) {
        let root = dir.join("trees").join(name);
        fs::create_dir_all(root.join("usr/share").join(name)).unwrap();
        fs::write(
            root.join("usr/share").join(name).join("README"),
            format!("{name}, {README}"),
        )
        .unwrap();
        let recipe = dir.join(format!("{name}.toml"));
        fs::write(
            &recipe,
            format!(
                "format = 1\n\n[package]\nname = \"{name}\"\nversion = \"1.0\"\narch = \"noarch\"\nsummary = \"A test package\"\nlicense = \"NONE\"\nrequires = [{requires}]\n"
            ),
        )
        .unwrap();
        let out = format!("pkgs/{name}.ordin");
        ok(&ordin(
            dir,
            &[
                "pack",
                root.to_str().unwrap(),
                "--manifest",
                recipe.to_str().unwrap(),
                "-o",
                &out,
            ],
        ));
        ok(&ordin(dir, &["sign", &out, "--key", "alice"]));
    }

    /// `app` requires `lib`, both signed by alice, in `base`.
    fn fixture_in(base: &Path) -> tempfile::TempDir {
        let dir = tempfile::tempdir_in(base).unwrap();
        let d = dir.path();
        fs::create_dir(d.join("pkgs")).unwrap();
        ok(&ordin(d, &["key", "generate", "alice", "--no-passphrase"]));
        pack(d, "app", "\"lib\"");
        pack(d, "lib", "");
        dir
    }

    fn fixture() -> tempfile::TempDir {
        fixture_in(&std::env::temp_dir())
    }

    /// `ordin image` of `request` to `disk.raw`, trusting alice, for
    /// `arch`, and `more`.
    fn image(d: &Path, request: &str, arch: &str, more: &[&str]) -> Output {
        let mut args = vec![
            "image",
            request,
            "--out",
            "disk.raw",
            "--from",
            "pkgs",
            "--trust",
            "alice.pub",
            "--arch",
            arch,
        ];
        args.extend(more);
        ordin(d, &args)
    }

    fn is_root() -> bool {
        rustix::process::geteuid().is_root()
    }

    #[test]
    fn an_image_needs_root() {
        if is_root() {
            return;
        }
        let dir = fixture();
        let d = dir.path();
        let o = image(d, "app", "x86_64", &[]);
        assert_eq!(o.status.code(), Some(1));
        assert_eq!(
            stderr(&o),
            "ordin: error: making a disk image needs root: its root partition is mounted to install into, with owners and fs-verity\n"
        );
        let o = image(d, "app", "x86_64", &["--json"]);
        assert_eq!(o.status.code(), Some(1));
        assert!(
            json(&o)["error"]
                .as_str()
                .unwrap()
                .starts_with("making a disk image needs root"),
            "{}",
            stdout(&o)
        );
        assert!(!d.join("disk.raw").exists());
    }

    #[test]
    fn sizes_and_architectures_are_checked_first() {
        let dir = fixture();
        let d = dir.path();
        for (more, arch, error) in [
            (
                &["--size", "320M"][..],
                "x86_64",
                "the disk leaves the root partition less than 256 MiB",
            ),
            (
                &["--esp-size", "32M"],
                "x86_64",
                "the EFI system partition must be at least 64 MiB",
            ),
            (
                &["--size", "4G", "--esp-size", "4G"],
                "aarch64",
                "the disk leaves the root partition less than 256 MiB",
            ),
            (&[], "noarch", "a disk is for x86_64 or aarch64, not noarch"),
        ] {
            let o = image(d, "app", arch, more);
            assert_eq!(o.status.code(), Some(1), "{more:?}");
            assert_eq!(stderr(&o), format!("ordin: error: {error}\n"), "{more:?}");
        }
        assert!(!d.join("disk.raw").exists());
    }

    #[test]
    fn a_wrong_command_line_exits_with_2() {
        let dir = fixture();
        let d = dir.path();
        for args in [
            &["image", "app", "--from", "pkgs", "--unchecked"][..],
            &["image", "app", "--out", "disk.raw", "--unchecked"],
            &[
                "image",
                "--out",
                "disk.raw",
                "--from",
                "pkgs",
                "--unchecked",
            ],
            &[
                "image",
                "app",
                "--out",
                "disk.raw",
                "--from",
                "pkgs",
                "--unchecked",
                "--size",
                "4X",
            ],
            &[
                "image",
                "app",
                "--out",
                "disk.raw",
                "--from",
                "pkgs",
                "--unchecked",
                "--esp-size",
                "1.5G",
            ],
            &["image", "app", "--out", "disk.raw", "--from", "pkgs"],
        ] {
            let o = ordin(d, args);
            assert_eq!(o.status.code(), Some(2), "{args:?}: {}", stderr(&o));
        }
        let o = ordin(
            d,
            &[
                "image",
                "app",
                "--out",
                "disk.raw",
                "--from",
                "pkgs",
                "--unchecked",
                "--size",
                "4X",
            ],
        );
        assert!(
            stderr(&o)
                .contains("give a size as a whole number of M, G or T, such as 512M, 4G or 1T"),
            "{}",
            stderr(&o)
        );
    }

    /// Runs `program` with `args`, which must succeed, and returns what it
    /// printed.
    fn run(program: &str, args: &[&str]) -> String {
        let o = Command::new(program).args(args).output().unwrap();
        assert!(
            o.status.success(),
            "{program} {args:?}: {}",
            String::from_utf8_lossy(&o.stderr)
        );
        String::from_utf8(o.stdout).unwrap()
    }

    /// The processes that have `dev` open, as `pid (name)`.
    fn openers(dev: &str) -> Vec<String> {
        let mut found = Vec::new();
        let Ok(procs) = fs::read_dir("/proc") else {
            return found;
        };
        for p in procs.filter_map(Result::ok) {
            let Ok(fds) = fs::read_dir(p.path().join("fd")) else {
                continue;
            };
            let open = fds
                .filter_map(Result::ok)
                .any(|fd| fs::read_link(fd.path()).is_ok_and(|to| to == Path::new(dev)));
            if open {
                let name = fs::read_to_string(p.path().join("comm")).unwrap_or_default();
                found.push(format!(
                    "{} ({})",
                    p.file_name().to_string_lossy(),
                    name.trim()
                ));
            }
        }
        found
    }

    /// Fails if a loop device is still backed by a file in `dir`.
    ///
    /// The failure says what the kernel showed of each such device at
    /// once: whether its detach was deferred until its last user closes it
    /// (`AUTOCLEAR`), whether an ext4 file system is still alive on it
    /// (`/sys/fs/ext4/loopN`), its holders, and which processes have it
    /// open; then whether it went away by itself within five seconds, and
    /// after how long.
    fn assert_nothing_attached(dir: &Path) {
        let dir = dir.display().to_string();
        let ours = || -> Vec<String> {
            run(
                "losetup",
                &[
                    "--list",
                    "--raw",
                    "--noheadings",
                    "--output",
                    "NAME,AUTOCLEAR,BACK-FILE",
                ],
            )
            .lines()
            .filter(|l| l.contains(&dir))
            .map(str::to_owned)
            .collect()
        };
        let left = ours();
        if left.is_empty() {
            return;
        }
        let seen: Vec<String> = left
            .iter()
            .map(|line| {
                let dev = line.split(' ').next().unwrap_or_default();
                let name = dev.trim_start_matches("/dev/");
                let holders = fs::read_dir(format!("/sys/block/{name}/holders")).map_or_else(
                    |e| format!("({e})"),
                    |d| {
                        d.filter_map(Result::ok)
                            .map(|h| h.file_name().to_string_lossy().into_owned())
                            .collect::<Vec<_>>()
                            .join(",")
                    },
                );
                let ext4 = Path::new("/sys/fs/ext4").join(name).exists();
                format!(
                    "{line}\n  ext4 alive: {ext4}; holders: [{holders}]; open by: {:?}",
                    openers(dev)
                )
            })
            .collect();
        let start = Instant::now();
        let mut gone = None;
        while start.elapsed() < Duration::from_secs(5) {
            std::thread::sleep(Duration::from_millis(20));
            if ours().is_empty() {
                gone = Some(start.elapsed());
                break;
            }
        }
        panic!(
            "left attached (NAME AUTOCLEAR BACK-FILE):\n{}\nthen: {}",
            seen.join("\n"),
            gone.map_or_else(
                || "still attached after 5 s".to_owned(),
                |after| format!("gone by itself after {after:?}")
            )
        );
    }

    /// Mounts and loop devices, undone in reverse however the test ends.
    #[derive(Default)]
    struct Undo(Vec<(bool, String)>);

    impl Undo {
        fn mount(&mut self, at: &Path) {
            self.0.push((true, at.display().to_string()));
        }
        fn attach(&mut self, file: &Path, offset: u64, size: u64) -> String {
            let dev = run(
                "losetup",
                &[
                    "--find",
                    "--show",
                    "--offset",
                    &offset.to_string(),
                    "--sizelimit",
                    &size.to_string(),
                    file.to_str().unwrap(),
                ],
            )
            .trim()
            .to_owned();
            self.0.push((false, dev.clone()));
            dev
        }
        fn undo_last(&mut self) {
            if let Some((mount, what)) = self.0.pop() {
                let (program, args) = if mount {
                    ("umount", vec![what])
                } else {
                    ("losetup", vec!["--detach".to_owned(), what])
                };
                let _ = Command::new(program).args(&args).status();
            }
        }
    }

    impl Drop for Undo {
        fn drop(&mut self) {
            while !self.0.is_empty() {
                self.undo_last();
            }
        }
    }

    /// Mounts the image's `/usr` from the root at `mnt`, at `usr`, as the
    /// initramfs will: the erofs image, and over it overlayfs requiring
    /// fs-verity of every file object.
    fn mount_usr(undo: &mut Undo, mnt: &Path, work: &Path) -> PathBuf {
        let (meta, usr) = (work.join("meta"), work.join("usr"));
        for d in [&meta, &usr] {
            if !d.exists() {
                fs::create_dir(d).unwrap();
            }
        }
        let store = mnt.join("var/lib/ordin");
        run(
            "mount",
            &[
                "-t",
                "erofs",
                "-o",
                "ro,loop",
                store.join("generations/1/usr.erofs").to_str().unwrap(),
                meta.to_str().unwrap(),
            ],
        );
        undo.mount(&meta);
        let options = format!(
            "ro,lowerdir={}::{},redirect_dir=on,metacopy=on,verity=require",
            meta.display(),
            store.join("objects/files").display()
        );
        run(
            "mount",
            &[
                "-t",
                "overlay",
                "overlay",
                "-o",
                &options,
                usr.to_str().unwrap(),
            ],
        );
        undo.mount(&usr);
        usr
    }

    /// Every file object in the store at `store`.
    fn objects(store: &Path) -> Vec<PathBuf> {
        let mut found = Vec::new();
        for fan in fs::read_dir(store.join("objects/files")).unwrap() {
            let fan = fan.unwrap().path();
            if fan.is_dir() {
                for object in fs::read_dir(&fan).unwrap() {
                    found.push(object.unwrap().path());
                }
            }
        }
        found.sort();
        found
    }

    fn partition(v: &Value, n: usize) -> (u64, u64) {
        let p = &v["disk"]["partitions"][n];
        (p["offset"].as_u64().unwrap(), p["size"].as_u64().unwrap())
    }

    /// As root, on a machine with loop devices, erofs and overlayfs: the
    /// image boots as far as milestone 2 can tell.
    #[test]
    fn as_root_an_image_mounts_and_verifies_until_an_object_is_altered() {
        let Some(base) = std::env::var_os("ORDIN_TEST_IMAGE_DIR") else {
            assert!(
                std::env::var_os("ORDIN_TEST_IMAGE_REQUIRED").is_none(),
                "ORDIN_TEST_IMAGE_REQUIRED is set, but ORDIN_TEST_IMAGE_DIR isn't"
            );
            return;
        };
        assert!(
            is_root(),
            "ORDIN_TEST_IMAGE_DIR is set, but this isn't root"
        );
        let dir = fixture_in(Path::new(&base));
        let d = dir.path();
        let arch = std::env::consts::ARCH;

        // A request that can't be met leaves nothing behind.
        let o = image(d, "missing", arch, &[]);
        assert_eq!(o.status.code(), Some(6), "{}", stderr(&o));
        assert!(stderr(&o).starts_with("ordin: error: the request can't be met:\n"));
        assert!(!d.join("disk.raw").exists());
        assert_nothing_attached(d);

        let o = image(
            d,
            "app",
            arch,
            &["--size", "1G", "--esp-size", "64M", "--json"],
        );
        ok(&o);
        let v = json(&o);
        assert_eq!(v["out"], "disk.raw");
        assert_eq!(v["disk"]["arch"], arch);
        assert_eq!(v["disk"]["size"], 1 << 30);
        assert_eq!(v["install"]["generation"], 1);
        assert_eq!(v["install"]["verity"], "require");
        assert_eq!(v["install"]["owners"], "set");
        assert_eq!(v["install"]["root"], "disk.raw, partition 2");
        let disk = d.join("disk.raw");
        let meta = fs::metadata(&disk).unwrap();
        assert_eq!(meta.len(), 1 << 30);
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(meta.permissions().mode() & 0o7777, 0o600);
        }
        assert!(
            run("sfdisk", &["--verify", disk.to_str().unwrap()]).contains("No errors detected.")
        );
        // Nothing is left attached.
        assert_nothing_attached(d);

        let mut undo = Undo::default();
        // The EFI system partition is a clean FAT file system.
        let (offset, size) = partition(&v, 0);
        let esp = undo.attach(&disk, offset, size);
        run("fsck.fat", &["-n", &esp]);
        undo.undo_last();

        // The root partition mounts, and holds the store, /etc and /efi.
        let (offset, size) = partition(&v, 1);
        let root = undo.attach(&disk, offset, size);
        let mnt = d.join("mnt");
        fs::create_dir(&mnt).unwrap();
        run("mount", &["-t", "ext4", &root, mnt.to_str().unwrap()]);
        undo.mount(&mnt);
        let mut top: Vec<String> = fs::read_dir(&mnt)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        top.sort();
        assert_eq!(top, ["efi", "etc", "lost+found", "var"]);
        let mnt_s = mnt.to_str().unwrap();
        ok(&ordin(d, &["verify", "--root", mnt_s]));
        let listed = json(&ordin(d, &["list", "--root", mnt_s, "--json"]));
        assert_eq!(listed["packages"].as_array().unwrap().len(), 2);

        // Its /usr mounts with fs-verity required, and reads back.
        let usr = mount_usr(&mut undo, &mnt, d);
        for name in ["app", "lib"] {
            assert_eq!(
                fs::read_to_string(usr.join("share").join(name).join("README")).unwrap(),
                format!("{name}, {README}")
            );
        }
        undo.undo_last();
        undo.undo_last();

        // Alter one object: verify fails, and so does reading it through
        // /usr, while the other still reads.
        let store = mnt.join("var/lib/ordin");
        let all = objects(&store);
        assert_eq!(all.len(), 2, "{all:?}");
        let mut bytes = fs::read(&all[0]).unwrap();
        bytes[0] ^= 1;
        fs::remove_file(&all[0]).unwrap();
        fs::write(&all[0], &bytes).unwrap();
        let o = ordin(d, &["verify", "--root", mnt_s]);
        assert_eq!(o.status.code(), Some(3), "{}", stdout(&o));
        // The kernel refuses the altered one (EIO), which no longer has
        // fs-verity, and the other reads as it was.
        let usr = mount_usr(&mut undo, &mnt, d);
        let read: Vec<Result<String, Option<i32>>> = ["app", "lib"]
            .iter()
            .map(|name| {
                fs::read_to_string(usr.join("share").join(name).join("README"))
                    .map_err(|e| e.raw_os_error())
            })
            .collect();
        let good = |name: &str| Ok(format!("{name}, {README}"));
        assert!(
            read == [Err(Some(5)), good("lib")] || read == [good("app"), Err(Some(5))],
            "{read:?}"
        );
        drop(undo);
    }
}
