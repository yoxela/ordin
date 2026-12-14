// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! The `ordin` program, run as a packager runs it (ORD-120), and as an
//! admin looks at a package (ORD-132).

#[cfg(test)]
mod cli {
    use std::fs::{self, Permissions};
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;
    use std::process::{Command, Output};

    use serde_json::Value;
    use tempfile::TempDir;

    /// A test directory that can always be removed, even after a test
    /// fails half-way: when it is dropped, every directory under it is
    /// first made its owner's to read, write and search again, so a
    /// read-only directory a failed test left can't stop `TempDir`
    /// removing it. Left behind, it would also stop cargo-mutants removing
    /// its scratch copy of the workspace, which holds `target/tmp`.
    struct Scratch(TempDir);

    impl Scratch {
        fn path(&self) -> &Path {
            self.0.path()
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            open_up(self.0.path());
        }
    }

    /// Gives the owner `rwx` on `dir` and every directory under it. It
    /// doesn't follow symlinks, and it ignores every error, so it can't
    /// panic while a failed test is already panicking.
    fn open_up(dir: &Path) {
        let Ok(meta) = fs::symlink_metadata(dir) else {
            return;
        };
        if !meta.is_dir() {
            return;
        }
        let mode = meta.permissions().mode();
        if mode & 0o700 != 0o700 {
            let _ = fs::set_permissions(dir, Permissions::from_mode(mode | 0o700));
        }
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            if entry.file_type().is_ok_and(|t| t.is_dir()) {
                open_up(&entry.path());
            }
        }
    }

    fn temp() -> Scratch {
        Scratch(tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap())
    }

    #[test]
    fn a_test_directory_is_removed_even_after_a_failed_test() {
        // A directory outside it, reached through a symlink inside it.
        let outside = temp();
        let kept = outside.path().join("kept");
        fs::create_dir(&kept).unwrap();
        fs::set_permissions(&kept, Permissions::from_mode(0o500)).unwrap();
        let mut at = None;
        let failed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let dir = temp();
            at = Some(dir.path().to_owned());
            let a = dir.path().join("a");
            fs::create_dir_all(a.join("b/c")).unwrap();
            fs::write(a.join("b/c/f"), b"x").unwrap();
            std::os::unix::fs::symlink(&kept, a.join("b/out")).unwrap();
            // Deepest first, so each can still be reached.
            for (path, mode) in [("a/b/c", 0o000), ("a/b", 0o500), ("a", 0o555)] {
                fs::set_permissions(dir.path().join(path), Permissions::from_mode(mode)).unwrap();
            }
            panic!("a test that fails on purpose, leaving read-only directories");
        }));
        assert!(failed.is_err());
        assert!(!at.unwrap().exists());
        // The symlink wasn't followed.
        assert_eq!(mode(&kept), 0o500);
    }

    fn write(root: &Path, path: &str, bytes: &[u8], mode: u32) {
        let at = root.join(path);
        fs::create_dir_all(at.parent().unwrap()).unwrap();
        fs::write(&at, bytes).unwrap();
        fs::set_permissions(&at, Permissions::from_mode(mode)).unwrap();
    }

    /// A directory holding `root/`, an install root, and `COPYING`.
    fn fixture() -> Scratch {
        let dir = temp();
        let root = dir.path().join("root");
        write(&root, "usr/bin/hello", b"#!/bin/sh\necho hello\n", 0o755);
        write(&root, "usr/share/doc/hello/README", b"Says hello.\n", 0o644);
        write(dir.path(), "COPYING", b"MIT License\n", 0o644);
        dir
    }

    /// Runs `ordin` in `dir` with `args`.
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

    #[test]
    fn a_name_and_a_version_are_enough() {
        let dir = fixture();
        let o = ordin(
            dir.path(),
            &["pack", "root", "--name", "hello", "--version", "2.12"],
        );
        assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
        // Only a script, so no architecture: noarch.
        let file = "hello-2.12-1.noarch.ordin";
        assert!(dir.path().join(file).is_file());
        assert_eq!(
            stderr(&o),
            "ordin: warning: no summary was given, so the summary is the package's name\n\
             ordin: warning: no license was given, so the license is NOASSERTION\n"
        );
        let out = stdout(&o);
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines.len(), 3);
        let size = fs::metadata(dir.path().join(file)).unwrap().len();
        assert_eq!(lines[0], format!("wrote {file} ({size} bytes)"));
        assert!(lines[1].starts_with("package blake3:"));
        assert_eq!(lines[2], "facets: doc (12 bytes), runtime (21 bytes)");
    }

    #[test]
    fn json_reports_the_package() {
        let dir = fixture();
        let o = ordin(
            dir.path(),
            &[
                "pack",
                "root",
                "--name",
                "hello",
                "--version",
                "1:2.12",
                "--release",
                "3",
                "--license",
                "MIT",
                "--license-file",
                "MIT=COPYING",
                "--summary",
                "Prints a greeting",
                "--arch",
                "noarch",
                "--json",
            ],
        );
        assert_eq!(o.status.code(), Some(0), "{}", stdout(&o));
        assert_eq!(stderr(&o), "");
        let text = stdout(&o);
        assert!(!text.ends_with('\n'), "one canonical JSON object");
        let v: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(v["name"], "hello");
        assert_eq!(v["version"], "1:2.12-3");
        assert_eq!(v["arch"], "noarch");
        assert_eq!(v["license"], "MIT");
        assert_eq!(v["file"], "hello-1_2.12-3.noarch.ordin");
        assert_eq!(v["warnings"], Value::Array(Vec::new()));
        assert_eq!(v["signatures"], Value::Array(Vec::new()));
        // The script's interpreter, from its #! line.
        assert_eq!(v["requires"], serde_json::json!(["file:/usr/bin/sh"]));
        assert_eq!(v["provides"], serde_json::json!([]));
        let size = fs::metadata(dir.path().join("hello-1_2.12-3.noarch.ordin"))
            .unwrap()
            .len();
        assert_eq!(v["size"], size);
        assert!(v["package"].as_str().unwrap().starts_with("blake3:"));
        assert!(v["image"].as_str().unwrap().starts_with("sha256:"));
        assert_eq!(v["facets"]["doc"]["size"], 12);
        assert!(
            v["facets"]["runtime"]["tree"]
                .as_str()
                .unwrap()
                .starts_with("blake3:")
        );
        // Without --version-from git, no commit is known, and without
        // ordin.toml no recipe is read.
        assert_eq!(v["commit"], Value::Null);
        assert_eq!(v["recipe"], Value::Null);
        let keys: Vec<&String> = v.as_object().unwrap().keys().collect();
        assert_eq!(
            keys,
            [
                "arch",
                "commit",
                "facets",
                "file",
                "image",
                "kind",
                "license",
                "name",
                "package",
                "provides",
                "recipe",
                "removes",
                "requires",
                "signatures",
                "size",
                "version",
                "warnings"
            ]
        );
        assert_eq!(v["kind"], "base");
        assert_eq!(v["removes"], 0);
    }

    /// Packs `root` as hello 1:2.12-3 for noarch, to `base.ordin`.
    fn pack_base(d: &Path) {
        let o = ordin(
            d,
            &[
                "pack",
                "root",
                "--name",
                "hello",
                "--version",
                "1:2.12",
                "--release",
                "3",
                "--license",
                "MIT",
                "--license-file",
                "MIT=COPYING",
                "--arch",
                "noarch",
                "-o",
                "base.ordin",
            ],
        );
        assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    }

    /// `ordin pack root --update-of base.ordin`, with `more`.
    fn pack_update(d: &Path, more: &[&str]) -> Output {
        let given = [
            "pack",
            "root",
            "--update-of",
            "base.ordin",
            "--license",
            "MIT",
            "--license-file",
            "MIT=COPYING",
        ];
        ordin(d, &[&given[..], more].concat())
    }

    #[test]
    fn an_update_packs_what_changed_since_its_base() {
        let dir = fixture();
        let d = dir.path();
        let root = d.join("root");
        write(&root, "usr/share/hello/old", b"old\n", 0o644);
        pack_base(d);
        // Changed, added and removed.
        write(
            &root,
            "usr/bin/hello",
            b"#!/bin/sh\necho hello again\n",
            0o755,
        );
        write(&root, "usr/share/hello/new", b"new\n", 0o644);
        fs::remove_file(root.join("usr/share/hello/old")).unwrap();
        let o = pack_update(d, &["--update-level", "2", "--json"]);
        assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
        let v: Value = serde_json::from_str(&stdout(&o)).unwrap();
        assert_eq!(v["kind"], "update");
        assert_eq!(v["name"], "hello");
        assert_eq!(v["version"], "1:2.12-3+u2");
        assert_eq!(v["file"], "hello-1_2.12-3+u2.noarch.ordin");
        assert_eq!(v["removes"], 1);
        // Only what changed: the docs didn't, so there is no doc facet.
        let facets: Vec<&String> = v["facets"].as_object().unwrap().keys().collect();
        assert_eq!(facets, ["runtime"]);
        assert_eq!(v["facets"]["runtime"]["size"], 31);
        let o = ordin(d, &["show", "hello-1_2.12-3+u2.noarch.ordin", "--json"]);
        assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
        let shown: Value = serde_json::from_str(&stdout(&o)).unwrap();
        assert_eq!(
            shown["manifest"]["updates"],
            serde_json::json!({ "removes": { "runtime": ["/usr/share/hello/old"] } })
        );
        assert_eq!(shown["manifest"]["kind"], "update");
        // As text, once more at another level.
        let o = pack_update(d, &["--update-level", "3"]);
        assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
        assert!(
            stdout(&o).contains("\nupdate 3 on hello 1:2.12-3, removing 1 paths\n"),
            "{}",
            stdout(&o)
        );
        // An update that only removes carries an empty tree. It removes any
        // path the base's tree holds, though `file:` couldn't name it.
        fs::remove_file(root.join("usr/share/hello/new")).unwrap();
        fs::remove_file(d.join("base.ordin")).unwrap();
        let gone = "usr/share/hello/My File (old).txt";
        write(&root, gone, b"gone\n", 0o644);
        pack_base(d);
        fs::remove_file(root.join(gone)).unwrap();
        let o = pack_update(d, &["--update-level", "1", "--json", "-o", "only.ordin"]);
        assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
        let v: Value = serde_json::from_str(&stdout(&o)).unwrap();
        assert_eq!(v["removes"], 1);
        assert_eq!(v["facets"]["runtime"]["size"], 0);
        let o = ordin(d, &["show", "only.ordin", "--json"]);
        assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
        let shown: Value = serde_json::from_str(&stdout(&o)).unwrap();
        assert_eq!(
            shown["manifest"]["updates"],
            serde_json::json!({ "removes": { "runtime": [format!("/{gone}")] } })
        );
        let o = ordin(d, &["show", "only.ordin"]);
        assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
        assert!(
            stdout(&o).contains(&format!("runtime: /{gone}")),
            "{}",
            stdout(&o)
        );
    }

    #[test]
    fn an_update_is_refused_unless_it_fits_its_base() {
        let dir = fixture();
        let d = dir.path();
        pack_base(d);
        let refused = |more: &[&str], says: &str| {
            let o = pack_update(d, more);
            assert_eq!(o.status.code(), Some(1), "{more:?}: {}", stdout(&o));
            assert!(stderr(&o).contains(says), "{more:?}: {}", stderr(&o));
        };
        refused(
            &["--update-level", "1"],
            "nothing changed since hello 1:2.12-3, so there is no update to make",
        );
        write(&d.join("root"), "usr/bin/more", b"more\n", 0o755);
        refused(
            &["--update-level", "0"],
            "base.ordin: an update's level is 1 or more, so --update-level 0 is refused",
        );
        refused(
            &["--update-level", "1", "--name", "other"],
            "base.ordin: it is hello 1:2.12-3, but the update is given as other 1:2.12-3",
        );
        refused(
            &["--update-level", "1", "--arch", "x86_64"],
            "the base is for noarch, but the files are for x86_64",
        );
        // A recipe's name and version must be the base's too.
        let recipe = |name: &str, release: &str| {
            fs::write(
                d.join("update.toml"),
                format!(
                    "format = 1\n\n[package]\nname = \"{name}\"\nversion = \"1:2.12\"\nrelease = \"{release}\"\nsummary = \"Says hello\"\n"
                ),
            )
            .unwrap();
        };
        let with_recipe = [
            "--update-level",
            "1",
            "--manifest",
            "update.toml",
            "-o",
            "u.ordin",
        ];
        recipe("hello", "4");
        refused(
            &with_recipe,
            "base.ordin: it is hello 1:2.12-3, but the update is given as hello 1:2.12-4",
        );
        recipe("other", "3");
        refused(
            &with_recipe,
            "base.ordin: it is hello 1:2.12-3, but the update is given as other 1:2.12-3",
        );
        recipe("hello", "3");
        let o = pack_update(d, &with_recipe);
        assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
        fs::write(d.join("not.ordin"), b"not a package").unwrap();
        let o = ordin(
            d,
            &[
                "pack",
                "root",
                "--update-of",
                "not.ordin",
                "--update-level",
                "1",
            ],
        );
        assert_eq!(o.status.code(), Some(1));
        assert!(stderr(&o).contains("not.ordin: "), "{}", stderr(&o));
        // An update isn't a base.
        let o = pack_update(d, &["--update-level", "1", "-o", "u1.ordin"]);
        assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
        let o = ordin(
            d,
            &[
                "pack",
                "root",
                "--update-of",
                "u1.ordin",
                "--update-level",
                "2",
            ],
        );
        assert_eq!(o.status.code(), Some(1));
        assert!(
            stderr(&o).contains(
                "u1.ordin: hello 1:2.12-3+u1 is an update; an update is made on its base, which has no update level"
            ),
            "{}",
            stderr(&o)
        );
        // The command line: a version is the base's, and the two go together.
        for more in [
            &["--update-level", "1", "--version", "3"][..],
            &["--update-level", "1", "--release", "4"],
            &["--update-level", "1", "--version-from", "git"],
            &[],
        ] {
            let o = pack_update(d, more);
            assert_eq!(o.status.code(), Some(2), "{more:?}: {}", stderr(&o));
        }
        let o = ordin(d, &["pack", "root", "--update-level", "1"]);
        assert_eq!(o.status.code(), Some(2), "{}", stderr(&o));
    }

    #[test]
    fn owners_setuid_prefixes_and_out_are_passed_on() {
        let dir = fixture();
        let root = dir.path().join("root");
        write(&root, "opt/hello/bin/helper", b"helper\n", 0o4755);
        let o = ordin(
            dir.path(),
            &[
                "pack",
                "root",
                "--name",
                "hello",
                "--version",
                "2.12",
                "--license",
                "MIT",
                "--license-file",
                "MIT=COPYING",
                "--summary",
                "Prints a greeting",
                "--arch",
                "x86_64",
                "--prefix",
                "opt/hello",
                "--owner",
                "opt/hello/bin/helper=root:wheel",
                "--setuid",
                "/opt/hello/bin/helper",
                "-o",
                "out.ordin",
            ],
        );
        assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
        assert_eq!(stderr(&o), "");
        assert!(dir.path().join("out.ordin").is_file());

        // Undeclared, the setuid file is a warning.
        let o = ordin(
            dir.path(),
            &[
                "pack",
                "root",
                "--name",
                "hello",
                "--version",
                "2.12",
                "--prefix",
                "opt/hello",
                "--arch",
                "x86_64",
                "--summary",
                "s",
                "--license",
                "NONE",
                "-o",
                "out.ordin",
            ],
        );
        assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
        assert_eq!(
            stderr(&o),
            "ordin: warning: /opt/hello/bin/helper: not declared: setuid, so it runs as root, \
             the default (--owner sets another)\n"
        );
    }

    fn fails(dir: &Path, extra: &[&str]) -> (Option<i32>, String) {
        let mut args = vec!["pack", "root", "--name", "hello", "--version", "2.12"];
        args.extend(extra);
        let o = ordin(dir, &args);
        assert_eq!(stdout(&o), "");
        (o.status.code(), stderr(&o))
    }

    #[test]
    fn errors_say_what_to_do() {
        let dir = fixture();
        let cases: &[(&[&str], &str)] = &[
            (
                &["--license", "MIT"],
                "ordin: error: the license MIT has no text; give it with --license-file MIT=PATH, \
                 or in the recipe's [license] files\n",
            ),
            (
                &["--license", "NONE", "--license-file", "MIT=COPYING"],
                "ordin: error: a text was given for MIT, which the license NONE doesn't name; \
                 add MIT to the license, or drop its text\n",
            ),
            (
                &[
                    "--license",
                    "MIT",
                    "--license-file",
                    "MIT=COPYING",
                    "--license-file",
                    "MIT=COPYING",
                ],
                "ordin: error: --license-file names MIT twice\n",
            ),
            (
                &["--license", "MIT", "--license-file", "MIT=root"],
                "ordin: error: root: a license text must be a regular file\n",
            ),
            (
                &["--release", "1+u2"],
                "ordin: error: the version \"2.12\" with release \"1+u2\" doesn't read back as given\n",
            ),
            (
                &["-o", "root/x.ordin"],
                "ordin: error: root/x.ordin: the package can't be written inside the directory it packs (root)\n",
            ),
        ];
        for (extra, message) in cases {
            let (code, err) = fails(dir.path(), extra);
            assert_eq!(code, Some(1), "{extra:?}");
            assert!(err.ends_with(message), "{extra:?}: {err}");
        }
        let (code, err) = fails(dir.path(), &["--license-file", "MIT=missing"]);
        assert_eq!(code, Some(1));
        assert!(err.starts_with("ordin: error: missing: "), "{err}");
        let o = ordin(
            dir.path(),
            &["pack", "root", "--name", "hello", "--version", "2 12"],
        );
        assert_eq!(o.status.code(), Some(1));
        assert_eq!(
            stderr(&o),
            "ordin: error: the version \"2 12\" with release \"1\": \
             the upstream version can't contain ' ' (at byte 1)\n"
        );
    }

    #[test]
    fn each_cause_is_named_once() {
        let dir = fixture();
        // A layout error, from inside the packer.
        write(&dir.path().join("root"), "x", b"x\n", 0o644);
        let (code, err) = fails(dir.path(), &[]);
        assert_eq!(code, Some(1));
        assert_eq!(
            err.lines().last().unwrap(),
            "ordin: error: /x: outside Ordin's layout, which packages usr/, etc/ and var/; \
             if the software was installed with a prefix here, pass it with --prefix to move \
             it under /usr"
        );
        fs::remove_file(dir.path().join("root/x")).unwrap();
        // The system's error, under the path it is about.
        let missing = ["pack", "missing", "--name", "hello", "--version", "2.12"];
        let o = ordin(dir.path(), &missing);
        assert_eq!(o.status.code(), Some(1));
        assert_eq!(
            stderr(&o),
            "ordin: error: missing: No such file or directory (os error 2)\n"
        );
        let o = ordin(dir.path(), &[&missing[..], &["--json"]].concat());
        assert_eq!(o.status.code(), Some(1));
        assert_eq!(
            stdout(&o),
            r#"{"error":"missing: No such file or directory (os error 2)"}"#
        );
        // An output directory that can't be written.
        let ro = dir.path().join("ro");
        fs::create_dir(&ro).unwrap();
        fs::set_permissions(&ro, Permissions::from_mode(0o555)).unwrap();
        let (code, err) = fails(dir.path(), &["--license", "NONE", "-o", "ro/x.ordin"]);
        fs::set_permissions(&ro, Permissions::from_mode(0o755)).unwrap();
        assert_eq!(code, Some(1));
        // The system's error only, without the temporary file's path.
        assert_eq!(
            err.lines().last().unwrap(),
            "ordin: error: ro/x.ordin: Permission denied (os error 13)"
        );
    }

    #[test]
    fn errors_are_safe_for_a_terminal_and_exact_in_json() {
        let dir = fixture();
        // A name that reverses the text after it on a terminal.
        write(&dir.path().join("root"), "x\u{202e}txt", b"x\n", 0o644);
        let rest = ": outside Ordin's layout, which packages usr/, etc/ and var/; \
                    if the software was installed with a prefix here, pass it with --prefix \
                    to move it under /usr";
        let (code, err) = fails(dir.path(), &[]);
        assert_eq!(code, Some(1));
        assert_eq!(
            err.lines().last().unwrap(),
            format!("ordin: error: /x\\u{{202e}}txt{rest}")
        );
        assert!(!err.contains('\u{202e}'), "{err}");
        let o = ordin(
            dir.path(),
            &[
                "pack",
                "root",
                "--name",
                "hello",
                "--version",
                "2.12",
                "--json",
            ],
        );
        assert_eq!(o.status.code(), Some(1));
        assert_eq!(stderr(&o), "");
        let v: Value = serde_json::from_str(&stdout(&o)).unwrap();
        assert_eq!(v["error"], format!("/x\u{202e}txt{rest}"));
    }

    #[test]
    fn license_texts_are_at_most_a_mebibyte() {
        let dir = fixture();
        let limit = 1 << 20;
        fs::write(dir.path().join("big"), vec![b'x'; limit]).unwrap();
        fs::write(dir.path().join("bigger"), vec![b'x'; limit + 1]).unwrap();
        let ok = ordin(
            dir.path(),
            &[
                "pack",
                "root",
                "--name",
                "hello",
                "--version",
                "2.12",
                "--license",
                "MIT",
                "--license-file",
                "MIT=big",
            ],
        );
        assert_eq!(ok.status.code(), Some(0), "{}", stderr(&ok));
        let (code, err) = fails(
            dir.path(),
            &["--license", "MIT", "--license-file", "MIT=bigger"],
        );
        assert_eq!(code, Some(1));
        assert!(
            err.ends_with("ordin: error: bigger: a license text is at most 1048576 bytes\n"),
            "{err}"
        );
    }

    #[test]
    fn json_errors_are_json_too() {
        let dir = fixture();
        let o = ordin(
            dir.path(),
            &[
                "pack",
                "root",
                "--name",
                "hello",
                "--version",
                "2.12",
                "--license",
                "MIT",
                "--json",
            ],
        );
        assert_eq!(o.status.code(), Some(1));
        assert_eq!(stderr(&o), "");
        assert_eq!(
            stdout(&o),
            r#"{"error":"the license MIT has no text; give it with --license-file MIT=PATH, or in the recipe's [license] files"}"#
        );
    }

    #[test]
    fn a_wrong_command_line_exits_with_2() {
        let dir = fixture();
        for args in [
            &["pack", "root", "--name", "Hello", "--version", "2.12"][..],
            &[
                "pack",
                "root",
                "--name",
                "hello",
                "--version",
                "2.12",
                "--arch",
                "riscv64",
            ],
            &[
                "pack",
                "root",
                "--name",
                "hello",
                "--version",
                "2.12",
                "--license-file",
                "MIT",
            ],
            &[
                "pack",
                "root",
                "--name",
                "hello",
                "--version",
                "2.12",
                "--owner",
                "usr",
            ],
            &[
                "pack",
                "root",
                "--name",
                "hello",
                "--version",
                "2.12",
                "--setuid",
                "a//b",
            ],
            &["unknown"],
        ] {
            let o = ordin(dir.path(), args);
            assert_eq!(o.status.code(), Some(2), "{args:?}");
            assert!(
                stderr(&o).starts_with("error: "),
                "{args:?}: {}",
                stderr(&o)
            );
        }
        let o = ordin(dir.path(), &["--version"]);
        assert_eq!(o.status.code(), Some(0));
        assert_eq!(stdout(&o), format!("ordin {}\n", env!("CARGO_PKG_VERSION")));
    }

    /// The fixture packed with a license, as `hello.ordin`.
    fn packed() -> Scratch {
        let dir = fixture();
        let o = ordin(
            dir.path(),
            &[
                "pack",
                "root",
                "--name",
                "hello",
                "--version",
                "2.12",
                "--license",
                "MIT",
                "--license-file",
                "MIT=COPYING",
                "--summary",
                "Prints a greeting",
                "-o",
                "hello.ordin",
            ],
        );
        assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
        dir
    }

    #[test]
    fn show_says_what_a_package_holds() {
        let dir = packed();
        let o = ordin(dir.path(), &["show", "hello.ordin"]);
        assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
        assert_eq!(stderr(&o), "");
        let out = stdout(&o);
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(
            lines[..4],
            [
                "hello 2.12-1 (noarch, base)",
                "Prints a greeting",
                "",
                "license: MIT (texts: MIT)"
            ]
        );
        assert!(lines[4].starts_with("package: blake3:"), "{out}");
        assert!(lines[5].starts_with("image: sha256:"), "{out}");
        assert_eq!(
            lines[6..],
            [
                "signature: not signed",
                "",
                "facets:",
                "  doc      12 B",
                "  runtime  21 B",
                "",
                "requires:",
                "  file:/usr/bin/sh"
            ]
        );
        assert!(!out.contains("entries in"));
    }

    #[test]
    fn show_facets_lists_each_facets_entries() {
        let dir = packed();
        let o = ordin(dir.path(), &["show", "hello.ordin", "--facets"]);
        assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
        let out = stdout(&o);
        assert!(
            out.contains("  doc      12 B, 5 entries\n  runtime  21 B, 3 entries\n"),
            "{out}"
        );
        let listed = out.split_once("\nentries in doc:\n").unwrap().1;
        assert_eq!(
            listed,
            "  drwxr-xr-x root:root    - /usr\n\
             \x20 drwxr-xr-x root:root    - /usr/share\n\
             \x20 drwxr-xr-x root:root    - /usr/share/doc\n\
             \x20 drwxr-xr-x root:root    - /usr/share/doc/hello\n\
             \x20 -rw-r--r-- root:root 12 B /usr/share/doc/hello/README\n\
             \n\
             entries in runtime:\n\
             \x20 drwxr-xr-x root:root    - /usr\n\
             \x20 drwxr-xr-x root:root    - /usr/bin\n\
             \x20 -rwxr-xr-x root:root 21 B /usr/bin/hello\n"
        );
    }

    #[test]
    fn show_json_holds_the_manifest_as_signed() {
        let dir = packed();
        let packed = ordin(
            dir.path(),
            &[
                "pack",
                "root",
                "--name",
                "hello",
                "--version",
                "2.12",
                "--license",
                "MIT",
                "--license-file",
                "MIT=COPYING",
                "--summary",
                "Prints a greeting",
                "-o",
                "again.ordin",
                "--json",
            ],
        );
        let packed: Value = serde_json::from_str(&stdout(&packed)).unwrap();
        let o = ordin(dir.path(), &["show", "hello.ordin", "--json"]);
        assert_eq!(o.status.code(), Some(0), "{}", stdout(&o));
        assert_eq!(stderr(&o), "");
        let text = stdout(&o);
        assert!(!text.ends_with('\n'), "one canonical JSON object");
        let v: Value = serde_json::from_str(&text).unwrap();
        let keys: Vec<&String> = v.as_object().unwrap().keys().collect();
        assert_eq!(keys, ["file", "image", "manifest", "package", "signatures"]);
        assert_eq!(v["file"], "hello.ordin");
        assert_eq!(v["package"], packed["package"]);
        assert_eq!(v["image"], packed["image"]);
        assert_eq!(v["signatures"], Value::Array(Vec::new()));
        assert_eq!(v["manifest"]["name"], "hello");
        assert_eq!(v["manifest"]["summary"], "Prints a greeting");
        assert_eq!(v["manifest"]["facets"]["doc"]["size"], 12);
        let o = ordin(dir.path(), &["show", "hello.ordin", "--json", "--facets"]);
        assert_eq!(o.status.code(), Some(0), "{}", stdout(&o));
        let v: Value = serde_json::from_str(&stdout(&o)).unwrap();
        assert_eq!(v["files"]["doc"].as_array().unwrap().len(), 5);
        assert_eq!(
            v["files"]["runtime"][2],
            serde_json::json!({
                "content": v["files"]["runtime"][2]["content"],
                "fsverity": v["files"]["runtime"][2]["fsverity"],
                "mode": "0755",
                "path": "/usr/bin/hello",
                "size": 21,
                "type": "file"
            })
        );
    }

    #[test]
    fn show_refuses_what_isnt_a_package() {
        let dir = packed();
        let bytes = fs::read(dir.path().join("hello.ordin")).unwrap();
        fs::write(dir.path().join("cut.ordin"), &bytes[..bytes.len() / 2]).unwrap();
        let cases: &[(&str, &str)] = &[
            (
                "missing.ordin",
                "ordin: error: missing.ordin: No such file or directory (os error 2)\n",
            ),
            ("root", "ordin: error: root: not a regular file\n"),
            ("/dev/null", "ordin: error: /dev/null: not a regular file\n"),
            (
                "cut.ordin",
                "ordin: error: cut.ordin: the archive: the file ends inside it\n",
            ),
        ];
        for (file, message) in cases {
            let o = ordin(dir.path(), &["show", file]);
            assert_eq!(o.status.code(), Some(1), "{file}");
            assert_eq!(stdout(&o), "", "{file}");
            assert_eq!(stderr(&o), *message, "{file}");
        }
        let o = ordin(dir.path(), &["show", "root", "--json"]);
        assert_eq!(o.status.code(), Some(1));
        assert_eq!(stderr(&o), "");
        assert_eq!(stdout(&o), r#"{"error":"root: not a regular file"}"#);
        let o = ordin(dir.path(), &["show"]);
        assert_eq!(o.status.code(), Some(2));
    }

    #[test]
    fn show_reads_a_tree_only_when_its_entries_are_listed() {
        let dir = packed();
        let mut bytes = fs::read(dir.path().join("hello.ordin")).unwrap();
        let at = bytes
            .windows(12)
            .position(|w| w == b"hello/README")
            .unwrap();
        assert_eq!(
            bytes.windows(12).filter(|w| *w == b"hello/README").count(),
            1,
            "only the doc tree names it"
        );
        bytes[at + 6] = b'S';
        fs::write(dir.path().join("hello.ordin"), &bytes).unwrap();
        let o = ordin(dir.path(), &["show", "hello.ordin"]);
        assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
        for args in [
            &["show", "hello.ordin", "--facets"][..],
            &["show", "hello.ordin", "--facets", "--json"],
        ] {
            let o = ordin(dir.path(), args);
            assert_eq!(o.status.code(), Some(1), "{args:?}");
            let said = format!("{}{}", stdout(&o), stderr(&o));
            assert!(
                said.contains("hello.ordin: the tree for facet doc: its content isn't what its descriptor records"),
                "{said}"
            );
        }
    }

    // Signing (ORD-140).

    fn mode(path: &Path) -> u32 {
        fs::metadata(path).unwrap().permissions().mode() & 0o7777
    }

    /// A clear key `NAME` made in `dir`.
    fn clear_key(dir: &Path, name: &str) -> String {
        let o = ordin(dir, &["key", "generate", name, "--no-passphrase", "--json"]);
        assert_eq!(o.status.code(), Some(0), "{}", stdout(&o));
        let v: Value = serde_json::from_str(&stdout(&o)).unwrap();
        v["key"].as_str().unwrap().to_owned()
    }

    #[test]
    fn key_generate_writes_a_secret_and_a_public_key() {
        let dir = temp();
        let o = ordin(
            dir.path(),
            &[
                "key",
                "generate",
                "release",
                "--no-passphrase",
                "--comment",
                "release key",
            ],
        );
        assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
        assert_eq!(
            stderr(&o),
            "ordin: warning: release isn't encrypted: anyone who can read it can sign as this key\n"
        );
        let out = stdout(&o);
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(
            lines[..2],
            [
                "wrote release (the secret key, not encrypted)",
                "wrote release.pub (the public key)"
            ]
        );
        let key = lines[2].strip_prefix("key ").unwrap();
        assert!(key.starts_with("ed25519:") && key.len() == 72, "{key}");
        assert_eq!(mode(&dir.path().join("release")), 0o600);
        assert_eq!(mode(&dir.path().join("release.pub")), 0o644);
        let public = fs::read_to_string(dir.path().join("release.pub")).unwrap();
        assert_eq!(public, format!("ordin-ed25519 {} release key\n", &key[8..]));
        // A key is never replaced.
        let o = ordin(
            dir.path(),
            &["key", "generate", "release", "--no-passphrase"],
        );
        assert_eq!(o.status.code(), Some(1));
        assert_eq!(
            stderr(&o),
            "ordin: error: release: already exists; a key is never replaced\n"
        );
        fs::remove_file(dir.path().join("release")).unwrap();
        let o = ordin(
            dir.path(),
            &["key", "generate", "release", "--no-passphrase", "--json"],
        );
        assert_eq!(o.status.code(), Some(1));
        assert_eq!(
            stdout(&o),
            r#"{"error":"release.pub: already exists; a key is never replaced"}"#
        );
        assert!(!dir.path().join("release").exists());
    }

    #[test]
    fn key_generate_encrypts_with_a_passphrase() {
        let dir = temp();
        fs::write(dir.path().join("pass"), "correct horse\n").unwrap();
        let o = ordin(
            dir.path(),
            &[
                "key",
                "generate",
                "k",
                "--passphrase-file",
                "pass",
                "--json",
            ],
        );
        assert_eq!(o.status.code(), Some(0), "{}", stdout(&o));
        assert_eq!(stderr(&o), "");
        let v: Value = serde_json::from_str(&stdout(&o)).unwrap();
        let keys: Vec<&String> = v.as_object().unwrap().keys().collect();
        assert_eq!(keys, ["encrypted", "key", "public", "secret"]);
        assert_eq!(v["encrypted"], true);
        assert_eq!(
            (v["public"].as_str(), v["secret"].as_str()),
            (Some("k.pub"), Some("k"))
        );
        let secret = fs::read_to_string(dir.path().join("k")).unwrap();
        assert!(
            secret.contains(r#""cipher":"xchacha20-poly1305""#),
            "{secret}"
        );
        // Without a terminal, nobody can be asked.
        let o = ordin(dir.path(), &["key", "generate", "j"]);
        assert_eq!(o.status.code(), Some(1));
        assert_eq!(
            stderr(&o),
            "ordin: error: no terminal to ask for the passphrase on; give it with --passphrase-file\n"
        );
        assert!(!dir.path().join("j").exists());
        fs::write(dir.path().join("empty"), "\n").unwrap();
        let o = ordin(
            dir.path(),
            &["key", "generate", "j", "--passphrase-file", "empty"],
        );
        assert_eq!(
            stderr(&o),
            "ordin: error: empty: a passphrase can't be empty\n"
        );
        let o = ordin(dir.path(), &["key", "generate", "j", "--comment", "a\u{7}"]);
        assert_eq!(o.status.code(), Some(1));
        assert!(
            stderr(&o).contains("a comment can't hold control characters"),
            "{}",
            stderr(&o)
        );
        let o = ordin(
            dir.path(),
            &[
                "key",
                "generate",
                "j",
                "--no-passphrase",
                "--passphrase-file",
                "pass",
            ],
        );
        assert_eq!(o.status.code(), Some(2));
        assert!(!dir.path().join("j").exists());
    }

    fn show_json(dir: &Path, file: &str) -> Value {
        let o = ordin(dir, &["show", file, "--json"]);
        assert_eq!(o.status.code(), Some(0), "{}", stdout(&o));
        serde_json::from_str(&stdout(&o)).unwrap()
    }

    #[test]
    fn sign_adds_a_signature_and_never_changes_the_package() {
        let dir = packed();
        let alice = clear_key(dir.path(), "alice");
        let before = show_json(dir.path(), "hello.ordin");
        let o = ordin(dir.path(), &["sign", "hello.ordin", "--key", "alice"]);
        assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
        let out = stdout(&o);
        assert_eq!(
            out,
            format!(
                "signed hello.ordin with {alice}\npackage {}\nsignatures: 1\n",
                before["package"].as_str().unwrap()
            )
        );
        let after = show_json(dir.path(), "hello.ordin");
        assert_eq!(after["package"], before["package"]);
        assert_eq!(after["manifest"], before["manifest"]);
        assert_ne!(after["image"], before["image"]);
        assert_eq!(after["signatures"], serde_json::json!([{ "key": alice }]));
        let o = ordin(dir.path(), &["show", "hello.ordin"]);
        assert!(
            stdout(&o).contains(&format!("\nsigned by {alice}\n")),
            "{}",
            stdout(&o)
        );
        // Signing again with the same key gives the same file.
        let once = fs::read(dir.path().join("hello.ordin")).unwrap();
        let o = ordin(
            dir.path(),
            &["sign", "hello.ordin", "--key", "alice", "--json"],
        );
        assert_eq!(o.status.code(), Some(0), "{}", stdout(&o));
        let v: Value = serde_json::from_str(&stdout(&o)).unwrap();
        let keys: Vec<&String> = v.as_object().unwrap().keys().collect();
        assert_eq!(
            keys,
            [
                "bundles",
                "file",
                "identity",
                "image",
                "key",
                "package",
                "replaced",
                "signatures"
            ]
        );
        assert_eq!(v["replaced"], true);
        // Signed with a key: no sigstore identity.
        assert_eq!(v["identity"], Value::Null);
        assert_eq!(v["bundles"], serde_json::json!([]));
        assert_eq!(v["image"], after["image"]);
        assert_eq!(fs::read(dir.path().join("hello.ordin")).unwrap(), once);
        let o = ordin(dir.path(), &["sign", "hello.ordin", "--key", "alice"]);
        assert!(stdout(&o).contains(", replacing its earlier signature\n"));
        // A second key, written elsewhere: the package itself is left alone.
        let bob = clear_key(dir.path(), "bob");
        let o = ordin(
            dir.path(),
            &["sign", "hello.ordin", "--key", "bob", "-o", "both.ordin"],
        );
        assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
        assert_eq!(fs::read(dir.path().join("hello.ordin")).unwrap(), once);
        let mut expected = vec![alice, bob];
        expected.sort();
        let both: Vec<String> = show_json(dir.path(), "both.ordin")["signatures"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s["key"].as_str().unwrap().to_owned())
            .collect();
        assert_eq!(both, expected);
        assert_eq!(mode(&dir.path().join("both.ordin")), 0o644);
        // An output directory that can't be written: the system's error
        // only, without the temporary file's path.
        let ro = dir.path().join("ro");
        fs::create_dir(&ro).unwrap();
        fs::set_permissions(&ro, Permissions::from_mode(0o555)).unwrap();
        let o = ordin(
            dir.path(),
            &["sign", "hello.ordin", "--key", "bob", "-o", "ro/x.ordin"],
        );
        fs::set_permissions(&ro, Permissions::from_mode(0o755)).unwrap();
        assert_eq!(o.status.code(), Some(1));
        assert_eq!(
            stderr(&o),
            "ordin: error: ro/x.ordin: Permission denied (os error 13)\n"
        );
        assert_eq!(fs::read_dir(&ro).unwrap().count(), 0);
    }

    #[test]
    fn sign_writes_beside_the_file_it_writes() {
        // The temporary file goes in the output's own directory: run from a
        // directory nobody can write to, the signature still gets written.
        let dir = packed();
        clear_key(dir.path(), "k");
        let out = dir.path().join("out");
        fs::create_dir(&out).unwrap();
        let locked = dir.path().join("locked");
        fs::create_dir(&locked).unwrap();
        fs::set_permissions(&locked, Permissions::from_mode(0o555)).unwrap();
        let o = ordin(
            &locked,
            &[
                "sign",
                "../hello.ordin",
                "--key",
                "../k",
                "-o",
                "../out/signed.ordin",
            ],
        );
        fs::set_permissions(&locked, Permissions::from_mode(0o755)).unwrap();
        assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
        let left: Vec<_> = fs::read_dir(&out)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(left, [std::ffi::OsString::from("signed.ordin")]);
    }

    #[test]
    fn signing_while_packing_gives_what_signing_afterwards_gives() {
        let dir = packed();
        clear_key(dir.path(), "k");
        let args = |out: &'static str, sign: bool| {
            let mut a = vec![
                "pack",
                "root",
                "--name",
                "hello",
                "--version",
                "2.12",
                "--license",
                "MIT",
                "--license-file",
                "MIT=COPYING",
                "--summary",
                "Prints a greeting",
                "-o",
                out,
            ];
            if sign {
                a.extend(["--sign-key", "k"]);
            }
            a
        };
        let o = ordin(dir.path(), &args("signed.ordin", true));
        assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
        assert!(
            stdout(&o)
                .lines()
                .last()
                .unwrap()
                .starts_with("signed by ed25519:")
        );
        let o = ordin(dir.path(), &["sign", "hello.ordin", "--key", "k"]);
        assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
        assert_eq!(
            fs::read(dir.path().join("signed.ordin")).unwrap(),
            fs::read(dir.path().join("hello.ordin")).unwrap()
        );
        let mut json = args("again.ordin", true);
        json.push("--json");
        let o = ordin(dir.path(), &json);
        let v: Value = serde_json::from_str(&stdout(&o)).unwrap();
        assert_eq!(v["signatures"].as_array().unwrap().len(), 1);
        let mut wrong = args("x.ordin", false);
        wrong.extend(["--passphrase-file", "pass"]);
        assert_eq!(ordin(dir.path(), &wrong).status.code(), Some(2));
    }

    #[test]
    fn a_key_must_be_its_owners_and_open() {
        let dir = packed();
        fs::write(dir.path().join("pass"), "right\n").unwrap();
        fs::write(dir.path().join("wrong"), "wrong\n").unwrap();
        let o = ordin(
            dir.path(),
            &["key", "generate", "sealed", "--passphrase-file", "pass"],
        );
        assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
        clear_key(dir.path(), "clear");
        let sign = |extra: &[&str]| {
            let mut a = vec!["sign", "hello.ordin"];
            a.extend(extra);
            let o = ordin(dir.path(), &a);
            (o.status.code(), stderr(&o))
        };
        assert_eq!(
            sign(&["--key", "sealed", "--passphrase-file", "pass"]).0,
            Some(0)
        );
        assert_eq!(
            sign(&["--key", "sealed", "--passphrase-file", "wrong"]),
            (Some(1), "ordin: error: sealed: the passphrase is wrong, or the secret key file was changed\n".to_owned())
        );
        assert_eq!(
            sign(&["--key", "sealed"]),
            (Some(1), "ordin: error: no terminal to ask for the passphrase on; give it with --passphrase-file\n".to_owned())
        );
        assert_eq!(
            sign(&["--key", "clear", "--passphrase-file", "pass"]),
            (Some(1), "ordin: error: clear: the secret key isn't encrypted, so it takes no --passphrase-file\n".to_owned())
        );
        fs::set_permissions(dir.path().join("clear"), Permissions::from_mode(0o644)).unwrap();
        assert_eq!(
            sign(&["--key", "clear"]),
            (Some(1), "ordin: error: clear: a secret key file must be readable by its owner only, not mode 0644; run chmod 600 clear\n".to_owned())
        );
        let (code, err) = sign(&["--key", "clear.pub"]);
        assert_eq!(code, Some(1));
        assert!(err.contains("must be readable by its owner only"), "{err}");
        fs::set_permissions(dir.path().join("clear.pub"), Permissions::from_mode(0o600)).unwrap();
        let (code, err) = sign(&["--key", "clear.pub"]);
        assert_eq!(code, Some(1));
        assert!(
            err.starts_with("ordin: error: clear.pub: a secret key file: "),
            "{err}"
        );
        let o = ordin(
            dir.path(),
            &[
                "sign",
                "COPYING",
                "--key",
                "sealed",
                "--passphrase-file",
                "pass",
                "--json",
            ],
        );
        assert_eq!(o.status.code(), Some(1));
        assert!(
            stdout(&o).starts_with(r#"{"error":"COPYING: the archive"#),
            "{}",
            stdout(&o)
        );
        let o = ordin(
            dir.path(),
            &[
                "sign",
                "root",
                "--key",
                "sealed",
                "--passphrase-file",
                "pass",
            ],
        );
        assert_eq!(stderr(&o), "ordin: error: root: not a regular file\n");
        let o = ordin(
            dir.path(),
            &[
                "sign",
                "hello.ordin",
                "--key",
                "sealed",
                "--passphrase-file",
                "root",
            ],
        );
        assert_eq!(
            stderr(&o),
            "ordin: error: root: a passphrase file must be a regular file\n"
        );
    }

    // ordin verify (ORD-133).

    fn verify(dir: &Path, extra: &[&str]) -> (Option<i32>, String, String) {
        let mut args = vec!["verify", "hello.ordin"];
        args.extend(extra);
        let o = ordin(dir, &args);
        (o.status.code(), stdout(&o), stderr(&o))
    }

    /// What `ordin verify` prints about the packed fixture, before the
    /// signature lines.
    fn intact(dir: &Path) -> String {
        let shown = show_json(dir, "hello.ordin");
        format!(
            "hello.ordin is intact\npackage {}\nimage {}\n\
             facets: doc (1 file in 1 chunk, 12 B), runtime (1 file in 1 chunk, 21 B)\n",
            shown["package"].as_str().unwrap(),
            shown["image"].as_str().unwrap()
        )
    }

    #[test]
    fn verify_says_whether_a_key_you_trust_signed_the_package() {
        let dir = packed();
        let d = dir.path();
        let alice = clear_key(d, "alice");
        let bob = clear_key(d, "bob");
        assert_eq!(
            verify(d, &["--trust", "alice.pub"]),
            (
                Some(4),
                format!("{}not signed\n", intact(d)),
                "ordin: error: hello.ordin is intact but not signed\n".to_owned()
            )
        );
        let o = ordin(d, &["sign", "hello.ordin", "--key", "alice"]);
        assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
        let untrusted = format!("{}signed by {alice}, not trusted\n", intact(d));
        assert_eq!(
            verify(d, &[]),
            (
                Some(5),
                untrusted.clone(),
                "ordin: error: hello.ordin is intact, but no signer is trusted; \
                 give the keys you trust with --trust, or the sigstore identity with --identity and --issuer\n"
                    .to_owned()
            )
        );
        assert_eq!(
            verify(d, &["--trust", "bob.pub"]),
            (
                Some(5),
                untrusted,
                "ordin: error: hello.ordin is intact, but no key given with --trust or identity \
                 given with --identity signed it\n"
                    .to_owned()
            )
        );
        assert_eq!(
            verify(d, &["--trust", "bob.pub", "--trust", "alice.pub"]),
            (
                Some(0),
                format!("{}signed by {alice}, trusted\n", intact(d)),
                String::new()
            )
        );
        // Two signers: one trusted is enough, and each is listed by key.
        let o = ordin(d, &["sign", "hello.ordin", "--key", "bob"]);
        assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
        let mut lines = [
            format!("signed by {alice}, not trusted"),
            format!("signed by {bob}, trusted"),
        ];
        lines.sort();
        assert_eq!(
            verify(d, &["--trust", "bob.pub"]),
            (
                Some(0),
                format!("{}{}\n", intact(d), lines.join("\n")),
                String::new()
            )
        );
    }

    #[test]
    fn verify_json_gives_the_result_and_each_signer() {
        let dir = packed();
        let d = dir.path();
        let alice = clear_key(d, "alice");
        clear_key(d, "bob");
        let json = |extra: &[&str]| {
            let (code, out, err) = verify(d, &[extra, &["--json"]].concat());
            assert_eq!(err, "");
            (code, serde_json::from_str::<Value>(&out).unwrap())
        };
        let (code, v) = json(&[]);
        assert_eq!(code, Some(4));
        let shown = show_json(d, "hello.ordin");
        assert_eq!(
            v,
            serde_json::json!({
                "facets": [
                    {"chunks": 1, "facet": "doc", "files": 1, "size": 12},
                    {"chunks": 1, "facet": "runtime", "files": 1, "size": 21},
                ],
                "file": "hello.ordin",
                "image": shown["image"],
                "licenses": 1,
                "package": shown["package"],
                "result": "unsigned",
                "signatures": [],
            })
        );
        ordin(d, &["sign", "hello.ordin", "--key", "alice"]);
        let (code, v) = json(&["--trust", "bob.pub"]);
        assert_eq!(code, Some(5));
        assert_eq!(v["result"], "untrusted");
        assert_eq!(
            v["signatures"],
            serde_json::json!([{"key": alice, "trusted": false}])
        );
        let (code, v) = json(&["--trust", "alice.pub"]);
        assert_eq!(code, Some(0));
        assert_eq!(v["result"], "trusted");
        assert_eq!(
            v["signatures"],
            serde_json::json!([{"key": alice, "trusted": true}])
        );
    }

    #[test]
    fn a_corrupt_package_fails_verify_and_names_the_part() {
        let dir = packed();
        let d = dir.path();
        clear_key(d, "alice");
        ordin(d, &["sign", "hello.ordin", "--key", "alice"]);
        let good = fs::read(d.join("hello.ordin")).unwrap();
        // One changed byte; the library's tests change every byte in turn.
        let mut bad = good.clone();
        let at = good.len() / 2;
        bad[at] ^= 1;
        fs::write(d.join("hello.ordin"), &bad).unwrap();
        let (code, out, err) = verify(d, &["--trust", "alice.pub"]);
        assert_eq!(code, Some(3));
        assert_eq!(out, "");
        assert!(
            err.starts_with("ordin: error: hello.ordin is corrupt: "),
            "{err}"
        );
        assert_eq!(err.lines().count(), 1, "{err}");
        let (code, out, err) = verify(d, &["--json"]);
        assert_eq!(code, Some(3));
        assert_eq!(err, "");
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["result"], "corrupt");
        assert_eq!(
            format!("ordin: error: {}\n", v["error"].as_str().unwrap()),
            stderr(&ordin(d, &["verify", "hello.ordin"]))
        );
        // Cut short: corrupt too, not a read error.
        fs::write(d.join("hello.ordin"), &good[..good.len() - 1]).unwrap();
        let (code, _, err) = verify(d, &[]);
        assert_eq!(code, Some(3));
        assert_eq!(
            err,
            "ordin: error: hello.ordin is corrupt: the archive: the file ends inside it\n"
        );
    }

    #[test]
    fn verify_fails_when_it_cant_check() {
        let dir = packed();
        let d = dir.path();
        clear_key(d, "alice");
        let o = ordin(d, &["verify", "missing.ordin"]);
        assert_eq!(o.status.code(), Some(1));
        assert_eq!(
            stderr(&o),
            "ordin: error: missing.ordin: No such file or directory (os error 2)\n"
        );
        let o = ordin(d, &["verify", "root"]);
        assert_eq!(o.status.code(), Some(1));
        assert_eq!(stderr(&o), "ordin: error: root: not a regular file\n");
        // A --trust file must be a public key file: not the secret key,
        // and not missing.
        let (code, _, err) = verify(d, &["--trust", "alice"]);
        assert_eq!(code, Some(1));
        assert!(
            err.starts_with("ordin: error: alice: a public key file: "),
            "{err}"
        );
        let (code, out, _) = verify(d, &["--trust", "nobody.pub", "--json"]);
        assert_eq!(code, Some(1));
        assert_eq!(
            out,
            r#"{"error":"nobody.pub: No such file or directory (os error 2)"}"#
        );
    }

    // ordin unpack (ORD-134).

    /// A package with a setuid program, a hard link, a symlink and a
    /// read-only directory, packed in `dir` as hello.ordin.
    fn rich() -> Scratch {
        let dir = fixture();
        let root = dir.path().join("root");
        fs::set_permissions(root.join("usr/bin/hello"), Permissions::from_mode(0o4755)).unwrap();
        fs::hard_link(root.join("usr/bin/hello"), root.join("usr/bin/hello2")).unwrap();
        std::os::unix::fs::symlink("hello", root.join("usr/bin/hi")).unwrap();
        write(&root, "usr/lib/ro/data", b"data\n", 0o644);
        fs::set_permissions(root.join("usr/lib/ro"), Permissions::from_mode(0o555)).unwrap();
        let o = ordin(
            dir.path(),
            &[
                "pack",
                "root",
                "--name",
                "hello",
                "--version",
                "2.12",
                "--license",
                "NONE",
                "--summary",
                "s",
                "-o",
                "hello.ordin",
            ],
        );
        assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
        fs::set_permissions(root.join("usr/lib/ro"), Permissions::from_mode(0o755)).unwrap();
        dir
    }

    #[test]
    fn unpack_writes_every_file_with_its_permission_bits() {
        let dir = rich();
        let d = dir.path();
        let o = ordin(d, &["unpack", "hello.ordin", "--to", "out"]);
        assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
        assert_eq!(stderr(&o), "");
        let shown = show_json(d, "hello.ordin");
        assert_eq!(
            stdout(&o),
            format!(
                "unpacked hello.ordin into out\npackage {}\nfacets: doc, runtime\n\
                 7 directories, 3 files (38 B), 1 symlink, 1 hard link\n\
                 not applied, recorded in out.ordin-meta.json: owners, setuid, setgid and \
                 sticky bits, extended attributes and capabilities\n",
                shown["package"].as_str().unwrap()
            )
        );
        let out = d.join("out");
        for path in [
            "usr/bin/hello",
            "usr/share/doc/hello/README",
            "usr/lib/ro/data",
        ] {
            assert_eq!(
                fs::read(out.join(path)).unwrap(),
                fs::read(d.join("root").join(path)).unwrap(),
                "{path}"
            );
        }
        // Only permission bits: the setuid bit is left out.
        assert_eq!(mode(&out.join("usr/bin/hello")), 0o755);
        assert_eq!(mode(&out.join("usr/share/doc/hello/README")), 0o644);
        assert_eq!(mode(&out.join("usr/lib/ro")), 0o555);
        assert_eq!(mode(&out), 0o700);
        use std::os::unix::fs::MetadataExt;
        assert_eq!(
            fs::metadata(out.join("usr/bin/hello2")).unwrap().ino(),
            fs::metadata(out.join("usr/bin/hello")).unwrap().ino()
        );
        assert_eq!(
            fs::read_link(out.join("usr/bin/hi")).unwrap(),
            Path::new("hello")
        );
        // The sidecar has each facet's tree exactly, setuid bit and all.
        let o = ordin(d, &["show", "hello.ordin", "--facets", "--json"]);
        let shown: Value = serde_json::from_str(&stdout(&o)).unwrap();
        let meta: Value =
            serde_json::from_slice(&fs::read(d.join("out.ordin-meta.json")).unwrap()).unwrap();
        assert_eq!(meta["ordin-unpack"], 1);
        assert_eq!(meta["package"], shown["package"]);
        for facet in ["doc", "runtime"] {
            assert_eq!(meta["facets"][facet]["ordin-tree"], 1);
            assert_eq!(meta["facets"][facet]["entries"], shown["files"][facet]);
        }
        assert!(
            meta["facets"]["runtime"]["entries"]
                .as_array()
                .unwrap()
                .iter()
                .any(|e| e["path"] == "/usr/bin/hello" && e["mode"] == "4755"),
            "{meta}"
        );
        assert_eq!(mode(&d.join("out.ordin-meta.json")), 0o644);
    }

    #[test]
    fn unpack_can_take_only_some_facets() {
        let dir = rich();
        let d = dir.path();
        let o = ordin(
            d,
            &[
                "unpack",
                "hello.ordin",
                "--to",
                "docs",
                "--facet",
                "doc",
                "--json",
            ],
        );
        assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
        let v: Value = serde_json::from_str(&stdout(&o)).unwrap();
        let shown = show_json(d, "hello.ordin");
        assert_eq!(
            v,
            serde_json::json!({
                "dirs": 4,
                "facets": ["doc"],
                "file": "hello.ordin",
                "files": 1,
                "hard_links": 0,
                "meta": "docs.ordin-meta.json",
                "package": shown["package"],
                "size": 12,
                "symlinks": 0,
                "to": "docs",
            })
        );
        assert!(d.join("docs/usr/share/doc/hello/README").is_file());
        assert!(!d.join("docs/usr/bin").exists());
        let meta: Value =
            serde_json::from_slice(&fs::read(d.join("docs.ordin-meta.json")).unwrap()).unwrap();
        let facets: Vec<&String> = meta["facets"].as_object().unwrap().keys().collect();
        assert_eq!(facets, ["doc"]);
    }

    #[test]
    fn unpack_never_replaces_anything() {
        let dir = rich();
        let d = dir.path();
        let unpack = |to: &str, extra: &[&str]| {
            let mut args = vec!["unpack", "hello.ordin", "--to", to];
            args.extend(extra);
            let o = ordin(d, &args);
            (o.status.code(), stderr(&o))
        };
        fs::create_dir(d.join("there")).unwrap();
        fs::write(d.join("file"), b"mine").unwrap();
        fs::write(d.join("taken.ordin-meta.json"), b"mine").unwrap();
        for (to, said) in [
            (
                "there",
                "there: already exists; ordin unpack never replaces anything",
            ),
            (
                "file",
                "file: already exists; ordin unpack never replaces anything",
            ),
            (
                "taken",
                "taken.ordin-meta.json: already exists; ordin unpack never replaces anything",
            ),
            (
                ".",
                ".: --to must name a new directory, by a name that isn't '.' or '..'",
            ),
        ] {
            assert_eq!(
                unpack(to, &[]),
                (Some(1), format!("ordin: error: {said}\n")),
                "{to}"
            );
        }
        assert_eq!(fs::read(d.join("file")).unwrap(), b"mine");
        assert_eq!(fs::read(d.join("taken.ordin-meta.json")).unwrap(), b"mine");
        assert!(!d.join("taken").exists());
        assert_eq!(
            unpack("new", &["--facet", "man"]),
            (
                Some(1),
                "ordin: error: hello.ordin: the package has no facet man; it has doc, runtime\n"
                    .to_owned()
            )
        );
        assert!(!d.join("new").exists());
        let o = ordin(d, &["unpack", "missing.ordin", "--to", "new"]);
        assert_eq!(o.status.code(), Some(1));
        assert_eq!(
            stderr(&o),
            "ordin: error: missing.ordin: No such file or directory (os error 2)\n"
        );
        assert!(!d.join("new").exists());
    }

    /// The names in `dir`, sorted.
    fn names(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn a_failed_unpack_leaves_nothing_behind() {
        let dir = rich();
        let d = dir.path();
        // The README's one chunk is stored as it is: change a byte of it,
        // so the package opens and unpacking fails after other files
        // were written.
        let mut bytes = fs::read(d.join("hello.ordin")).unwrap();
        let readme = b"Says hello.\n";
        let at = bytes
            .windows(readme.len())
            .position(|w| w == readme)
            .expect("the fixture stores the README's chunk as it is");
        bytes[at] ^= 1;
        fs::write(d.join("hello.ordin"), &bytes).unwrap();
        let before = names(d);
        let o = ordin(d, &["unpack", "hello.ordin", "--to", "out"]);
        assert_eq!(o.status.code(), Some(1));
        let err = stderr(&o);
        assert!(
            err.starts_with("ordin: error: out/usr/share/doc/hello/README: chunk blake3:")
                && err.contains(" in the chunk pack for facet doc: "),
            "{err}"
        );
        assert_eq!(names(d), before);
    }

    // ordin pack --version-from git (ORD-122).

    /// Runs git in `dir` as nobody in particular, at a fixed date.
    fn git(dir: &Path, args: &[&str]) -> String {
        let o = Command::new("git")
            .current_dir(dir)
            .args([
                "-c",
                "user.name=Test",
                "-c",
                "user.email=test@example.invalid",
                "-c",
                "commit.gpgsign=false",
                "-c",
                "tag.gpgsign=false",
            ])
            .args(args)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_AUTHOR_DATE", "2026-11-14T12:00:00+00:00")
            .env("GIT_COMMITTER_DATE", "2026-11-14T12:00:00+00:00")
            .output()
            .unwrap();
        assert!(o.status.success(), "git {args:?}: {}", stderr(&o));
        String::from_utf8(o.stdout).unwrap().trim().to_owned()
    }

    /// A checkout outside any other repository: a tag, two commits after
    /// it, and an untracked install root.
    fn checkout() -> (TempDir, String) {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        git(d, &["init", "-q"]);
        fs::write(d.join("src"), b"one\n").unwrap();
        git(d, &["add", "src"]);
        git(d, &["commit", "-q", "-m", "one"]);
        git(d, &["tag", "v1.4.2"]);
        for n in ["two\n", "three\n"] {
            fs::write(d.join("src"), n).unwrap();
            git(d, &["commit", "-q", "-am", "more"]);
        }
        write(
            &d.join("root"),
            "usr/bin/hello",
            b"#!/bin/sh\necho hello\n",
            0o755,
        );
        let head = git(d, &["rev-parse", "HEAD"]);
        (dir, head)
    }

    /// `ordin` in `dir`, with git kept from looking above it.
    fn ordin_in(dir: &Path, args: &[&str], env: &[(&str, &str)]) -> Output {
        let mut c = Command::new(env!("CARGO_BIN_EXE_ordin"));
        c.current_dir(dir)
            .args(args)
            .env("GIT_CEILING_DIRECTORIES", dir.parent().unwrap());
        for (k, v) in env {
            c.env(k, v);
        }
        c.output().unwrap()
    }

    const FROM_GIT: [&str; 8] = [
        "pack",
        "root",
        "--name",
        "hello",
        "--version-from",
        "git",
        "--license",
        "NONE",
    ];

    #[test]
    fn a_snapshot_is_versioned_from_its_checkout() {
        let (dir, head) = checkout();
        let d = dir.path();
        let mut args = FROM_GIT.to_vec();
        args.extend(["--summary", "s"]);
        let o = ordin_in(d, &args, &[]);
        assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
        let file = format!("hello-1.4.2^20261114.2.g{}-1.noarch.ordin", &head[..7]);
        let out = stdout(&o);
        assert!(out.starts_with(&format!("wrote {file} (")), "{out}");
        assert!(out.ends_with(&format!("\ncommit {head}\n")), "{out}");
        // The full commit is in the manifest's provenance.
        let v = show_json(d, &file);
        assert_eq!(
            v["manifest"]["version"]["upstream"],
            format!("1.4.2^20261114.2.g{}", &head[..7])
        );
        assert_eq!(v["manifest"]["provenance"]["commit"], head.as_str());
        let o = ordin(d, &["show", &file]);
        assert!(
            stdout(&o).contains(&format!("\ncommit: {head}\n")),
            "{}",
            stdout(&o)
        );
        // With --json, the commit is reported too.
        args.extend(["-o", "again.ordin", "--json", "--release", "2"]);
        let o = ordin_in(d, &args, &[]);
        assert_eq!(o.status.code(), Some(0), "{}", stdout(&o));
        let v: Value = serde_json::from_str(&stdout(&o)).unwrap();
        assert_eq!(v["commit"], head.as_str());
        assert_eq!(v["version"], format!("1.4.2^20261114.2.g{}-2", &head[..7]));
    }

    #[test]
    fn exactly_one_of_version_and_version_from_is_given() {
        let (dir, _) = checkout();
        let d = dir.path();
        let mut both = FROM_GIT.to_vec();
        both.extend(["--version", "1.0"]);
        let o = ordin_in(d, &both, &[]);
        assert_eq!(o.status.code(), Some(2));
        assert!(stderr(&o).contains("cannot be used with"), "{}", stderr(&o));
        let o = ordin_in(d, &["pack", "root", "--name", "hello"], &[]);
        assert_eq!(o.status.code(), Some(2));
        assert_eq!(
            stderr(&o),
            "ordin: error: the package has no version: give --version or --version-from git, \
             or version in the recipe's [package]\n"
        );
        let o = ordin_in(
            d,
            &["pack", "root", "--name", "hello", "--version-from", "svn"],
            &[],
        );
        assert_eq!(o.status.code(), Some(2));
    }

    #[test]
    fn version_from_git_says_why_it_cant() {
        let (dir, head) = checkout();
        let d = dir.path();
        // A changed tracked file.
        fs::write(d.join("src"), b"changed\n").unwrap();
        let o = ordin_in(d, &FROM_GIT, &[]);
        assert_eq!(o.status.code(), Some(1));
        assert_eq!(
            stderr(&o).lines().last().unwrap(),
            format!(
                "ordin: error: making the version from git: tracked files differ from the \
                 commit {head}; commit or stash them, so the version describes what is packed"
            )
        );
        // Not a repository.
        let none = tempfile::tempdir().unwrap();
        write(&none.path().join("root"), "usr/bin/x", b"x\n", 0o755);
        let o = ordin_in(none.path(), &FROM_GIT, &[]);
        assert_eq!(o.status.code(), Some(1));
        let err = stderr(&o);
        assert!(
            err.contains(
                "ordin: error: making the version from git: git rev-parse \
                 --is-shallow-repository failed: fatal: not a git repository"
            ),
            "{err}"
        );
        // No git at all.
        let o = ordin_in(d, &FROM_GIT, &[("PATH", "/nonexistent")]);
        assert_eq!(o.status.code(), Some(1));
        assert_eq!(
            stderr(&o).lines().last().unwrap(),
            "ordin: error: making the version from git: can't run git: No such file or \
             directory (os error 2)"
        );
    }

    // Recipes (ORD-121).

    const RECIPE: &str = r#"format = 1

[package]
name = "hello"
version = "2.12"
release = 2
summary = "Says hello"
description = "Says hello, politely."
license = "MIT"
requires = ["cap:greeter"]

[license]
presentation = "accept"
files = { MIT = "legal/COPYING" }

[[user]]
name = "hello"

[facets.doc]
extra = ["/usr/bin/hello"]
"#;

    /// The fixture with `ordin.toml` beside its root, and the license
    /// text the recipe names.
    fn with_recipe(recipe: &str) -> Scratch {
        let dir = fixture();
        write(dir.path(), "ordin.toml", recipe.as_bytes(), 0o644);
        write(
            dir.path(),
            "legal/COPYING",
            b"MIT License, from the recipe\n",
            0o644,
        );
        dir
    }

    #[test]
    fn a_recipe_in_the_working_directory_is_read() {
        let dir = with_recipe(RECIPE);
        let d = dir.path();
        let o = ordin(d, &["pack", "root"]);
        assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
        // Everything needed was given, so nothing is warned about.
        assert_eq!(stderr(&o), "");
        let file = "hello-2.12-2.noarch.ordin";
        assert!(
            stdout(&o).starts_with(&format!("wrote {file} (")),
            "{}",
            stdout(&o)
        );
        assert!(
            stdout(&o).contains("\nrecipe ordin.toml\n"),
            "{}",
            stdout(&o)
        );
        let m = &show_json(d, file)["manifest"];
        assert_eq!(m["summary"], "Says hello");
        assert_eq!(m["description"], "Says hello, politely.");
        assert_eq!(m["license"]["spdx"], "MIT");
        assert_eq!(m["license"]["presentation"], "accept");
        assert!(
            m["license"]["texts"]["MIT"]
                .as_str()
                .unwrap()
                .starts_with("blake3:")
        );
        assert_eq!(
            m["requires"],
            serde_json::json!(["cap:greeter", "file:/usr/bin/sh"])
        );
        assert_eq!(
            m["declares"]["users"],
            serde_json::json!([{"name": "hello"}])
        );
        // The program moved to doc, beside the README: the runtime facet
        // has nothing left.
        let program = b"#!/bin/sh\necho hello\n".len() + b"Says hello.\n".len();
        assert_eq!(m["facets"]["doc"]["size"], program);
        assert_eq!(m["facets"]["runtime"]["size"], 0);
        // JSON names the recipe too.
        let o = ordin(d, &["pack", "root", "-o", "again.ordin", "--json"]);
        assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
        let v: Value = serde_json::from_str(&stdout(&o)).unwrap();
        assert_eq!(v["recipe"], "ordin.toml");
        assert_eq!(
            v["requires"],
            serde_json::json!(["cap:greeter", "file:/usr/bin/sh"])
        );
    }

    #[test]
    fn flags_win_over_the_recipe() {
        let dir = with_recipe(RECIPE);
        let d = dir.path();
        write(d, "APACHE", b"Apache License\n", 0o644);
        let flags = [
            "--name",
            "hi",
            "--version",
            "3.0",
            "--release",
            "5",
            "--summary",
            "Says hi",
            "--arch",
            "x86_64",
            "--license",
            "MIT OR Apache-2.0",
            "--license-file",
            "Apache-2.0=APACHE",
            "--license-file",
            "MIT=COPYING",
        ];
        let o = ordin(d, &[&["pack", "root"][..], &flags].concat());
        assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
        let m = &show_json(d, "hi-3.0-5.x86_64.ordin")["manifest"];
        assert_eq!(m["summary"], "Says hi");
        assert_eq!(m["license"]["spdx"], "MIT OR Apache-2.0");
        // What the flags don't give still comes from the recipe.
        assert_eq!(m["license"]["presentation"], "accept");
        assert_eq!(m["description"], "Says hello, politely.");
        // --license-file replaced the recipe's MIT text: it is the text
        // the flags alone give, not the recipe's.
        let none = ordin(
            d,
            &[
                &["pack", "root", "--no-manifest", "-o", "flags.ordin"][..],
                &flags,
            ]
            .concat(),
        );
        assert_eq!(none.status.code(), Some(0), "{}", stderr(&none));
        let alone = &show_json(d, "flags.ordin")["manifest"];
        assert_eq!(m["license"]["texts"], alone["license"]["texts"]);
        let o = ordin(d, &["pack", "root", "-o", "recipe.ordin"]);
        assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
        let recipe = &show_json(d, "recipe.ordin")["manifest"];
        assert_ne!(
            recipe["license"]["texts"]["MIT"],
            m["license"]["texts"]["MIT"]
        );
        // --no-manifest read nothing.
        assert!(alone["description"].is_null());
        assert!(alone["declares"].is_null());
        assert!(!stdout(&none).contains("recipe"), "{}", stdout(&none));
    }

    #[test]
    fn the_recipe_can_be_named_and_its_paths_are_beside_it() {
        let dir = fixture();
        let d = dir.path();
        let recipe = RECIPE.replace("legal/COPYING", "COPYING");
        write(d, "pkg/hello.toml", recipe.as_bytes(), 0o644);
        write(d, "pkg/COPYING", b"MIT License, beside the recipe\n", 0o644);
        let o = ordin(d, &["pack", "root", "--manifest", "pkg/hello.toml"]);
        assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
        assert!(
            stdout(&o).contains("\nrecipe pkg/hello.toml\n"),
            "{}",
            stdout(&o)
        );
        // The same text through --license-file gives the same package.
        let o = ordin(
            d,
            &[
                "pack",
                "root",
                "--manifest",
                "pkg/hello.toml",
                "--license-file",
                "MIT=pkg/COPYING",
                "-o",
                "same.ordin",
            ],
        );
        assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
        assert_eq!(
            show_json(d, "same.ordin")["package"],
            show_json(d, "hello-2.12-2.noarch.ordin")["package"]
        );
    }

    #[test]
    fn without_a_name_or_a_version_the_command_line_is_wrong() {
        let dir = fixture();
        let d = dir.path();
        for (args, why) in [
            (
                &["pack", "root", "--version", "2.12"][..],
                "the package has no name: give --name, or name in the recipe's [package]",
            ),
            (
                &["pack", "root", "--name", "hello"],
                "the package has no version: give --version or --version-from git, \
                 or version in the recipe's [package]",
            ),
        ] {
            let o = ordin(d, args);
            assert_eq!(o.status.code(), Some(2), "{args:?}");
            assert_eq!(stderr(&o), format!("ordin: error: {why}\n"));
            let o = ordin(d, &[args, &["--json"]].concat());
            assert_eq!(o.status.code(), Some(2), "{args:?}");
            let v: Value = serde_json::from_str(&stdout(&o)).unwrap();
            assert_eq!(v["error"], why);
        }
        // A recipe without them doesn't help; --no-manifest ignores one
        // that would.
        write(d, "ordin.toml", b"format = 1\n", 0o644);
        assert_eq!(
            ordin(d, &["pack", "root", "--version", "1"]).status.code(),
            Some(2)
        );
        write(
            d,
            "named.toml",
            b"format = 1\n[package]\nname = \"hello\"\nversion = \"1\"\n",
            0o644,
        );
        let o = ordin(
            d,
            &["pack", "root", "--manifest", "named.toml", "--no-manifest"],
        );
        assert_eq!(o.status.code(), Some(2));
        assert!(stderr(&o).contains("cannot be used with"), "{}", stderr(&o));
        fs::rename(d.join("named.toml"), d.join("ordin.toml")).unwrap();
        assert_eq!(ordin(d, &["pack", "root"]).status.code(), Some(0));
        let o = ordin(d, &["pack", "root", "--no-manifest", "-o", "x.ordin"]);
        assert_eq!(o.status.code(), Some(2));
    }

    #[test]
    fn a_recipe_says_where_it_is_wrong() {
        let dir = fixture();
        let d = dir.path();
        let broken = "format = 1\n[package]\nname = \"Hello\"\n";
        write(d, "ordin.toml", broken.as_bytes(), 0o644);
        let o = ordin(d, &["pack", "root", "--version", "1"]);
        assert_eq!(o.status.code(), Some(1));
        let line = stderr(&o);
        assert!(
            line.starts_with("ordin: error: ordin.toml:3:8: expected a package name: "),
            "{line}"
        );
        let o = ordin(d, &["pack", "root", "--version", "1", "--json"]);
        let v: Value = serde_json::from_str(&stdout(&o)).unwrap();
        assert!(
            v["error"].as_str().unwrap().starts_with("ordin.toml:3:8: "),
            "{v}"
        );
        // What a recipe says is made safe for a terminal.
        write(
            d,
            "ordin.toml",
            b"format = 1\n[package]\nname = \"a\\u001b[31m\"\n",
            0o644,
        );
        let line = stderr(&ordin(d, &["pack", "root", "--version", "1"]));
        assert!(line.contains("\\u{1b}"), "{line}");
        assert!(!line.contains('\x1b'), "{line}");
        // Not UTF-8, not a file, not there.
        write(d, "ordin.toml", b"format = 1\n# \xff\n", 0o644);
        assert_eq!(
            stderr(&ordin(d, &["pack", "root", "--version", "1"])),
            "ordin: error: ordin.toml: a recipe is UTF-8 text\n"
        );
        fs::remove_file(d.join("ordin.toml")).unwrap();
        fs::create_dir(d.join("ordin.toml")).unwrap();
        assert_eq!(
            stderr(&ordin(d, &["pack", "root", "--version", "1"])),
            "ordin: error: ordin.toml: a recipe must be a regular file\n"
        );
        assert_eq!(
            stderr(&ordin(d, &["pack", "root", "--manifest", "missing.toml"])),
            "ordin: error: missing.toml: No such file or directory (os error 2)\n"
        );
        // A recipe that can't be looked at at all.
        fs::remove_dir(d.join("ordin.toml")).unwrap();
        std::os::unix::fs::symlink("ordin.toml", d.join("ordin.toml")).unwrap();
        let line = stderr(&ordin(d, &["pack", "root", "--version", "1"]));
        assert!(line.starts_with("ordin: error: ordin.toml: "), "{line}");
    }

    #[test]
    fn license_files_stay_below_the_recipes_directory() {
        let dir = with_recipe(RECIPE);
        let d = dir.path();
        let at = |files: &str| {
            let recipe = RECIPE.replace("files = { MIT = \"legal/COPYING\" }", files);
            fs::write(d.join("ordin.toml"), recipe).unwrap();
            stderr(&ordin(d, &["pack", "root"]))
        };
        std::os::unix::fs::symlink("legal/COPYING", d.join("link")).unwrap();
        assert_eq!(
            at("files = { MIT = \"link\" }"),
            "ordin: error: link: a license text can't be reached through a symlink\n"
        );
        std::os::unix::fs::symlink("legal", d.join("via")).unwrap();
        assert_eq!(
            at("files = { MIT = \"via/COPYING\" }"),
            "ordin: error: via/COPYING: a license text can't be reached through a symlink\n"
        );
        assert_eq!(
            at("files = { MIT = \"legal\" }"),
            "ordin: error: legal: a license text must be a regular file\n"
        );
        rustix::fs::mknodat(
            rustix::fs::CWD,
            d.join("fifo"),
            rustix::fs::FileType::Fifo,
            rustix::fs::Mode::from_raw_mode(0o644),
            0,
        )
        .unwrap();
        assert_eq!(
            at("files = { MIT = \"fifo\" }"),
            "ordin: error: fifo: a license text must be a regular file\n"
        );
        assert_eq!(
            at("files = { MIT = \"legal/missing\" }"),
            "ordin: error: legal/missing: No such file or directory (os error 2)\n"
        );
        assert_eq!(
            at("files = { MIT = \"nowhere/COPYING\" }"),
            "ordin: error: nowhere/COPYING: No such file or directory (os error 2)\n"
        );
        let up = at("files = { MIT = \"../COPYING\" }");
        assert!(
            up.starts_with("ordin: error: ordin.toml:14:17: expected a path relative to the recipe's directory: "),
            "{up}"
        );
        // A recipe named elsewhere: its paths are below its own
        // directory, which must be there.
        let o = ordin(d, &["pack", "root", "--manifest", "legal/COPYING/x.toml"]);
        assert!(
            stderr(&o).starts_with("ordin: error: legal/COPYING/x.toml: "),
            "{}",
            stderr(&o)
        );
    }

    // ordin lint (ORD-151).

    /// The fixture with likely mistakes, packed with a license as
    /// `hello.ordin`.
    fn mistaken() -> Scratch {
        let dir = fixture();
        let root = dir.path().join("root");
        write(&root, "usr/bin/typo", b"#!/usr/bin/pyhton3\n", 0o755);
        write(&root, "usr/share/hello/open", b"x\n", 0o666);
        write(&root, "usr/share/hello/\u{202e}odd", b"x\n", 0o666);
        let o = ordin(
            dir.path(),
            &[
                "pack",
                "root",
                "--name",
                "hello",
                "--version",
                "2.12",
                "--license",
                "MIT",
                "--license-file",
                "MIT=COPYING",
                "--no-manifest",
                "-o",
                "hello.ordin",
            ],
        );
        assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
        dir
    }

    fn lint(dir: &Path, extra: &[&str]) -> (Option<i32>, String, String) {
        let mut args = vec!["lint", "hello.ordin"];
        args.extend_from_slice(extra);
        let o = ordin(dir, &args);
        (o.status.code(), stdout(&o), stderr(&o))
    }

    const INTERPRETER: &str = "warning[interpreter-unknown] /usr/bin/typo: its interpreter \
        /usr/bin/pyhton3 isn't in the package, nor one Ordin knows\n  \
        hint: check its #! line: a misspelt name, or a path from the build machine, is the \
        usual cause\n";

    #[test]
    fn lint_lists_each_warning_and_exits_with_4() {
        let dir = mistaken();
        let (code, out, err) = lint(dir.path(), &[]);
        assert_eq!(code, Some(4), "{err}");
        assert_eq!(err, "");
        assert_eq!(
            out,
            format!(
                "lint hello.ordin\n\
                 warning[world-writable] /usr/share/hello/open: a file anyone can write to \
                 (mode 0666)\n  hint: take away write permission for others\n\
                 warning[world-writable] /usr/share/hello/\\u{{202e}}odd: a file anyone can \
                 write to (mode 0666)\n  hint: take away write permission for others\n\
                 {INTERPRETER}\
                 3 warnings\n"
            )
        );
        // A package with nothing to say exits with 0.
        let dir = packed();
        let (code, out, _) = lint(dir.path(), &[]);
        assert_eq!(code, Some(0));
        assert_eq!(out, "lint hello.ordin\nno warnings\n");
    }

    #[test]
    fn the_recipes_allows_accept_warnings() {
        let dir = mistaken();
        let d = dir.path();
        let allow = "format = 1\n\n[[lint.allow]]\nid = \"world-writable\"\n\
                     reason = \"shared\"\npaths = [\"/usr/share/hello\"]\n";
        write(d, "ordin.toml", allow.as_bytes(), 0o644);
        let accepted = |recipe: &str| {
            format!(
                "allowed[world-writable] /usr/share/hello/open: a file anyone can write to \
                 (mode 0666)\n  reason ({recipe}:3): shared\n\
                 allowed[world-writable] /usr/share/hello/\\u{{202e}}odd: a file anyone can \
                 write to (mode 0666)\n  reason ({recipe}:3): shared\n"
            )
        };
        let (code, out, _) = lint(d, &[]);
        assert_eq!(code, Some(4));
        assert_eq!(
            out,
            format!(
                "lint hello.ordin\nrecipe ordin.toml\n{INTERPRETER}{}1 warning, 2 allowed\n",
                accepted("ordin.toml")
            )
        );
        // Every warning allowed: nothing is left, so it exits with 0.
        let all =
            format!("{allow}\n[[lint.allow]]\nid = \"interpreter-unknown\"\nreason = \"x\"\n");
        write(d, "sub/recipe.toml", all.as_bytes(), 0o644);
        let (code, out, _) = lint(d, &["--manifest", "sub/recipe.toml"]);
        assert_eq!(code, Some(0));
        assert!(
            out.starts_with("lint hello.ordin\nrecipe sub/recipe.toml\nallowed[world-writable]"),
            "{out}"
        );
        assert!(out.contains(&accepted("sub/recipe.toml")), "{out}");
        assert!(out.ends_with("no warnings, 3 allowed\n"), "{out}");
        // --no-manifest reads none.
        let (code, out, _) = lint(d, &["--no-manifest"]);
        assert_eq!(code, Some(4));
        assert!(out.ends_with("\n3 warnings\n"), "{out}");
        assert!(!out.contains("recipe"), "{out}");
    }

    #[test]
    fn lint_json_gives_every_warning_exactly() {
        let dir = mistaken();
        let d = dir.path();
        let allow = "format = 1\n[[lint.allow]]\nid = \"interpreter-unknown\"\nreason = \"x\"\n";
        write(d, "ordin.toml", allow.as_bytes(), 0o644);
        let (code, out, err) = lint(d, &["--json"]);
        assert_eq!(code, Some(4));
        assert_eq!(err, "");
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(
            v,
            serde_json::json!({
                "allowed": [{
                    "hint": "check its #! line: a misspelt name, or a path from the build \
                             machine, is the usual cause",
                    "id": "interpreter-unknown",
                    "line": 2,
                    "message": "its interpreter /usr/bin/pyhton3 isn't in the package, nor \
                                one Ordin knows",
                    "path": "/usr/bin/typo",
                    "reason": "x",
                }],
                "file": "hello.ordin",
                "recipe": "ordin.toml",
                "warnings": [
                    {
                        "hint": "take away write permission for others",
                        "id": "world-writable",
                        "message": "a file anyone can write to (mode 0666)",
                        "path": "/usr/share/hello/open",
                    },
                    {
                        "hint": "take away write permission for others",
                        "id": "world-writable",
                        "message": "a file anyone can write to (mode 0666)",
                        // Exact in JSON, as the package has it.
                        "path": "/usr/share/hello/\u{202e}odd",
                    },
                ],
            })
        );
        // A warning about no path has a null one, and one with no hint a
        // null hint.
        let dir = fixture();
        let o = ordin(
            dir.path(),
            &[
                "pack",
                "root",
                "--name",
                "hello",
                "--version",
                "1",
                "-o",
                "hello.ordin",
            ],
        );
        assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
        let (code, out, _) = lint(dir.path(), &["--json"]);
        assert_eq!(code, Some(4));
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["recipe"], Value::Null);
        assert_eq!(v["allowed"], serde_json::json!([]));
        assert_eq!(v["warnings"][0]["id"], "license-unknown");
        assert_eq!(v["warnings"][0]["path"], Value::Null);
    }

    #[test]
    fn a_corrupt_package_fails_lint_with_3() {
        let dir = packed();
        let d = dir.path();
        let good = fs::read(d.join("hello.ordin")).unwrap();
        fs::write(d.join("hello.ordin"), &good[..good.len() - 1]).unwrap();
        let (code, out, err) = lint(d, &[]);
        assert_eq!(code, Some(3));
        assert_eq!(out, "");
        assert_eq!(
            err,
            "ordin: error: hello.ordin is corrupt: the archive: the file ends inside it\n"
        );
        let (code, out, err) = lint(d, &["--json"]);
        assert_eq!(code, Some(3));
        assert_eq!(err, "");
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["result"], "corrupt");
        assert_eq!(
            v["error"],
            "hello.ordin is corrupt: the archive: the file ends inside it"
        );
    }

    #[test]
    fn lint_fails_when_it_cant_read() {
        let dir = packed();
        let d = dir.path();
        let o = ordin(d, &["lint", "missing.ordin"]);
        assert_eq!(o.status.code(), Some(1));
        assert!(
            stderr(&o).starts_with("ordin: error: missing.ordin: "),
            "{}",
            stderr(&o)
        );
        write(d, "ordin.toml", b"format = 1\n[lint]\nallow = 3\n", 0o644);
        let (code, out, err) = lint(d, &[]);
        assert_eq!(code, Some(1));
        assert_eq!(out, "");
        assert_eq!(
            err,
            "ordin: error: ordin.toml:3:9: expected an array of tables, written \
             [[lint.allow]], found an integer\n"
        );
        let (code, out, _) = lint(d, &["--json"]);
        assert_eq!(code, Some(1));
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(
            v["error"],
            "ordin.toml:3:9: expected an array of tables, written [[lint.allow]], found an \
             integer"
        );
        let o = ordin(
            d,
            &["lint", "hello.ordin", "--manifest", "x", "--no-manifest"],
        );
        assert_eq!(o.status.code(), Some(2));
        assert!(stderr(&o).starts_with("error: "), "{}", stderr(&o));
    }

    /// The CI environment variables `ambient-id` looks for, so a test
    /// finds no token wherever it runs.
    const CI_VARS: &[&str] = &[
        "GITHUB_ACTIONS",
        "ACTIONS_ID_TOKEN_REQUEST_URL",
        "ACTIONS_ID_TOKEN_REQUEST_TOKEN",
        "GITLAB_CI",
        "SIGSTORE_ID_TOKEN",
        "BUILDKITE",
        "CIRCLECI",
    ];

    fn ordin_outside_ci(dir: &Path, args: &[&str]) -> Output {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_ordin"));
        cmd.current_dir(dir).args(args);
        for var in CI_VARS {
            cmd.env_remove(var);
        }
        cmd.output().unwrap()
    }

    /// A JWT whose payload is `claims`; its signature is nothing, since
    /// Ordin never checks one (Fulcio does).
    fn jwt(claims: &str) -> String {
        const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut payload = String::new();
        for chunk in claims.as_bytes().chunks(3) {
            let b = [
                chunk[0],
                *chunk.get(1).unwrap_or(&0),
                *chunk.get(2).unwrap_or(&0),
            ];
            let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
            for i in 0..=chunk.len() {
                payload.push(char::from(ALPHABET[((n >> (18 - 6 * i)) & 63) as usize]));
            }
        }
        format!("eyJhbGciOiJSUzI1NiJ9.{payload}.c2ln")
    }

    fn token_file(dir: &Path, name: &str, claims: &str, mode: u32) {
        let path = dir.join(name);
        fs::write(&path, format!("{}\n", jwt(claims))).unwrap();
        fs::set_permissions(&path, Permissions::from_mode(mode)).unwrap();
    }

    #[test]
    fn keyless_signing_refuses_what_would_publish_a_person_or_leak_a_token() {
        let dir = packed();
        let d = dir.path();
        let before = fs::read(d.join("hello.ordin")).unwrap();
        let ci = r#"{"iss":"https://token.actions.githubusercontent.com","sub":"repo:o/r:ref:refs/heads/main","aud":"sigstore","exp":4102444800,"iat":0"#;
        token_file(d, "open", &format!("{ci}}}"), 0o644);
        token_file(
            d,
            "person",
            &format!(r#"{ci},"email":"someone@example.org"}}"#),
            0o600,
        );
        token_file(
            d,
            "expired",
            &format!("{}}}", ci.replace("4102444800", "1")),
            0o600,
        );
        // A long token is read whole; one past 16 KiB is refused unread.
        let padding = "x".repeat(4000);
        token_file(
            d,
            "long",
            &format!(r#"{},"pad":"{padding}"}}"#, ci.replace("4102444800", "1")),
            0o600,
        );
        fs::write(d.join("huge"), "x".repeat(16 * 1024 + 1)).unwrap();
        fs::set_permissions(d.join("huge"), Permissions::from_mode(0o600)).unwrap();
        fs::write(d.join("junk"), "not a token\n").unwrap();
        fs::set_permissions(d.join("junk"), Permissions::from_mode(0o600)).unwrap();
        let sign = |args: &[&str]| {
            let mut all = vec!["sign", "hello.ordin"];
            all.extend_from_slice(args);
            ordin_outside_ci(d, &all)
        };
        let cases: [(&[&str], &str); 7] = [
            (
                &["--sigstore", "--identity-token-file", "long"],
                "ordin: error: the identity token for repo:o/r:ref:refs/heads/main has expired\n",
            ),
            (
                &["--sigstore", "--identity-token-file", "huge"],
                "ordin: error: huge: an identity token file is at most 16384 bytes\n",
            ),
            (
                &["--sigstore", "--identity-token-file", "open"],
                "ordin: error: open: an identity token file must be readable by its owner only, not mode 0644; run chmod 600 open\n",
            ),
            (
                &["--sigstore", "--identity-token-file", "person"],
                "ordin: error: the identity token names the email address someone@example.org, which Rekor would publish permanently; sign from CI, or allow it explicitly\n",
            ),
            (
                &[
                    "--sigstore",
                    "--identity-token-file",
                    "expired",
                    "--publish-email",
                ],
                "ordin: error: the identity token for repo:o/r:ref:refs/heads/main has expired\n",
            ),
            (
                &["--sigstore", "--identity-token-file", "junk"],
                "ordin: error: the identity token: Token error: invalid JWT format\n",
            ),
            (
                &["--sigstore"],
                "ordin: error: no CI identity token was found; in GitHub Actions, give the job `permissions: id-token: write`, or pass a token\n",
            ),
        ];
        for (args, expected) in cases {
            let o = sign(args);
            assert_eq!(
                (o.status.code(), stderr(&o).as_str()),
                (Some(1), expected),
                "{args:?}"
            );
            assert!(stdout(&o).is_empty());
        }
        // As JSON, the error alone.
        let o = sign(&["--sigstore", "--identity-token-file", "person", "--json"]);
        assert_eq!(o.status.code(), Some(1));
        let v: Value = serde_json::from_str(&stdout(&o)).unwrap();
        assert!(v["error"].as_str().unwrap().contains("someone@example.org"));
        // A key and --sigstore are one or the other; the sigstore options
        // need --sigstore; signing needs one of them.
        let alice = clear_key(d, "alice");
        assert!(!alice.is_empty());
        for args in [
            &["--key", "alice", "--sigstore"][..],
            &["--identity-token-file", "person", "--key", "alice"],
            &["--publish-email", "--key", "alice"],
            &["--sigstore", "--passphrase-file", "person"],
            &[],
        ] {
            let o = sign(args);
            assert_eq!(o.status.code(), Some(2), "{args:?}: {}", stderr(&o));
        }
        // Nothing was written.
        assert_eq!(fs::read(d.join("hello.ordin")).unwrap(), before);
    }

    #[test]
    fn verify_takes_an_identity_with_its_issuer_and_a_trusted_root() {
        let dir = packed();
        let d = dir.path();
        for args in [&["--identity", "i"][..], &["--issuer", "https://u"]] {
            let mut all = vec!["verify", "hello.ordin"];
            all.extend_from_slice(args);
            let o = ordin(d, &all);
            assert_eq!(o.status.code(), Some(2), "{args:?}");
        }
        fs::write(d.join("root.json"), "{}").unwrap();
        let o = ordin(d, &["verify", "hello.ordin", "--trusted-root", "root.json"]);
        assert_eq!(o.status.code(), Some(1));
        assert!(
            stderr(&o).starts_with("ordin: error: root.json: a sigstore trusted root: "),
            "{}",
            stderr(&o)
        );
        // An unsigned package with an identity asked for is still unsigned.
        let o = ordin(
            d,
            &[
                "verify",
                "hello.ordin",
                "--identity",
                "https://github.com/o/r/.github/workflows/ci.yml@refs/heads/main",
                "--issuer",
                "https://token.actions.githubusercontent.com",
            ],
        );
        assert_eq!(o.status.code(), Some(4), "{}", stderr(&o));
    }

    /// A package this repository's CI `sigstore` job signed keylessly.
    const KEYLESS: &[u8] = include_bytes!("../../ordin-archive/tests/data/keyless.ordin");
    const IDENTITY: &str =
        "https://github.com/yoxela/ordin/.github/workflows/ci.yml@refs/pull/45/merge";
    const ISSUER: &str = "https://token.actions.githubusercontent.com";

    fn keyless() -> Scratch {
        let dir = temp();
        fs::write(dir.path().join("keyless.ordin"), KEYLESS).unwrap();
        dir
    }

    #[test]
    fn a_keyless_signature_is_trusted_from_its_pinned_identity_only() {
        let dir = keyless();
        let d = dir.path();
        let verify = |args: &[&str]| {
            let mut all = vec!["verify", "keyless.ordin"];
            all.extend_from_slice(args);
            ordin(d, &all)
        };
        let o = verify(&["--identity", IDENTITY, "--issuer", ISSUER]);
        assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
        assert!(
            stdout(&o).ends_with(&format!(
                "signed by sigstore identity {IDENTITY} (issuer {ISSUER}), trusted\n"
            )),
            "{}",
            stdout(&o)
        );
        let o = verify(&["--identity", IDENTITY, "--issuer", ISSUER, "--json"]);
        let v: Value = serde_json::from_str(&stdout(&o)).unwrap();
        assert_eq!(v["result"], "trusted");
        assert_eq!(
            v["signatures"],
            serde_json::json!([{"error": null, "identity": IDENTITY, "issuer": ISSUER, "trusted": true}])
        );
        // Not pinned, or another identity or issuer: it verifies, but isn't
        // trusted.
        for args in [
            &[][..],
            &["--identity", &format!("{IDENTITY}x"), "--issuer", ISSUER],
            &[
                "--identity",
                IDENTITY,
                "--issuer",
                "https://accounts.google.com",
            ],
        ] {
            let o = verify(args);
            assert_eq!(o.status.code(), Some(5), "{args:?}");
            assert!(
                stdout(&o).ends_with(&format!(
                    "signed by sigstore identity {IDENTITY} (issuer {ISSUER}), not trusted\n"
                )),
                "{}",
                stdout(&o)
            );
        }
        // Against another trusted root, it doesn't verify at all.
        fs::write(
            d.join("staging.json"),
            sigstore_verify::trust_root::SIGSTORE_STAGING_TRUSTED_ROOT,
        )
        .unwrap();
        let o = verify(&[
            "--identity",
            IDENTITY,
            "--issuer",
            ISSUER,
            "--trusted-root",
            "staging.json",
            "--json",
        ]);
        assert_eq!(o.status.code(), Some(5));
        let v: Value = serde_json::from_str(&stdout(&o)).unwrap();
        assert_eq!(v["signatures"][0]["trusted"], false);
        assert!(
            v["signatures"][0]["error"]
                .as_str()
                .is_some_and(|e| !e.is_empty())
        );
        let o = verify(&["--trusted-root", "staging.json"]);
        assert!(
            stdout(&o).contains(&format!(
                "signed by sigstore identity {IDENTITY} (issuer {ISSUER}), not trusted: it doesn't verify: "
            )),
            "{}",
            stdout(&o)
        );
    }

    #[test]
    fn show_lists_keyless_signers_and_a_key_signature_keeps_them() {
        let dir = keyless();
        let d = dir.path();
        let o = ordin(d, &["show", "keyless.ordin"]);
        assert!(
            stdout(&o).contains(&format!(
                "\nsigned by sigstore identity {IDENTITY} (issuer {ISSUER}), not yet verified; ordin verify checks it\n"
            )),
            "{}",
            stdout(&o)
        );
        assert!(!stdout(&o).contains("not signed"));
        let v = show_json(d, "keyless.ordin");
        assert_eq!(
            v["signatures"],
            serde_json::json!([{"identity": IDENTITY, "issuer": ISSUER}])
        );
        // Signing with a key keeps the keyless signature.
        let alice = clear_key(d, "alice");
        let o = ordin(d, &["sign", "keyless.ordin", "--key", "alice", "--json"]);
        assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
        let signed: Value = serde_json::from_str(&stdout(&o)).unwrap();
        assert_eq!(
            signed["bundles"],
            serde_json::json!([{"identity": IDENTITY, "issuer": ISSUER}])
        );
        assert_eq!(signed["identity"], Value::Null);
        let o = ordin(d, &["sign", "keyless.ordin", "--key", "alice"]);
        assert!(stdout(&o).ends_with("signatures: 2\n"), "{}", stdout(&o));
        let v = show_json(d, "keyless.ordin");
        assert_eq!(
            v["signatures"],
            serde_json::json!([{"key": alice}, {"identity": IDENTITY, "issuer": ISSUER}])
        );
        let o = ordin(
            d,
            &[
                "verify",
                "keyless.ordin",
                "--trust",
                "alice.pub",
                "--identity",
                IDENTITY,
                "--issuer",
                ISSUER,
                "--json",
            ],
        );
        let v: Value = serde_json::from_str(&stdout(&o)).unwrap();
        assert_eq!(v["result"], "trusted");
        assert_eq!(
            v["signatures"][0],
            serde_json::json!({"key": alice, "trusted": true})
        );
        assert_eq!(v["signatures"][1]["trusted"], true);
    }
}
