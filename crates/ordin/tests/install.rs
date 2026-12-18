// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! `ordin install --root` (ORD-230), with packages made and signed with
//! `ordin pack` and `ordin sign`.

#[cfg(test)]
mod install {
    use std::fs;
    use std::path::Path;
    use std::process::{Command, Output};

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

    /// Packs and signs `pkgs/NAME.ordin`, requiring `requires`, with alice's
    /// key.
    fn pack(dir: &Path, name: &str, requires: &str) {
        let root = dir.join("trees").join(name);
        fs::create_dir_all(root.join("usr/share").join(name)).unwrap();
        fs::write(
            root.join("usr/share").join(name).join("README"),
            format!("{name}, a package for tests, long enough to be kept as a file object, not inline in the image\n"),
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

    /// `app` requires `lib`; both signed by alice; and a file that isn't a
    /// package.
    fn fixture() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        fs::create_dir(d.join("pkgs")).unwrap();
        ok(&ordin(d, &["key", "generate", "alice", "--no-passphrase"]));
        pack(d, "app", "\"lib\"");
        pack(d, "lib", "");
        fs::write(d.join("pkgs/junk.ordin"), b"junk").unwrap();
        fs::create_dir(d.join("root")).unwrap();
        dir
    }

    /// `ordin install` into `root` with alice's key, without requiring
    /// fs-verity, and `more`.
    fn install(d: &Path, request: &str, more: &[&str]) -> Output {
        let mut args = vec![
            "install",
            request,
            "--root",
            "root",
            "--from",
            "pkgs",
            "--trust",
            "alice.pub",
            "--arch",
            "x86_64",
            "--verity",
            "where-supported",
        ];
        args.extend(more);
        ordin(d, &args)
    }

    fn not_root() -> bool {
        !rustix::process::geteuid().is_root()
    }

    #[test]
    fn install_prints_the_generation_and_writes_the_root() {
        let dir = fixture();
        let d = dir.path();
        let o = install(d, "app", &[]);
        ok(&o);
        let text = stdout(&o);
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines[0], "from pkgs: 2 packages offered, 1 file skipped");
        assert_eq!(lines[1], "installed generation 1 into root (2 packages):");
        assert!(
            lines[2].starts_with(
                "  app 1.0-1 (noarch) [runtime]: 1 file object written, 0 there already"
            ),
            "{text}"
        );
        assert!(
            lines[3].starts_with("  lib 1.0-1 (noarch) [runtime]: "),
            "{text}"
        );
        assert!(lines[4].starts_with("/usr image: "), "{text}");
        assert_eq!(lines[5], "/etc: 0 paths");
        if not_root() {
            assert_eq!(
                lines[6],
                "owners: left to this user (run as root to set them, as a root to boot needs)"
            );
        }
        assert_eq!(lines[7], "fs-verity: where supported");
        assert!(lines[8].starts_with("generation record: "), "{text}");
        assert_eq!(lines[9], "refs: current, committed");
        assert_eq!(lines[10], "skipped:");
        assert!(lines[11].starts_with("  junk.ordin: "), "{text}");
        assert_eq!(lines.len(), 12, "{text}");
        assert!(d.join("root/var/lib/ordin/refs/current").is_file());
        assert!(
            d.join("root/var/lib/ordin/generations/1/usr.erofs")
                .is_file()
        );
        assert!(d.join("root/etc").is_dir());
        // The store passes its own check.
        let o = ordin(d, &["verify", "--store", "--root", "root", "--json"]);
        ok(&o);
        assert_eq!(json(&o)["generations"], serde_json::json!([1]));
        // A second install is refused, and exits 1.
        let o = install(d, "app", &[]);
        assert_eq!(o.status.code(), Some(1));
        assert!(stderr(&o).starts_with("ordin: error: "), "{}", stderr(&o));
    }

    #[test]
    fn install_json_holds_the_generation_and_its_lock() {
        let dir = fixture();
        let d = dir.path();
        let o = install(d, "app", &["--json"]);
        ok(&o);
        let v = json(&o);
        let resolved = ordin(
            d,
            &[
                "resolve",
                "app",
                "--from",
                "pkgs",
                "--trust",
                "alice.pub",
                "--arch",
                "x86_64",
                "--json",
            ],
        );
        ok(&resolved);
        assert_eq!(v["lock"], json(&resolved)["lock"]);
        assert_eq!(v["generation"], 1);
        assert_eq!(v["etc"], 0);
        assert_eq!(v["verity"], "where-supported");
        assert_eq!(v["refs"], serde_json::json!(["committed", "current"]));
        assert_eq!(v["root"], "root");
        if not_root() {
            assert_eq!(v["owners"], "left");
        }
        let current = fs::read_to_string(d.join("root/var/lib/ordin/refs/current")).unwrap();
        let r: Value = serde_json::from_str(&current).unwrap();
        assert_eq!(r["digest"], v["record"]);
        assert!(v["image"].as_str().unwrap().starts_with("sha256:"), "{v}");
        let imported = v["imported"].as_array().unwrap();
        assert_eq!(imported.len(), 2);
        for (p, locked) in imported
            .iter()
            .zip(v["lock"]["packages"].as_array().unwrap())
        {
            assert_eq!(p["manifest"], locked["manifest"]);
            assert_eq!(p["written"], 1);
            assert_eq!(p["present"], 0);
            assert!(p["trusted_by"].as_str().unwrap().starts_with("key "), "{p}");
            assert!(p["bytes"].as_u64().unwrap() > 0);
            assert!(p["verity"].is_boolean());
        }
        assert_eq!(v["skipped"][0]["file"], "junk.ordin");
        assert_eq!(v["updates"], serde_json::json!([]));
        assert_eq!(v.as_object().unwrap().len(), 12, "{v}");
    }

    #[test]
    fn an_update_is_reported_and_its_base_installed() {
        let dir = fixture();
        let d = dir.path();
        let root = d.join("trees/lib-u1");
        fs::create_dir_all(root.join("usr/share/lib")).unwrap();
        fs::write(root.join("usr/share/lib/README"), "lib, fixed\n").unwrap();
        ok(&ordin(
            d,
            &[
                "pack",
                root.to_str().unwrap(),
                "--update-of",
                "pkgs/lib.ordin",
                "--update-level",
                "1",
                "-o",
                "pkgs/lib-u1.ordin",
            ],
        ));
        ok(&ordin(d, &["sign", "pkgs/lib-u1.ordin", "--key", "alice"]));
        let o = ordin(d, &["show", "pkgs/lib-u1.ordin", "--json"]);
        ok(&o);
        let update = json(&o)["package"].as_str().unwrap().to_owned();
        let o = install(d, "app", &["--json"]);
        ok(&o);
        let v = json(&o);
        assert_eq!(
            v["updates"],
            serde_json::json!([{"from_updates_repository": false, "name": "lib", "package": update, "version": "1.0-1+u1"}])
        );
        // The lock holds lib's base, not its update.
        let locked: Vec<&str> = v["lock"]["packages"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| p["version"].as_str().unwrap())
            .collect();
        assert_eq!(locked, ["1.0-1", "1.0-1"]);
        // In text, after what was installed.
        fs::remove_dir_all(d.join("root")).unwrap();
        fs::create_dir(d.join("root")).unwrap();
        let o = install(d, "app", &[]);
        ok(&o);
        let text = stdout(&o);
        assert!(
            text.contains(&format!(
                "refs: current, committed\nupdates not applied yet:\n  lib 1.0-1+u1 {update}\nskipped:\n"
            )),
            "{text}"
        );
    }

    #[test]
    fn a_request_that_cant_be_met_exits_with_6_and_writes_nothing() {
        let dir = fixture();
        let d = dir.path();
        let o = install(d, "missing", &[]);
        assert_eq!(o.status.code(), Some(6), "{}", stderr(&o));
        assert!(stdout(&o).starts_with("from pkgs: 2 packages offered"));
        assert!(
            stderr(&o).starts_with("ordin: error: the request can't be met:\n"),
            "{}",
            stderr(&o)
        );
        let o = install(d, "missing", &["--json"]);
        assert_eq!(o.status.code(), Some(6));
        let v = json(&o);
        assert!(v["unsolvable"].as_str().unwrap().contains("missing"), "{v}");
        assert_eq!(v.as_object().unwrap().len(), 2);
        assert!(stderr(&o).is_empty());
        assert_eq!(fs::read_dir(d.join("root")).unwrap().count(), 0);
    }

    #[test]
    fn fs_verity_is_required_unless_said_otherwise() {
        let dir = fixture();
        let d = dir.path();
        let o = ordin(
            d,
            &[
                "install",
                "app",
                "--root",
                "root",
                "--from",
                "pkgs",
                "--trust",
                "alice.pub",
                "--arch",
                "x86_64",
                "--json",
            ],
        );
        let v = json(&o);
        if o.status.code() == Some(0) {
            // On a file system with fs-verity.
            assert_eq!(v["verity"], "require");
        } else {
            assert_eq!(o.status.code(), Some(1));
            assert!(v["error"].as_str().unwrap().contains("fs-verity"), "{v}");
            assert_eq!(fs::read_dir(d.join("root")).unwrap().count(), 0);
        }
    }

    #[test]
    fn a_wrong_command_line_exits_with_2() {
        let dir = fixture();
        let d = dir.path();
        for args in [
            &["install", "app", "--from", "pkgs", "--trust", "alice.pub"][..],
            &["install", "app", "--root", "root", "--from", "pkgs"],
            &["install", "--root", "root", "--from", "pkgs", "--unchecked"],
            &[
                "install",
                "app",
                "--root",
                "root",
                "--from",
                "pkgs",
                "--unchecked",
                "--verity",
                "maybe",
            ],
        ] {
            let o = ordin(d, args);
            assert_eq!(o.status.code(), Some(2), "{args:?}: {}", stderr(&o));
        }
    }
}
