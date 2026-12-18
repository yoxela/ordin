// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! `ordin resolve` (ORD-212), against packages made and signed with
//! `ordin pack` and `ordin sign`.

#[cfg(test)]
mod resolve {
    use std::fs;
    use std::path::Path;
    use std::process::{Command, Output};

    use serde_json::{Value, json};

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

    /// Packs `pkgs/FILE.ordin`: package `name` at `version`, for `arch`,
    /// requiring `requires`.
    fn pack(dir: &Path, file: &str, name: &str, version: &str, arch: &str, requires: &[&str]) {
        let requires: Vec<String> = requires.iter().map(|r| format!("\"{r}\"")).collect();
        pack_with(
            dir,
            file,
            name,
            version,
            arch,
            &format!("requires = [{}]\n", requires.join(", ")),
        );
    }

    /// Packs `pkgs/FILE.ordin` with `more` added to the recipe's
    /// `[package]` table.
    fn pack_with(dir: &Path, file: &str, name: &str, version: &str, arch: &str, more: &str) {
        let root = dir.join("root").join(file);
        fs::create_dir_all(root.join("usr/share").join(name)).unwrap();
        fs::write(
            root.join("usr/share").join(name).join("README"),
            format!("{name} {version}\n"),
        )
        .unwrap();
        let recipe = dir.join(format!("{file}.toml"));
        fs::write(
            &recipe,
            format!(
                "format = 1\n\n[package]\nname = \"{name}\"\nversion = \"{version}\"\narch = \"{arch}\"\nsummary = \"A test package\"\nlicense = \"NONE\"\n{more}"
            ),
        )
        .unwrap();
        let out = format!("pkgs/{file}.ordin");
        let o = ordin(
            dir,
            &[
                "pack",
                root.to_str().unwrap(),
                "--manifest",
                recipe.to_str().unwrap(),
                "-o",
                &out,
            ],
        );
        ok(&o);
    }

    fn key(dir: &Path, name: &str) -> String {
        let o = ordin(dir, &["key", "generate", name, "--no-passphrase", "--json"]);
        ok(&o);
        let v: Value = serde_json::from_str(&stdout(&o)).unwrap();
        v["key"].as_str().unwrap().to_owned()
    }

    fn sign(dir: &Path, file: &str, key: &str) {
        ok(&ordin(
            dir,
            &["sign", &format!("pkgs/{file}.ordin"), "--key", key],
        ));
    }

    /// A directory of packages: `app` requires `lib >= 1`; `lib` 1.0 and
    /// 2.0, all signed by alice; `tool` signed by bob; `loose` unsigned;
    /// and a file that isn't a package.
    fn fixture() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        fs::create_dir(d.join("pkgs")).unwrap();
        key(d, "alice");
        fs::write(d.join("bob.key"), key(d, "bob")).unwrap();
        pack(d, "app", "app", "1.0", "noarch", &["lib >= 1"]);
        pack(d, "lib-1", "lib", "1.0", "noarch", &[]);
        pack(d, "lib-2", "lib", "2.0", "noarch", &[]);
        pack(d, "tool", "tool", "1.0", "noarch", &[]);
        pack(d, "loose", "loose", "1.0", "noarch", &[]);
        for file in ["app", "lib-1", "lib-2"] {
            sign(d, file, "alice");
        }
        sign(d, "tool", "bob");
        fs::write(d.join("pkgs/junk.ordin"), b"junk").unwrap();
        dir
    }

    fn package_id(dir: &Path, file: &str) -> String {
        let o = ordin(dir, &["show", &format!("pkgs/{file}.ordin"), "--json"]);
        ok(&o);
        let v: Value = serde_json::from_str(&stdout(&o)).unwrap();
        v["package"].as_str().unwrap().to_owned()
    }

    #[test]
    fn resolve_prints_the_lock_and_what_was_skipped() {
        let dir = fixture();
        let d = dir.path();
        let app = package_id(d, "app");
        let lib = package_id(d, "lib-2");
        let o = ordin(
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
            ],
        );
        ok(&o);
        let bob = fs::read_to_string(d.join("bob.key")).unwrap();
        assert_eq!(
            stdout(&o),
            format!(
                "from pkgs: 3 packages offered, 3 files skipped
resolved 2 packages for x86_64:
  app 1.0-1 (noarch) {app} [runtime]
  lib 2.0-1 (noarch) {lib} [runtime]
skipped:
  junk.ordin: {JUNK}
  loose.ordin: the package isn't signed
  tool.ordin: the package isn't signed by anyone trusted: key {bob} isn't trusted
"
            )
        );
    }

    /// Why `junk.ordin` is skipped.
    const JUNK: &str = "it can't be read as a package: the archive: the file ends inside it";

    #[test]
    fn resolve_json_holds_the_lock_as_written() {
        let dir = fixture();
        let d = dir.path();
        let o = ordin(
            d,
            &[
                "resolve",
                "app",
                "--from",
                "pkgs",
                "--trust",
                "alice.pub",
                "--arch",
                "aarch64",
                "--json",
            ],
        );
        ok(&o);
        let v: Value = serde_json::from_str(&stdout(&o)).unwrap();
        let lock = &v["lock"];
        assert_eq!(lock["arch"], "aarch64");
        assert_eq!(lock["request"], json!(["app"]));
        let names: Vec<(&str, &str)> = lock["packages"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| (p["name"].as_str().unwrap(), p["manifest"].as_str().unwrap()))
            .collect();
        assert_eq!(
            names,
            [
                ("app", package_id(d, "app").as_str()),
                ("lib", package_id(d, "lib-2").as_str())
            ]
        );
        let skipped: Vec<&str> = v["skipped"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s["file"].as_str().unwrap())
            .collect();
        assert_eq!(skipped, ["junk.ordin", "loose.ordin", "tool.ordin"]);
        assert_eq!(v["skipped"][1]["why"], "the package isn't signed");
        assert_eq!(v["updates"], json!([]));
        assert_eq!(v.as_object().unwrap().len(), 3);
    }

    /// Packs `pkgs/FILE.ordin`, update `level` on `pkgs/BASE.ordin`, whose
    /// one file now says `says`, and signs it as alice.
    fn pack_update(dir: &Path, file: &str, base: &str, level: u32, says: &str) {
        let root = dir.join("root").join(file);
        let name = if base.starts_with("lib") { "lib" } else { base };
        fs::create_dir_all(root.join("usr/share").join(name)).unwrap();
        fs::write(root.join("usr/share").join(name).join("README"), says).unwrap();
        ok(&ordin(
            dir,
            &[
                "pack",
                root.to_str().unwrap(),
                "--update-of",
                &format!("pkgs/{base}.ordin"),
                "--update-level",
                &level.to_string(),
                "-o",
                &format!("pkgs/{file}.ordin"),
            ],
        ));
        sign(dir, file, "alice");
    }

    #[test]
    fn updates_are_reported_and_never_installed_as_whole_packages() {
        let dir = fixture();
        let d = dir.path();
        // Updates on lib 2.0, which is chosen, and on lib 1.0, which isn't.
        pack_update(d, "lib-2-u1", "lib-2", 1, "fixed\n");
        pack_update(d, "lib-2-u2", "lib-2", 2, "fixed again\n");
        pack_update(d, "lib-1-u1", "lib-1", 1, "fixed\n");
        let args = [
            "resolve",
            "app",
            "--from",
            "pkgs",
            "--trust",
            "alice.pub",
            "--arch",
            "x86_64",
        ];
        let o = ordin(d, &args);
        ok(&o);
        let (app, lib) = (package_id(d, "app"), package_id(d, "lib-2"));
        let (u1, u2) = (package_id(d, "lib-2-u1"), package_id(d, "lib-2-u2"));
        let text = stdout(&o);
        assert!(
            text.starts_with(&format!(
                "from pkgs: 3 packages offered, 3 files skipped
resolved 2 packages for x86_64:
  app 1.0-1 (noarch) {app} [runtime]
  lib 2.0-1 (noarch) {lib} [runtime]
updates not applied yet:
  lib 2.0-1+u2 {u2}
  lib 2.0-1+u1 {u1}
skipped:
"
            )),
            "{text}"
        );
        let o = ordin(d, &[&args[..], &["--json"]].concat());
        ok(&o);
        let v: Value = serde_json::from_str(&stdout(&o)).unwrap();
        assert_eq!(
            v["updates"],
            json!([
                {"from_updates_repository": false, "name": "lib", "package": u2, "version": "2.0-1+u2"},
                {"from_updates_repository": false, "name": "lib", "package": u1, "version": "2.0-1+u1"},
            ])
        );
        let locked: Vec<&str> = v["lock"]["packages"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| p["manifest"].as_str().unwrap())
            .collect();
        assert_eq!(locked, [app.as_str(), lib.as_str()]);
        // An update can't be asked for by itself: there is no base of it
        // to apply it on.
        fs::remove_file(d.join("pkgs/lib-1.ordin")).unwrap();
        fs::remove_file(d.join("pkgs/lib-2.ordin")).unwrap();
        let o = ordin(d, &args);
        assert_eq!(o.status.code(), Some(6), "{}", stdout(&o));
    }

    #[test]
    fn a_choice_is_shown_with_its_reason() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        fs::create_dir(d.join("pkgs")).unwrap();
        pack(d, "web", "web", "1.0", "noarch", &["nginx or apache"]);
        pack(d, "nginx", "nginx", "1.0", "noarch", &[]);
        pack(d, "apache", "apache", "1.0", "noarch", &[]);
        let o = ordin(
            d,
            &[
                "resolve",
                "web",
                "--from",
                "pkgs",
                "--unchecked",
                "--arch",
                "x86_64",
            ],
        );
        ok(&o);
        assert!(
            stdout(&o).contains("choices:\n  web requires nginx or apache: chose nginx (order)\n"),
            "{}",
            stdout(&o)
        );
        assert!(
            stdout(&o).starts_with("from pkgs: 3 packages offered, 0 files skipped\n"),
            "{}",
            stdout(&o)
        );
        assert!(!stdout(&o).contains("skipped:"), "{}", stdout(&o));
    }

    #[test]
    fn unchecked_takes_every_intact_package() {
        let dir = fixture();
        let o = ordin(
            dir.path(),
            &[
                "resolve",
                "loose",
                "tool",
                "--from",
                "pkgs",
                "--unchecked",
                "--arch",
                "x86_64",
                "--json",
            ],
        );
        ok(&o);
        let v: Value = serde_json::from_str(&stdout(&o)).unwrap();
        let names: Vec<&str> = v["lock"]["packages"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| p["name"].as_str().unwrap())
            .collect();
        assert_eq!(names, ["loose", "tool"]);
        assert_eq!(v["skipped"], json!([{"file": "junk.ordin", "why": JUNK}]));
    }

    #[test]
    fn a_request_that_cant_be_met_exits_with_6() {
        let dir = fixture();
        let d = dir.path();
        let o = ordin(
            d,
            &[
                "resolve",
                "lib >= 3",
                "--from",
                "pkgs",
                "--trust",
                "alice.pub",
                "--arch",
                "x86_64",
            ],
        );
        assert_eq!(o.status.code(), Some(6), "{}", stderr(&o));
        assert!(
            stdout(&o).starts_with("from pkgs: 3 packages offered, 3 files skipped\nskipped:\n"),
            "{}",
            stdout(&o)
        );
        assert!(!stdout(&o).contains("resolved"), "{}", stdout(&o));
        assert_eq!(
            stderr(&o),
            "ordin: error: the request can't be met:
  the request requires lib >= 3
    nothing matches lib >= 3: there are only lib 2.0-1 and lib 1.0-1
"
        );

        let o = ordin(
            d,
            &[
                "resolve",
                "lib >= 3",
                "--from",
                "pkgs",
                "--trust",
                "alice.pub",
                "--arch",
                "x86_64",
                "--json",
            ],
        );
        assert_eq!(o.status.code(), Some(6));
        assert_eq!(stderr(&o), "");
        let v: Value = serde_json::from_str(&stdout(&o)).unwrap();
        assert_eq!(
            v["unsolvable"],
            "the request requires lib >= 3\n  nothing matches lib >= 3: there are only lib 2.0-1 and lib 1.0-1"
        );
        assert_eq!(v["skipped"].as_array().unwrap().len(), 3);
        assert_eq!(v.as_object().unwrap().len(), 2);
    }

    #[test]
    fn the_machine_decides_what_can_be_installed() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        fs::create_dir(d.join("pkgs")).unwrap();
        pack(d, "x", "only-x", "1.0", "x86_64", &[]);
        let o = ordin(
            d,
            &[
                "resolve",
                "only-x",
                "--from",
                "pkgs",
                "--unchecked",
                "--arch",
                "aarch64",
            ],
        );
        assert_eq!(o.status.code(), Some(6), "{}", stderr(&o));
        let o = ordin(
            d,
            &[
                "resolve",
                "only-x",
                "--from",
                "pkgs",
                "--unchecked",
                "--arch",
                "x86_64",
            ],
        );
        ok(&o);
        // Without --arch, this machine's.
        let o = ordin(d, &["resolve", "only-x", "--from", "pkgs", "--unchecked"]);
        let expected = if std::env::consts::ARCH == "x86_64" {
            0
        } else {
            6
        };
        assert_eq!(o.status.code(), Some(expected), "{}", stderr(&o));
        let o = ordin(
            d,
            &[
                "resolve",
                "only-x",
                "--from",
                "pkgs",
                "--unchecked",
                "--arch",
                "noarch",
            ],
        );
        assert_eq!(o.status.code(), Some(1), "{}", stderr(&o));
    }

    #[test]
    fn a_wrong_command_line_exits_with_2() {
        let dir = fixture();
        let d = dir.path();
        for args in [
            // Whom to trust must be said.
            &["resolve", "app", "--from", "pkgs"][..],
            &["resolve", "--from", "pkgs", "--unchecked"],
            &["resolve", "app", "--unchecked"],
            &["resolve", "lib >=", "--from", "pkgs", "--unchecked"],
            &[
                "resolve",
                "app",
                "--from",
                "pkgs",
                "--unchecked",
                "--trust",
                "alice.pub",
            ],
            &["resolve", "app", "--from", "pkgs", "--identity", "x"],
            &[
                "resolve",
                "app",
                "--from",
                "pkgs",
                "--unchecked",
                "--arch",
                "sparc",
            ],
        ] {
            let o = ordin(d, args);
            assert_eq!(o.status.code(), Some(2), "{args:?}: {}", stderr(&o));
        }
    }

    #[test]
    fn recommends_and_supplements_are_installed_unless_turned_off() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        fs::create_dir(d.join("pkgs")).unwrap();
        pack_with(
            d,
            "app",
            "app",
            "1.0",
            "noarch",
            "recommends = [\"app-doc\", \"gone\"]\n",
        );
        pack(d, "app-doc", "app-doc", "1.0", "noarch", &[]);
        pack_with(
            d,
            "app-fr",
            "app-fr",
            "1.0",
            "noarch",
            "supplements = [\"app\"]\n",
        );
        let resolve = |extra: &[&str]| {
            let mut args = vec![
                "resolve",
                "app",
                "--from",
                "pkgs",
                "--unchecked",
                "--arch",
                "x86_64",
            ];
            args.extend_from_slice(extra);
            let o = ordin(d, &args);
            ok(&o);
            stdout(&o)
        };
        let out = resolve(&[]);
        assert!(out.contains("resolved 3 packages for x86_64:\n"), "{out}");
        assert!(
            out.ends_with(
                "recommends and supplements:
  app recommends app-doc: installed
  app recommends gone: missing
  app-fr supplements app: installed
"
            ),
            "{out}"
        );
        let v: Value = serde_json::from_str(&resolve(&["--json"])).unwrap();
        assert_eq!(
            v["lock"]["soft"],
            json!([
                {"by": "app", "kind": "recommends", "requires": "app-doc", "result": "installed"},
                {"by": "app", "kind": "recommends", "requires": "gone", "result": "missing"},
                {"by": "app-fr", "kind": "supplements", "requires": "app", "result": "installed"},
            ])
        );
        let out = resolve(&["--no-recommends"]);
        assert!(out.contains("resolved 1 package for x86_64:\n"), "{out}");
        assert!(!out.contains("recommends and supplements"), "{out}");
    }

    #[test]
    fn names_are_safe_for_a_terminal() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        fs::create_dir(d.join("pkgs")).unwrap();
        fs::write(d.join("pkgs/red\u{1b}[31m.ordin"), b"junk").unwrap();
        let o = ordin(d, &["resolve", "app", "--from", "pkgs", "--unchecked"]);
        assert_eq!(o.status.code(), Some(6));
        assert!(
            stdout(&o).contains(&format!("\n  red\\u{{1b}}[31m.ordin: {JUNK}\n")),
            "{}",
            stdout(&o)
        );
        assert!(!stdout(&o).contains('\u{1b}'));
    }

    #[test]
    fn errors_exit_with_1() {
        let dir = fixture();
        let d = dir.path();
        let o = ordin(d, &["resolve", "app", "--from", "missing", "--unchecked"]);
        assert_eq!(o.status.code(), Some(1));
        assert!(
            stderr(&o)
                .starts_with("ordin: error: reading packages from missing: opening missing: "),
            "{}",
            stderr(&o)
        );
        let o = ordin(
            d,
            &[
                "resolve",
                "app",
                "--from",
                "missing",
                "--unchecked",
                "--json",
            ],
        );
        assert_eq!(o.status.code(), Some(1));
        let v: Value = serde_json::from_str(&stdout(&o)).unwrap();
        assert!(
            v["error"]
                .as_str()
                .unwrap()
                .starts_with("reading packages from missing")
        );

        let o = ordin(
            d,
            &[
                "resolve",
                "app",
                "--from",
                "pkgs",
                "--trust",
                "pkgs/junk.ordin",
            ],
        );
        assert_eq!(o.status.code(), Some(1));
        assert!(stderr(&o).contains("pkgs/junk.ordin"), "{}", stderr(&o));

        fs::write(d.join("root.json"), b"{}").unwrap();
        let o = ordin(
            d,
            &[
                "resolve",
                "app",
                "--from",
                "pkgs",
                "--identity",
                "i",
                "--issuer",
                "u",
                "--trusted-root",
                "root.json",
            ],
        );
        assert_eq!(o.status.code(), Some(1));
        assert!(stderr(&o).contains("root.json"), "{}", stderr(&o));
    }

    /// A package this repository's CI `sigstore` job signed keylessly.
    const KEYLESS: &[u8] = include_bytes!("../../ordin-archive/tests/data/keyless.ordin");
    const IDENTITY: &str =
        "https://github.com/yoxela/ordin/.github/workflows/ci.yml@refs/pull/45/merge";
    const ISSUER: &str = "https://token.actions.githubusercontent.com";

    fn resolve_hello(dir: &Path, identity: &str) -> Value {
        let o = ordin(
            dir,
            &[
                "resolve",
                "hello",
                "--from",
                "pkgs",
                "--identity",
                identity,
                "--issuer",
                ISSUER,
                "--arch",
                "x86_64",
                "--json",
            ],
        );
        serde_json::from_str(&stdout(&o)).unwrap()
    }

    #[test]
    fn a_sigstore_identity_trusts_only_its_own_signatures() {
        let dir = fixture();
        let d = dir.path();
        fs::write(d.join("pkgs/keyless.ordin"), KEYLESS).unwrap();
        let v = resolve_hello(d, IDENTITY);
        let names: Vec<&str> = v["lock"]["packages"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| p["name"].as_str().unwrap())
            .collect();
        assert_eq!(names, ["hello"], "{v}");
        // Every package signed with a key, or not at all, is skipped.
        let skipped: Vec<&str> = v["skipped"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s["file"].as_str().unwrap())
            .collect();
        assert_eq!(
            skipped,
            [
                "app.ordin",
                "junk.ordin",
                "lib-1.ordin",
                "lib-2.ordin",
                "loose.ordin",
                "tool.ordin"
            ]
        );
        // Another identity trusts nothing here.
        let v = resolve_hello(d, &format!("{IDENTITY}x"));
        assert!(v["unsolvable"].is_string(), "{v}");
        assert_eq!(v["skipped"].as_array().unwrap().len(), 7);
    }
}
