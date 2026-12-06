// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! The read-only commands on a root (ORD-240): `ordin status`, `list`,
//! `owns`, `show --installed` and `verify --root`, on a root `ordin
//! install` made from packages made and signed with `ordin pack` and
//! `ordin sign`.

#[cfg(test)]
mod query {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};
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

    fn not_root() -> bool {
        !rustix::process::geteuid().is_root()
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

    /// `app` requires `lib`, both signed by alice, installed into `root`.
    fn installed() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        fs::create_dir(d.join("pkgs")).unwrap();
        ok(&ordin(d, &["key", "generate", "alice", "--no-passphrase"]));
        pack(d, "app", "\"lib\"");
        pack(d, "lib", "");
        fs::create_dir(d.join("root")).unwrap();
        ok(&ordin(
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
                "--verity",
                "where-supported",
            ],
        ));
        dir
    }

    /// Every directory and file below `path`, deepest first.
    fn below(path: &Path) -> Vec<PathBuf> {
        let mut out = Vec::new();
        for entry in fs::read_dir(path).unwrap() {
            let p = entry.unwrap().path();
            if p.is_dir() {
                out.extend(below(&p));
            }
            out.push(p);
        }
        out
    }

    /// Sets the write bits of everything in the store, and the store, to
    /// `writable`.
    fn store_writable(d: &Path, writable: bool) {
        let store = d.join("root/var/lib/ordin");
        let mut all = below(&store);
        all.push(store);
        if writable {
            all.reverse();
        }
        for p in all {
            let mode = fs::metadata(&p).unwrap().permissions().mode();
            let mode = if writable {
                mode | 0o200
            } else {
                mode & !0o222
            };
            fs::set_permissions(&p, fs::Permissions::from_mode(mode)).unwrap();
        }
    }

    #[test]
    fn status_shows_the_refs_and_the_generation() {
        let dir = installed();
        let d = dir.path();
        let o = ordin(d, &["status", "--root", "root"]);
        ok(&o);
        let text = stdout(&o);
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines[0], "system root");
        assert_eq!(
            lines[1],
            "refs: current 1, staged none, committed 1, booted none"
        );
        assert_eq!(lines[2], "1 generation:");
        assert_eq!(lines[3], "  1 (current, committed): 2 packages");
        assert_eq!(lines[4], "    request: app");
        assert!(lines[5].starts_with("    /usr image: sha256:"), "{text}");
        assert!(lines[6].starts_with("    record: blake3:"), "{text}");
        assert_eq!(lines.len(), 7, "{text}");
        let o = ordin(d, &["status", "--root", "root", "--json"]);
        ok(&o);
        let v = json(&o);
        let current = fs::read_to_string(d.join("root/var/lib/ordin/refs/current")).unwrap();
        let r: Value = serde_json::from_str(&current).unwrap();
        assert_eq!(v["generations"][0]["record"], r["digest"]);
        assert_eq!(
            v["generations"][0]["refs"],
            serde_json::json!(["current", "committed"])
        );
        assert_eq!(v["generations"][0]["request"], serde_json::json!(["app"]));
        assert_eq!(v["generations"][0]["packages"], 2);
        assert_eq!(v["generations"][0]["parent"], Value::Null);
        assert_eq!(v["refs"]["current"], 1);
        assert_eq!(v["refs"]["booted"], Value::Null);
        assert_eq!(v["root"], "root");
    }

    #[test]
    fn list_shows_what_a_generation_installs() {
        let dir = installed();
        let d = dir.path();
        let o = ordin(d, &["list", "--root", "root"]);
        ok(&o);
        assert_eq!(
            stdout(&o),
            "generation 1 of root: 2 packages\n  \
             app 1.0-1 (noarch) [runtime]\n  \
             lib 1.0-1 (noarch) [runtime]\n"
        );
        let o = ordin(
            d,
            &["list", "--root", "root", "--generation", "1", "--json"],
        );
        ok(&o);
        let v = json(&o);
        assert_eq!(v["generation"], 1);
        // As the lock the install wrote has them.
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
        assert_eq!(v["packages"], json(&resolved)["lock"]["packages"]);
        // There is no generation 2.
        let o = ordin(d, &["list", "--root", "root", "--generation", "2"]);
        assert_eq!(o.status.code(), Some(1));
        assert!(
            stderr(&o).starts_with("ordin: error: reading generation 2"),
            "{}",
            stderr(&o)
        );
    }

    #[test]
    fn owns_names_each_paths_packages_and_exits_7_for_one_of_none() {
        let dir = installed();
        let d = dir.path();
        let o = ordin(
            d,
            &[
                "owns",
                "/usr/share/app/README",
                "/usr/share/",
                "--root",
                "root",
            ],
        );
        ok(&o);
        assert_eq!(
            stdout(&o),
            "/usr/share/app/README: app\n/usr/share: app, lib\n"
        );
        let o = ordin(
            d,
            &[
                "owns",
                "/usr/share/lib",
                "/etc/app",
                "--root",
                "root",
                "--json",
            ],
        );
        assert_eq!(o.status.code(), Some(7), "{}", stderr(&o));
        assert_eq!(
            json(&o),
            serde_json::json!({
                "generation": 1,
                "paths": [
                    {"packages": ["lib"], "path": "/usr/share/lib"},
                    {"packages": [], "path": "/etc/app"},
                ],
                "root": "root",
            })
        );
        let o = ordin(d, &["owns", "/var/lib/app", "--root", "root"]);
        assert_eq!(o.status.code(), Some(7));
        assert_eq!(stdout(&o), "/var/lib/app: no package\n");
    }

    #[test]
    fn show_installed_reads_the_package_from_the_store() {
        let dir = installed();
        let d = dir.path();
        let o = ordin(d, &["show", "app", "--root", "root"]);
        ok(&o);
        let text = stdout(&o);
        assert!(text.starts_with("app 1.0-1 (noarch, base)\n"), "{text}");
        assert!(
            text.contains("\ninstalled: in generation 1 of root, facets runtime\n"),
            "{text}"
        );
        // Alice's signature, as the package file shows it (compared below).
        assert!(text.contains("\nsigned by ed25519:"), "{text}");
        assert!(!text.contains("\nimage: "), "{text}");
        // What the package file shows, but for where it was read from.
        let file = stdout(&ordin(d, &["show", "pkgs/app.ordin"]));
        let strip = |t: &str| -> Vec<String> {
            t.lines()
                .filter(|l| !l.starts_with("image: ") && !l.starts_with("installed: "))
                .map(str::to_owned)
                .collect()
        };
        assert_eq!(strip(&text), strip(&file));
        let o = ordin(
            d,
            &[
                "show",
                "lib",
                "--installed",
                "--root",
                "root",
                "--facets",
                "--json",
            ],
        );
        ok(&o);
        let v = json(&o);
        let f = json(&ordin(d, &["show", "pkgs/lib.ordin", "--facets", "--json"]));
        assert_eq!(v["manifest"], f["manifest"]);
        assert_eq!(v["package"], f["package"]);
        assert_eq!(v["signatures"], f["signatures"]);
        assert_eq!(v["files"]["runtime"], f["files"]["runtime"]);
        assert_eq!(v["installed"], serde_json::json!(["runtime"]));
        assert_eq!(v["generation"], 1);
        assert_eq!(v["root"], "root");
        assert_eq!(v.as_object().unwrap().len(), 7, "{v}");
        let o = ordin(d, &["show", "lib", "--root", "root", "--facets"]);
        ok(&o);
        assert!(
            stdout(&o).contains("/usr/share/lib/README"),
            "{}",
            stdout(&o)
        );
        assert!(stdout(&o).contains("\n  runtime  "), "{}", stdout(&o));
    }

    /// A package this repository's CI `sigstore` job signed keylessly.
    const KEYLESS: &[u8] = include_bytes!("../../ordin-archive/tests/data/keyless.ordin");
    const IDENTITY: &str =
        "https://github.com/yoxela/ordin/.github/workflows/ci.yml@refs/pull/45/merge";
    const ISSUER: &str = "https://token.actions.githubusercontent.com";

    #[test]
    fn show_installed_lists_keys_then_sigstore_identities() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        fs::create_dir_all(d.join("pkgs")).unwrap();
        fs::create_dir(d.join("root")).unwrap();
        fs::write(d.join("pkgs/hello.ordin"), KEYLESS).unwrap();
        // Signed with a key as well.
        ok(&ordin(d, &["key", "generate", "alice", "--no-passphrase"]));
        ok(&ordin(d, &["sign", "pkgs/hello.ordin", "--key", "alice"]));
        ok(&ordin(
            d,
            &[
                "install",
                "hello",
                "--root",
                "root",
                "--from",
                "pkgs",
                "--identity",
                IDENTITY,
                "--issuer",
                ISSUER,
                "--arch",
                "x86_64",
                "--verity",
                "where-supported",
            ],
        ));
        let o = ordin(d, &["show", "hello", "--root", "root"]);
        ok(&o);
        let text = stdout(&o);
        let signed: Vec<&str> = text
            .lines()
            .filter(|l| l.starts_with("signed by "))
            .collect();
        assert_eq!(signed.len(), 2, "{text}");
        assert!(signed[0].starts_with("signed by ed25519:"), "{text}");
        assert_eq!(
            signed[1],
            format!("signed by sigstore identity {IDENTITY} (issuer {ISSUER}), not verified here")
        );
        let v = json(&ordin(d, &["show", "hello", "--root", "root", "--json"]));
        let f = json(&ordin(d, &["show", "pkgs/hello.ordin", "--json"]));
        assert_eq!(v["signatures"], f["signatures"]);
        assert_eq!(v["signatures"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn a_signature_the_store_keeps_that_isnt_one_is_an_error() {
        let dir = installed();
        let d = dir.path();
        let package = json(&ordin(d, &["show", "pkgs/app.ordin", "--json"]))["package"]
            .as_str()
            .unwrap()
            .to_owned();
        let sigs = meta(d, &package).with_extension("sig");
        let refused = |d: &Path| {
            let o = ordin(d, &["show", "app", "--root", "root"]);
            assert_eq!(o.status.code(), Some(1));
            assert!(
                stderr(&o).starts_with(&format!(
                    "ordin: error: a signature the store keeps for {package} is neither a signature of it nor a sigstore bundle: "
                )),
                "{}",
                stderr(&o)
            );
        };
        // Alice's valid signature of lib, beside app's manifest.
        let lib = json(&ordin(d, &["show", "pkgs/lib.ordin", "--json"]))["package"]
            .as_str()
            .unwrap()
            .to_owned();
        let of_lib = below(&meta(d, &lib).with_extension("sig"));
        assert_eq!(of_lib.len(), 1);
        let copied = sigs.join(of_lib[0].file_name().unwrap());
        fs::copy(&of_lib[0], &copied).unwrap();
        refused(d);
        fs::remove_file(&copied).unwrap();
        ok(&ordin(d, &["show", "app", "--root", "root"]));
        // Bytes that are no signature at all.
        let junk = b"not a signature";
        let name = ordin_core::Digest::blake3(junk).to_string();
        fs::write(sigs.join(name.strip_prefix("blake3:").unwrap()), junk).unwrap();
        refused(d);
    }

    #[test]
    fn show_installed_refuses_what_isnt_installed() {
        let dir = installed();
        let d = dir.path();
        for (args, error) in [
            (
                &["show", "web", "--root", "root"][..],
                "generation 1 doesn't install web",
            ),
            (
                &["show", "Not a name", "--root", "root"],
                "Not a name isn't a package name",
            ),
            (
                &["show", "app", "--root", "root", "--generation", "2"],
                "reading generation 2",
            ),
            (
                &["show", "app", "--root", "nowhere"],
                "opening the store nowhere/var/lib/ordin",
            ),
        ] {
            let o = ordin(d, args);
            assert_eq!(o.status.code(), Some(1), "{args:?}");
            assert!(
                stderr(&o).starts_with(&format!("ordin: error: {error}")),
                "{args:?}: {}",
                stderr(&o)
            );
        }
        let o = ordin(d, &["show", "web", "--root", "root", "--json"]);
        assert_eq!(o.status.code(), Some(1));
        assert!(json(&o)["error"].as_str().unwrap().contains("web"));
    }

    #[test]
    fn verify_root_passes_then_fails_once_an_object_is_altered() {
        let dir = installed();
        let d = dir.path();
        let o = ordin(d, &["verify", "--root", "root"]);
        ok(&o);
        assert!(
            stdout(&o).contains("\nevery generation is intact\n"),
            "{}",
            stdout(&o)
        );
        assert!(!stdout(&o).contains("without the store's lock"));
        let o = ordin(d, &["verify", "--root", "root", "--json"]);
        ok(&o);
        assert_eq!(json(&o)["locked"], true);
        assert_eq!(json(&o)["store"], "root/var/lib/ordin");
        // Alter one byte of a file object.
        let object = below(&d.join("root/var/lib/ordin/objects/files"))
            .into_iter()
            .find(|p| p.is_file())
            .unwrap();
        let mut bytes = fs::read(&object).unwrap();
        bytes[0] ^= 1;
        let mode = fs::metadata(&object).unwrap().permissions().mode();
        fs::set_permissions(&object, fs::Permissions::from_mode(mode | 0o200)).unwrap();
        fs::write(&object, &bytes).unwrap();
        let o = ordin(d, &["verify", "--root", "root"]);
        assert_eq!(o.status.code(), Some(3), "{}", stdout(&o));
        assert!(
            stdout(&o).contains("\ndamaged: 1 problem\n"),
            "{}",
            stdout(&o)
        );
    }

    #[test]
    fn the_read_only_commands_work_on_a_store_that_cant_be_written() {
        if !not_root() {
            return;
        }
        let dir = installed();
        let d = dir.path();
        store_writable(d, false);
        let results = [
            ordin(d, &["status", "--root", "root"]),
            ordin(d, &["list", "--root", "root"]),
            ordin(d, &["owns", "/usr/share/app", "--root", "root"]),
            ordin(d, &["show", "app", "--root", "root", "--facets"]),
            ordin(d, &["verify", "--root", "root"]),
            ordin(d, &["verify", "--root", "root", "--json"]),
        ];
        store_writable(d, true);
        for o in &results {
            ok(o);
        }
        assert!(
            stdout(&results[4]).contains(
                "\nchecked without the store's lock, which only who may change the store can take: \
                 an object a collection removed meanwhile shows as missing\n"
            ),
            "{}",
            stdout(&results[4])
        );
        assert_eq!(json(&results[5])["locked"], false);
    }

    /// The path of the metadata object `digest` (`blake3:…`) in the store.
    fn meta(d: &Path, digest: &str) -> PathBuf {
        let hex = digest.strip_prefix("blake3:").unwrap();
        d.join("root/var/lib/ordin/objects/meta")
            .join(&hex[..2])
            .join(&hex[2..])
    }

    /// Replaces the file at `path`, whatever its mode, with `bytes`.
    fn damage(path: &Path, bytes: &[u8]) {
        fs::set_permissions(path, fs::Permissions::from_mode(0o644)).unwrap();
        fs::write(path, bytes).unwrap();
    }

    fn fails(d: &Path, args: &[&str], error: &str) {
        let o = ordin(d, args);
        assert_eq!(o.status.code(), Some(1), "{args:?}");
        assert!(
            stderr(&o).starts_with(&format!("ordin: error: {error}")),
            "{args:?}: {}",
            stderr(&o)
        );
    }

    #[test]
    fn a_damaged_store_is_an_error_that_says_what_was_being_read() {
        let dir = installed();
        let d = dir.path();
        let record: Value = serde_json::from_slice(
            &fs::read(d.join("root/var/lib/ordin/generations/1/generation.json")).unwrap(),
        )
        .unwrap();
        let lock = meta(d, record["lock"].as_str().unwrap());
        let package = json(&ordin(d, &["show", "pkgs/app.ordin", "--json"]))["package"]
            .as_str()
            .unwrap()
            .to_owned();
        // A manifest that isn't what its name says.
        let manifest = meta(d, &package);
        let good = fs::read(&manifest).unwrap();
        damage(&manifest, b"{}");
        fails(
            d,
            &["owns", "/usr", "--root", "root"],
            "reading what generation 1 installs",
        );
        damage(&manifest, &good);
        // Signatures that can't be read.
        if not_root() {
            let sigs = manifest.with_extension("sig");
            fs::set_permissions(&sigs, fs::Permissions::from_mode(0o000)).unwrap();
            let o = ordin(d, &["show", "app", "--root", "root"]);
            fs::set_permissions(&sigs, fs::Permissions::from_mode(0o755)).unwrap();
            assert_eq!(o.status.code(), Some(1));
            assert!(
                stderr(&o).starts_with(&format!(
                    "ordin: error: reading the signatures of {package}"
                )),
                "{}",
                stderr(&o)
            );
        }
        // A lock that isn't what its name says.
        let good = fs::read(&lock).unwrap();
        damage(&lock, b"{}");
        fails(
            d,
            &["status", "--root", "root"],
            "reading the lock of generation 1",
        );
        fails(
            d,
            &["list", "--root", "root"],
            "reading the lock of generation 1",
        );
        // No lock at all: the record refers to what isn't there.
        fs::remove_file(&lock).unwrap();
        fails(d, &["status", "--root", "root"], "reading refs/current");
        fails(
            d,
            &["list", "--root", "root", "--generation", "1"],
            "reading generation 1",
        );
        fs::write(&lock, &good).unwrap();
        // A ref that isn't one.
        damage(&d.join("root/var/lib/ordin/refs/current"), b"current");
        fails(d, &["status", "--root", "root"], "reading refs/current");
        fails(d, &["list", "--root", "root"], "reading refs/current");
        // Something in generations/ that isn't a generation.
        fs::create_dir(d.join("root/var/lib/ordin/generations/x")).unwrap();
        fs::remove_file(d.join("root/var/lib/ordin/refs/current")).unwrap();
        fails(d, &["status", "--root", "root"], "listing the generations");
        // A generation whose record isn't there.
        fs::remove_dir(d.join("root/var/lib/ordin/generations/x")).unwrap();
        fs::create_dir(d.join("root/var/lib/ordin/generations/2")).unwrap();
        fails(d, &["status", "--root", "root"], "reading generation 2");
    }

    #[test]
    fn a_store_with_no_current_generation_has_nothing_to_list() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        let store = d.join("root/var/lib/ordin");
        for sub in ["objects/files", "objects/meta", "generations", "refs"] {
            fs::create_dir_all(store.join(sub)).unwrap();
        }
        let o = ordin(d, &["status", "--root", "root"]);
        ok(&o);
        assert_eq!(
            stdout(&o),
            "system root\nrefs: current none, staged none, committed none, booted none\n0 generations:\n"
        );
        for args in [
            &["list", "--root", "root"][..],
            &["owns", "/usr", "--root", "root"],
            &["show", "app", "--root", "root"],
        ] {
            let o = ordin(d, args);
            assert_eq!(o.status.code(), Some(1), "{args:?}");
            assert_eq!(
                stderr(&o),
                "ordin: error: no generation is current: nothing is installed\n",
                "{args:?}"
            );
        }
        let o = ordin(d, &["status", "--root", "elsewhere", "--json"]);
        assert_eq!(o.status.code(), Some(1));
        assert!(
            json(&o)["error"]
                .as_str()
                .unwrap()
                .starts_with("opening the store elsewhere/var/lib/ordin"),
            "{}",
            stdout(&o)
        );
    }

    #[test]
    fn a_wrong_command_line_exits_with_2() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        for args in [
            &["owns", "--root", "root"][..],
            &["owns", "usr/bin"],
            &["owns", "/"],
            &["owns", "/usr/../etc"],
            &["list", "--generation", "one"],
            &["show", "app.ordin", "--generation", "1"],
            &["verify", "--root", "root", "--trust", "alice.pub"],
            &["verify", "app.ordin", "--root", "root"],
            &["verify"],
        ] {
            let o = ordin(d, args);
            assert_eq!(o.status.code(), Some(2), "{args:?}: {}", stderr(&o));
        }
    }
}
