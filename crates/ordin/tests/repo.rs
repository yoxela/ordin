// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! `ordin repo init` and `ordin repo publish` (ORD-300), `ordin repo
//! grants` (ORD-301), `ordin repo gc` (ORD-302) and `ordin repo verify`
//! (ORD-310, over HTTPS ORD-320, and with credentials ORD-322), and `ordin
//! repo push` (ORD-321),
//! with keys from `ordin key generate` and packages from `ordin pack` and
//! `ordin sign`.

#[cfg(test)]
#[path = "../../ordin-fetch/tests/client/mod.rs"]
mod client;
#[cfg(test)]
#[path = "../../ordin-fetch/tests/fake/mod.rs"]
mod fake;
#[cfg(test)]
#[path = "../../ordin-fetch/tests/server/mod.rs"]
mod server;

#[cfg(test)]
mod repo {
    /// Through a site cache (ORD-330).
    mod cache;
    /// Taking packages from a repository (ORD-323).
    mod packages;
    /// Updates in one repository on bases in another (ORD-341).
    mod split;

    use std::fs;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Output};

    use crate::client::{certificate, pem};
    use crate::fake::Fake;
    use crate::server::{Ca, Reply, Server};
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

    const ROLES: [&str; 5] = ["root", "targets", "index", "snapshot", "timestamp"];

    /// The online keys' flags.
    const ONLINE: [&str; 6] = [
        "--index-key",
        "index",
        "--snapshot-key",
        "snapshot",
        "--timestamp-key",
        "timestamp",
    ];

    /// Packs and signs `pkgs/NAME.ordin` with alice's key.
    fn pack(dir: &Path, name: &str, version: &str) {
        let root = dir.join("trees").join(name);
        fs::create_dir_all(root.join("usr/share").join(name)).unwrap();
        fs::write(
            root.join("usr/share").join(name).join("README"),
            format!("{name} {version}\n"),
        )
        .unwrap();
        let recipe = dir.join(format!("{name}.toml"));
        fs::write(
            &recipe,
            format!(
                "format = 1\n\n[package]\nname = \"{name}\"\nversion = \"{version}\"\narch = \"noarch\"\nsummary = \"A test package\"\nlicense = \"NONE\"\n"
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

    /// Writes `grants.toml`, granting `provides` to the key `name`.
    fn grant(d: &Path, name: &str, provides: &str) {
        fs::write(
            d.join("grants.toml"),
            format!(
                "[namespace.{name}]\nprovides = [{provides}]\nkeys = [\"{}\"]\n",
                public(d, name)
            ),
        )
        .unwrap();
    }

    /// A directory with alice's key, a key for each role, `app` packed
    /// and signed, and `grants.toml` granting alice every name.
    fn fixture() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        fs::create_dir(d.join("pkgs")).unwrap();
        for name in ["alice"].iter().chain(&ROLES) {
            ok(&ordin(d, &["key", "generate", name, "--no-passphrase"]));
        }
        pack(d, "app", "1.0");
        grant(d, "alice", "\"*\"");
        dir
    }

    fn init(d: &Path, extra: &[&str]) -> Output {
        let mut args = vec![
            "repo",
            "init",
            "repo",
            "--grants",
            "grants.toml",
            "--root-key",
            "root",
            "--targets-key",
            "targets",
        ];
        args.extend(ONLINE);
        args.extend(extra);
        ordin(d, &args)
    }

    fn publish(d: &Path, files: &[&str], extra: &[&str]) -> Output {
        let mut args = vec!["repo", "publish", "repo"];
        args.extend(files);
        args.extend(ONLINE);
        args.extend(extra);
        ordin(d, &args)
    }

    fn public(d: &Path, name: &str) -> String {
        let text = fs::read_to_string(d.join(format!("{name}.pub"))).unwrap();
        let hex = text.strip_prefix("ordin-ed25519 ").unwrap().trim_end();
        format!("ed25519:{hex}")
    }

    #[test]
    fn a_repository_is_made_and_published_to() {
        let dir = fixture();
        let d = dir.path();
        let made = init(d, &["--json"]);
        ok(&made);
        let made = json(&made);
        assert_eq!(made["repository"], "repo");
        assert_eq!(made["namespaces"], 1);
        let grants = made["grants"].as_str().unwrap();
        assert!(grants.ends_with(".grants.json"), "{grants}");
        assert!(d.join("repo/snapshots").join(grants).is_file());
        // The offline roles may have several keys, the online ones one.
        for role in ["root", "targets"] {
            assert_eq!(
                made["keys"][role],
                serde_json::json!([public(d, role)]),
                "{role}"
            );
            assert_eq!(made["thresholds"][role], 1, "{role}");
        }
        for role in ["index", "snapshot", "timestamp"] {
            assert_eq!(made["keys"][role], public(d, role), "{role}");
        }
        let first = made["snapshot"].as_str().unwrap().to_owned();
        assert!(d.join("repo/metadata/timestamp.json").is_file());
        let index = made["index"].as_str().unwrap();
        assert!(d.join("repo/snapshots").join(index).is_file());

        // The clock must pass the first snapshot's second.
        std::thread::sleep(std::time::Duration::from_millis(1100));
        let out = publish(d, &["pkgs/app.ordin"], &["--json"]);
        ok(&out);
        let p = json(&out);
        assert_eq!(p["previous"], first.as_str());
        assert_eq!(p["total"], 1);
        assert_eq!(p["packages"][0]["name"], "app");
        assert_eq!(p["packages"][0]["version"], "1.0-1");
        assert_eq!(p["packages"][0]["arch"], "noarch");
        assert_eq!(p["packages"][0]["added"], true);
        assert_eq!(p["packages"][0]["file"], "pkgs/app.ordin");
        assert_eq!(p["versions"]["timestamp"], 2);
        // The manifest, tree, chunk index and alice's signature.
        assert_eq!(p["objects"]["written"], 4);
        assert_eq!(p["objects"]["reused"], 0);
        assert!(p["chunks"]["written"].as_u64().unwrap() > 0);

        // Again, as text: nothing new.
        std::thread::sleep(std::time::Duration::from_millis(1100));
        let out = publish(d, &["pkgs/app.ordin"], &[]);
        ok(&out);
        let text = stdout(&out);
        let lines: Vec<&str> = text.lines().collect();
        assert!(
            lines[0].starts_with("published snapshot ") && lines[0].contains(" to repo (after "),
            "{text}"
        );
        assert!(
            lines[1].starts_with("already there: app 1.0-1 for noarch (blake3:")
                && lines[1].ends_with(", from pkgs/app.ordin)"),
            "{text}"
        );
        assert_eq!(lines[2], "1 package in the snapshot");
        assert_eq!(
            lines[3],
            "0 chunks written, 0 already there; 0 objects written, 0 already there; 0 shards written, 0 already there"
        );
        assert_eq!(lines[4], "metadata: index 3, snapshot 3, timestamp 3");
    }

    #[test]
    fn init_says_what_it_made() {
        let dir = fixture();
        let d = dir.path();
        let out = init(d, &[]);
        ok(&out);
        let text = stdout(&out);
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines[0], "made repository repo");
        assert!(
            lines[1].starts_with("snapshot ") && lines[1].ends_with(" (empty)"),
            "{text}"
        );
        assert!(
            lines[2].starts_with("grants ") && lines[2].ends_with(".grants.json (1 namespace)"),
            "{text}"
        );
        assert_eq!(lines.len(), 3 + ROLES.len() + 2);
        for (line, role) in lines[3..].iter().zip(ROLES) {
            assert_eq!(*line, format!("{role} key {}", public(d, role)));
        }
        assert_eq!(
            lines[8..],
            ["root threshold 1 of 1", "targets threshold 1 of 1"]
        );
        // A directory that can't be made says why.
        fs::create_dir(d.join("ro")).unwrap();
        fs::set_permissions(d.join("ro"), fs::Permissions::from_mode(0o555)).unwrap();
        if fs::write(d.join("ro/probe"), b"").is_ok() {
            eprintln!("skipped: directory permissions aren't enforced (root?)");
        } else {
            let mut args = vec!["repo", "init", "ro/repo", "--grants", "grants.toml"];
            args.extend(["--root-key", "root"]);
            args.extend(["--targets-key", "targets"]);
            args.extend(ONLINE);
            let out = ordin(d, &args);
            assert_eq!(out.status.code(), Some(1));
            assert_eq!(
                stderr(&out),
                "ordin: error: ro/repo: Permission denied (os error 13)\n"
            );
        }
        // Only once, and only in an empty directory.
        let again = init(d, &[]);
        assert_eq!(again.status.code(), Some(1));
        assert!(
            stderr(&again).starts_with("ordin: error: repo: isn't empty (it holds "),
            "{}",
            stderr(&again)
        );
    }

    #[test]
    fn publishing_needs_the_repositorys_own_keys() {
        let dir = fixture();
        let d = dir.path();
        ok(&init(d, &[]));
        std::thread::sleep(std::time::Duration::from_millis(1100));
        let out = ordin(
            d,
            &[
                "repo",
                "publish",
                "repo",
                "pkgs/app.ordin",
                "--index-key",
                "alice",
                "--snapshot-key",
                "snapshot",
                "--timestamp-key",
                "timestamp",
                "--json",
            ],
        );
        assert_eq!(out.status.code(), Some(1));
        assert_eq!(
            json(&out)["error"],
            "the index key given isn't one the repository trusts for index"
        );
        // An unsigned package is refused, by name.
        pack(d, "lib", "1");
        let unsigned = d.join("trees/lib");
        ok(&ordin(
            d,
            &[
                "pack",
                unsigned.to_str().unwrap(),
                "--manifest",
                "lib.toml",
                "-o",
                "unsigned.ordin",
            ],
        ));
        let out = publish(d, &["unsigned.ordin"], &[]);
        assert_eq!(out.status.code(), Some(1));
        assert_eq!(
            stderr(&out),
            "ordin: error: unsigned.ordin: it isn't signed; a repository takes only signed packages\n"
        );
    }

    #[test]
    fn encrypted_keys_take_a_passphrase_file() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        fs::write(d.join("pass"), "correct horse battery staple\n").unwrap();
        for role in ROLES {
            ok(&ordin(
                d,
                &["key", "generate", role, "--passphrase-file", "pass"],
            ));
        }
        grant(d, "index", "\"*\"");
        ok(&init(d, &["--passphrase-file", "pass"]));
        std::thread::sleep(std::time::Duration::from_millis(1100));
        ok(&publish(d, &[], &["--passphrase-file", "pass"]));
        // A wrong passphrase opens nothing.
        fs::write(d.join("wrong"), "wrong\n").unwrap();
        let out = publish(d, &[], &["--passphrase-file", "wrong"]);
        assert_eq!(out.status.code(), Some(1));
        assert!(
            stderr(&out).starts_with("ordin: error: index: "),
            "{}",
            stderr(&out)
        );
    }

    #[test]
    fn every_role_needs_a_key() {
        let dir = fixture();
        let d = dir.path();
        let out = ordin(d, &["repo", "init", "repo", "--root-key", "root"]);
        assert_eq!(out.status.code(), Some(2));
        for flag in ["--grants <FILE>", "--targets-key <NAME>"] {
            assert!(stderr(&out).contains(flag), "{}", stderr(&out));
        }
        assert!(!d.join("repo").exists());
        // The same key for two roles is refused before anything is
        // written in the repository's directory.
        let out = ordin(
            d,
            &[
                "repo",
                "init",
                "repo",
                "--grants",
                "grants.toml",
                "--root-key",
                "root",
                "--targets-key",
                "root",
                "--index-key",
                "index",
                "--snapshot-key",
                "snapshot",
                "--timestamp-key",
                "timestamp",
            ],
        );
        assert_eq!(out.status.code(), Some(1));
        assert!(
            stderr(&out).ends_with("key is already another role's key; each role needs its own\n"),
            "{}",
            stderr(&out)
        );
        // Nothing was written, so the right keys make it there at once.
        ok(&init(d, &[]));
    }

    fn set_grants(d: &Path, extra: &[&str]) -> Output {
        let mut args = vec![
            "repo",
            "grants",
            "repo",
            "grants.toml",
            "--targets-key",
            "targets",
        ];
        args.extend(ONLINE);
        args.extend(extra);
        ordin(d, &args)
    }

    #[test]
    fn grants_decide_who_publishes_what() {
        let dir = fixture();
        let d = dir.path();
        let made = init(d, &["--json"]);
        ok(&made);
        let first = json(&made)["grants"].as_str().unwrap().to_owned();
        // Alice may publish only `lib*` now.
        grant(d, "alice", "\"lib*\"");
        let out = set_grants(d, &["--json"]);
        ok(&out);
        let g = json(&out);
        assert_eq!(g["previous"], first.as_str());
        assert_eq!(g["repository"], "repo");
        assert_eq!(g["namespaces"], 1);
        assert_eq!(
            g["versions"],
            serde_json::json!({"index": 2, "snapshot": 2, "targets": 2, "timestamp": 2})
        );
        let second = g["grants"].as_str().unwrap().to_owned();
        assert_ne!(second, first);
        assert!(d.join("repo/snapshots").join(&second).is_file());
        std::thread::sleep(std::time::Duration::from_millis(1100));
        let out = publish(d, &["pkgs/app.ordin"], &[]);
        assert_eq!(out.status.code(), Some(1));
        assert_eq!(
            stderr(&out),
            format!(
                "ordin: error: pkgs/app.ordin: none of its signers is granted every name it is listed under: key {} isn't granted \"app\"\n",
                public(d, "alice")
            )
        );
        pack(d, "libz", "1");
        ok(&publish(d, &["pkgs/libz.ordin"], &[]));
        // The same grants again, as text: `targets` is renewed.
        let out = set_grants(d, &[]);
        ok(&out);
        let text = stdout(&out);
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(
            lines,
            [
                format!("set grants {second} (1 namespace) in repo").as_str(),
                "unchanged; targets renewed",
                "metadata: targets 3, index 4, snapshot 4, timestamp 4",
            ]
        );
        // And back: a change says what the grants were.
        grant(d, "alice", "\"*\"");
        let out = set_grants(d, &[]);
        ok(&out);
        assert_eq!(
            stdout(&out).lines().nth(1).unwrap(),
            format!("before: {second}")
        );
        std::thread::sleep(std::time::Duration::from_millis(1100));
        ok(&publish(d, &["pkgs/app.ordin"], &[]));
    }

    #[test]
    fn grants_need_the_targets_key_and_a_good_file() {
        let dir = fixture();
        let d = dir.path();
        ok(&init(d, &[]));
        let mut args = vec![
            "repo",
            "grants",
            "repo",
            "grants.toml",
            "--targets-key",
            "root",
            "--json",
        ];
        args.extend(ONLINE);
        let out = ordin(d, &args);
        assert_eq!(out.status.code(), Some(1));
        assert_eq!(
            json(&out)["error"],
            "the targets key given isn't one the repository trusts for targets"
        );
        // A grants file that breaks a rule says where, before any key is
        // loaded or anything is made.
        fs::write(
            d.join("bad.toml"),
            "[namespace.x]\nprovides = [\"a*b\"]\nkeys = []\n",
        )
        .unwrap();
        let out = ordin(
            d,
            &[
                "repo",
                "grants",
                "repo",
                "bad.toml",
                "--targets-key",
                "missing",
                "--index-key",
                "missing",
                "--snapshot-key",
                "missing",
                "--timestamp-key",
                "missing",
            ],
        );
        assert_eq!(out.status.code(), Some(1));
        assert!(
            stderr(&out).starts_with("ordin: error: bad.toml: "),
            "{}",
            stderr(&out)
        );
        fs::write(d.join("binary.toml"), b"\xff").unwrap();
        let out = ordin(
            d,
            &[
                "repo",
                "init",
                "new",
                "--grants",
                "binary.toml",
                "--root-key",
                "missing",
                "--targets-key",
                "missing",
                "--index-key",
                "missing",
                "--snapshot-key",
                "missing",
                "--timestamp-key",
                "missing",
            ],
        );
        assert_eq!(out.status.code(), Some(1));
        assert_eq!(
            stderr(&out),
            "ordin: error: binary.toml: isn't UTF-8 text\n"
        );
        assert!(!d.join("new").exists());
    }

    #[test]
    fn keyless_packages_are_checked_against_the_trusted_root() {
        const IDENTITY: &str =
            "https://github.com/yoxela/ordin/.github/workflows/ci.yml@refs/pull/45/merge";
        const ISSUER: &str = "https://token.actions.githubusercontent.com";
        let dir = fixture();
        let d = dir.path();
        fs::write(
            d.join("grants.toml"),
            format!(
                "[namespace.ci]\nprovides = [\"*\"]\nidentities = [{{ identity = \"{IDENTITY}\", issuer = \"{ISSUER}\" }}]\n"
            ),
        )
        .unwrap();
        ok(&init(d, &[]));
        fs::write(
            d.join("keyless.ordin"),
            include_bytes!("../../ordin-archive/tests/data/keyless.ordin"),
        )
        .unwrap();
        fs::write(
            d.join("staging.json"),
            sigstore_verify::trust_root::SIGSTORE_STAGING_TRUSTED_ROOT,
        )
        .unwrap();
        std::thread::sleep(std::time::Duration::from_millis(1100));
        let out = publish(d, &["keyless.ordin"], &["--trusted-root", "staging.json"]);
        assert_eq!(out.status.code(), Some(1));
        assert!(
            stderr(&out).starts_with(&format!(
                "ordin: error: keyless.ordin: none of its signers is granted every name it is listed under: {IDENTITY} from {ISSUER}: its bundle doesn't verify: "
            )),
            "{}",
            stderr(&out)
        );
        // A file that isn't a trusted root is refused before any key is
        // loaded.
        let out = publish(d, &["keyless.ordin"], &["--trusted-root", "grants.toml"]);
        assert_eq!(out.status.code(), Some(1));
        assert!(
            stderr(&out).starts_with("ordin: error: grants.toml"),
            "{}",
            stderr(&out)
        );
        ok(&publish(d, &["keyless.ordin"], &[]));
    }

    /// Every file below `dir`, by path, with its bytes.
    fn files(dir: &Path) -> std::collections::BTreeMap<String, Vec<u8>> {
        fn walk(dir: &Path, base: &Path, out: &mut std::collections::BTreeMap<String, Vec<u8>>) {
            for entry in fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    walk(&path, base, out);
                } else {
                    let name = path.strip_prefix(base).unwrap().display().to_string();
                    out.insert(name, fs::read(&path).unwrap());
                }
            }
        }
        let mut out = std::collections::BTreeMap::new();
        walk(dir, dir, &mut out);
        out
    }

    #[test]
    fn gc_removes_what_no_kept_snapshot_reaches() {
        let dir = fixture();
        let d = dir.path();
        let made = init(d, &["--json"]);
        ok(&made);
        let first = json(&made)["snapshot"].as_str().unwrap().to_owned();
        std::thread::sleep(std::time::Duration::from_millis(1100));
        let out = publish(d, &["pkgs/app.ordin"], &["--json"]);
        ok(&out);
        let current = json(&out)["snapshot"].as_str().unwrap().to_owned();
        let before = files(&d.join("repo"));

        // By default both snapshots are within the window.
        let out = ordin(d, &["repo", "gc", "repo", "--dry-run", "--json"]);
        ok(&out);
        let c = json(&out);
        assert_eq!(c["kept"], serde_json::json!([current, first]));
        assert_eq!(c["removed"], serde_json::json!([]));
        assert_eq!(c["dry_run"], true);
        let out = ordin(d, &["repo", "gc", "repo", "--dry-run"]);
        ok(&out);
        assert!(
            stdout(&out).contains(&format!(
                "\nkept snapshots: {current} (current), {first}\nwould remove snapshots: none\n"
            )),
            "{}",
            stdout(&out)
        );

        // With no window and no grace, the first goes, with the shards the
        // publish replaced.
        let gc = |extra: &[&str]| {
            let mut args = vec!["repo", "gc", "repo", "--window", "0", "--grace", "0"];
            args.extend(extra);
            ordin(d, &args)
        };
        let out = gc(&["--dry-run", "--json"]);
        ok(&out);
        let c = json(&out);
        assert_eq!(files(&d.join("repo")), before);
        assert_eq!(c["repository"], "repo");
        assert_eq!(c["current"], current.as_str());
        assert_eq!(c["kept"], serde_json::json!([current]));
        assert_eq!(c["removed"], serde_json::json!([first]));
        assert_eq!(c["waiting"], serde_json::json!([]));
        assert_eq!(c["snapshots"]["removed"], 1);
        let shards = c["objects"]["removed"].as_u64().unwrap();
        assert!(shards >= 1, "{c}");
        assert_eq!(c["chunks"]["removed"], 0);
        assert_eq!(c["objects"]["waiting"], 0);
        let size = c["snapshots"]["removed_bytes"].as_u64().unwrap()
            + c["objects"]["removed_bytes"].as_u64().unwrap();

        let out = gc(&["--dry-run"]);
        ok(&out);
        let shown = |n: u64| {
            if n < 1024 {
                format!("{n} B")
            } else {
                format!("{:.1} KiB", n as f64 / 1024.0)
            }
        };
        let plural = if shards == 1 { "object" } else { "objects" };
        assert_eq!(
            stdout(&out),
            format!(
                "repository repo\nkept snapshots: {current} (current)\nwould remove snapshots: {first}\nwould remove 1 index file, {shards} {plural} and 0 chunks, {}\nleft until older than the grace: 0 index files, 0 objects and 0 chunks, 0 B\n",
                shown(size)
            )
        );
        assert_eq!(files(&d.join("repo")), before);

        let out = gc(&[]);
        ok(&out);
        assert!(
            stdout(&out).contains(&format!(
                "\nremoved snapshots: {first}\nremoved 1 index file, "
            )),
            "{}",
            stdout(&out)
        );
        let after = files(&d.join("repo"));
        assert_eq!(
            before.len() - after.len(),
            usize::try_from(shards).unwrap() + 1
        );
        // Nothing is left to remove, and the repository is published to as
        // before.
        let out = gc(&[]);
        ok(&out);
        assert!(
            stdout(&out).contains(
                "\nremoved snapshots: none\nremoved 0 index files, 0 objects and 0 chunks, 0 B\n"
            ),
            "{}",
            stdout(&out)
        );
        std::thread::sleep(std::time::Duration::from_millis(1100));
        pack(d, "lib", "1.0");
        ok(&publish(d, &["pkgs/lib.ordin"], &[]));

        // Only a repository is collected.
        let out = ordin(d, &["repo", "gc", "pkgs"]);
        assert_eq!(out.status.code(), Some(1));
        assert!(
            stderr(&out).contains("pkgs")
                && stderr(&out).contains("isn't a repository: it has no metadata/1.root.json"),
            "{}",
            stderr(&out)
        );
        let out = ordin(d, &["repo", "gc", "pkgs", "--json"]);
        assert_eq!(out.status.code(), Some(1));
        assert!(
            json(&out)["error"]
                .as_str()
                .unwrap()
                .contains("isn't a repository")
        );
    }

    /// The first regular file below `dir`, in name order.
    fn first_file(dir: &Path) -> PathBuf {
        let mut entries: Vec<PathBuf> = fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        entries.sort();
        let first = entries.into_iter().next().unwrap();
        if first.is_dir() {
            first_file(&first)
        } else {
            first
        }
    }

    /// The pin of `repo`'s first root.
    fn pin(d: &Path) -> String {
        ordin_repo::RootPin::of(&fs::read(d.join("repo/metadata/1.root.json")).unwrap()).to_string()
    }

    #[test]
    fn verify_checks_a_repository_as_a_host_would() {
        let dir = fixture();
        let d = dir.path();
        ok(&init(d, &[]));
        std::thread::sleep(std::time::Duration::from_millis(1100));
        ok(&publish(d, &["pkgs/app.ordin"], &[]));
        let pin = pin(d);
        let verify = |extra: &[&str]| {
            let mut args = vec!["repo", "verify", "repo", "--root", &pin];
            args.extend(extra);
            ordin(d, &args)
        };
        let out = verify(&[]);
        ok(&out);
        let text = stdout(&out);
        assert!(text.starts_with("verified repository repo\n"), "{text}");
        assert!(text.contains(&format!("\nroot {pin}\n")), "{text}");
        assert!(
            text.contains(": 1 package checked, under 1 namespace\n"),
            "{text}"
        );
        assert!(
            text.contains("\nversions: root 1, targets 1, snapshot 2, timestamp 2\n"),
            "{text}"
        );
        assert!(!text.contains("trusted state"), "{text}");
        assert_eq!(stderr(&out), "");

        // JSON, with the state kept.
        let out = verify(&["--json", "--state", "trust"]);
        ok(&out);
        let j = json(&out);
        assert_eq!(j["packages"], 1);
        assert_eq!(j["root"], pin.as_str());
        assert_eq!(j["state"], "trust");
        assert_eq!(j["stale"], serde_json::json!([]));
        assert_eq!(j["versions"]["timestamp"], 2);
        assert!(d.join("trust/pin").is_file());
        assert_eq!(j["contents"], serde_json::Value::Null);

        // A deep check also reads everything a host would install.
        let out = verify(&["--deep"]);
        ok(&out);
        let text = stdout(&out);
        assert!(text.contains("\ncontents: "), "{text}");
        assert!(text.contains(" chunk"), "{text}");
        let out = verify(&["--deep", "--json"]);
        ok(&out);
        let contents = &json(&out)["contents"];
        assert_eq!(contents["trees"], 1, "{contents}");
        assert!(contents["files"].as_u64().unwrap() >= 1, "{contents}");
        assert!(contents["chunks"].as_u64().unwrap() >= 1, "{contents}");
        // A changed chunk is refused by it, and only by it.
        let chunk = first_file(&d.join("repo/chunks"));
        let good = fs::read(&chunk).unwrap();
        let mut bad = good.clone();
        *bad.last_mut().unwrap() ^= 1;
        fs::write(&chunk, &bad).unwrap();
        ok(&verify(&[]));
        let out = verify(&["--deep"]);
        assert_eq!(out.status.code(), Some(1));
        assert!(stderr(&out).contains("chunks/"), "{}", stderr(&out));
        fs::write(&chunk, &good).unwrap();
        ok(&verify(&["--deep"]));

        // The kept state is for this root only.
        let other = format!("sha256:{}", "0".repeat(64));
        let out = ordin(
            d,
            &[
                "repo", "verify", "repo", "--root", &other, "--state", "trust",
            ],
        );
        assert_eq!(out.status.code(), Some(1));
        assert!(
            stderr(&out).contains("remove the directory"),
            "{}",
            stderr(&out)
        );
        // Without it, the wrong root trusts nothing.
        let out = ordin(d, &["repo", "verify", "repo", "--root", &other, "--json"]);
        assert_eq!(out.status.code(), Some(1));
        assert!(
            json(&out)["error"]
                .as_str()
                .unwrap()
                .contains("no root version of the repository is the pinned root"),
            "{}",
            stdout(&out)
        );
        // A pin is sha256: and 64 lowercase hex digits.
        let out = ordin(d, &["repo", "verify", "repo", "--root", "9f2c"]);
        assert_eq!(out.status.code(), Some(2));
        assert!(
            stderr(&out).contains("isn't a root pin"),
            "{}",
            stderr(&out)
        );

        // The grants change: the snapshot's package is refused.
        grant(d, "alice", "\"other\"");
        ok(&ordin(
            d,
            &[
                "repo",
                "grants",
                "repo",
                "grants.toml",
                "--targets-key",
                "targets",
                "--index-key",
                "index",
                "--snapshot-key",
                "snapshot",
                "--timestamp-key",
                "timestamp",
            ],
        ));
        let out = verify(&["--state", "trust"]);
        assert_eq!(out.status.code(), Some(1));
        assert!(
            stderr(&out).contains("none of its signers is granted every name it is listed under"),
            "{}",
            stderr(&out)
        );
    }

    /// Runs `ordin repo` with `args` as [`run_trusting`] does.
    fn trusting(d: &Path, ca: &Ca, args: &[&str]) -> Output {
        run_trusting(d, ca, &[&["repo"][..], args].concat())
    }

    /// Runs `ordin` with `args` on a system that trusts `ca`, with a
    /// proxy in its environment that isn't there.
    fn run_trusting(d: &Path, ca: &Ca, args: &[&str]) -> Output {
        fs::write(d.join("ca.pem"), pem("CERTIFICATE", &ca.der())).unwrap();
        Command::new(env!("CARGO_BIN_EXE_ordin"))
            .current_dir(d)
            .env("SSL_CERT_FILE", d.join("ca.pem"))
            .env_remove("SSL_CERT_DIR")
            .env("HTTPS_PROXY", "http://127.0.0.1:1")
            .env("ALL_PROXY", "http://127.0.0.1:1")
            .args(args)
            .output()
            .unwrap()
    }

    /// Runs `ordin repo verify` with `args` as [`trusting`] does.
    fn verify_at(d: &Path, ca: &Ca, args: &[&str]) -> Output {
        trusting(d, ca, &[&["verify", "--root", &pin(d)][..], args].concat())
    }

    #[test]
    fn verify_checks_a_repository_over_https() {
        let dir = fixture();
        let d = dir.path();
        ok(&init(d, &[]));
        std::thread::sleep(std::time::Duration::from_millis(1100));
        ok(&publish(d, &["pkgs/app.ordin"], &[]));
        let ca = Ca::new();
        let server = Server::directory(&ca, d.join("repo"));
        let url = server.url();

        let out = verify_at(d, &ca, &[&url, "--deep", "--download-dir", "downloads"]);
        ok(&out);
        assert_eq!(stderr(&out), "");
        let text = stdout(&out);
        assert!(
            text.starts_with(&format!("verified repository {url}\n")),
            "{text}"
        );
        assert!(text.contains("\ncontents: "), "{text}");
        assert!(d.join("downloads/objects/blake3").is_dir());
        // Run again, it fetches metadata only.
        let before = server.requests().len();
        ok(&verify_at(
            d,
            &ca,
            &[&url, "--deep", "--download-dir", "downloads"],
        ));
        let requests = server.requests();
        assert!(requests.len() > before);
        for request in &requests[before..] {
            let top = request.path.split('/').next().unwrap();
            assert!(["metadata", "snapshots"].contains(&top), "{request:?}");
            assert_eq!((request.from, request.before > 0), (None, true));
        }

        // A mirror that has nothing is timed, and tried last: so never.
        let gone = Server::start(&ca, |_| Reply::status(404));
        let out = verify_at(d, &ca, &[&gone.url(), "--mirror", &url, "--json"]);
        ok(&out);
        assert_eq!(json(&out)["repository"], gone.url());
        assert_eq!(json(&out)["packages"], 1);
        assert_eq!(json(&out)["passed_over"], serde_json::json!([]));
        assert_eq!(gone.requests().len(), 1);
        let out = verify_at(d, &ca, &[&gone.url()]);
        assert_eq!(out.status.code(), Some(1));

        // The system's CAs are what is trusted.
        let out = verify_at(d, &Ca::new(), &[&url]);
        assert_eq!(out.status.code(), Some(1));
        assert!(stderr(&out).contains("certificate"), "{}", stderr(&out));
    }

    #[test]
    fn verify_takes_only_an_https_url_or_a_directory() {
        let dir = fixture();
        let d = dir.path();
        ok(&init(d, &[]));
        let ca = Ca::new();
        for (args, why) in [
            (
                &["http://a.example/"][..],
                "http://a.example/: isn't an https:// or oci:// URL",
            ),
            (
                &["https://me:secret@a.example/"],
                "https://a.example/: a repository's URL can't hold a user or password",
            ),
            (&["https://"], "the repository's URL: empty host"),
            (
                &["https://a.example/", "--mirror", "https://a.example"],
                "https://a.example/: is given twice",
            ),
            (
                &["repo", "--mirror", "https://a.example/"],
                "repo: is a directory's path; --mirror and --download-dir are for a repository at a URL",
            ),
            (
                &["repo", "--download-dir", "x"],
                "repo: is a directory's path; --mirror and --download-dir are for a repository at a URL",
            ),
        ] {
            let out = verify_at(d, &ca, args);
            assert_eq!(out.status.code(), Some(1), "{args:?}");
            assert_eq!(stderr(&out), format!("ordin: error: {why}\n"), "{args:?}");
        }
        // A path that only looks like a URL, or isn't text, is a path.
        for at in [
            &b"./https://a"[..],
            b"1x://a",
            b"a b://a",
            b"://a",
            b"re\xffpo",
        ] {
            let out = Command::new(env!("CARGO_BIN_EXE_ordin"))
                .current_dir(d)
                .args(["repo", "verify", "--json", "--root", &pin(d)])
                .arg(std::ffi::OsStr::from_bytes(at))
                .output()
                .unwrap();
            let error = json(&out)["error"].as_str().unwrap().to_owned();
            assert!(
                error.starts_with("no root version of the repository is the pinned root"),
                "{error}"
            );
        }
    }

    /// A registry that only `someone` with the password `secret` may use.
    fn registry(ca: &Ca) -> Fake {
        let sha256 = |bytes: &[u8]| {
            let id = ordin_archive::BlobId::of(bytes);
            id.sha256.to_string()["sha256:".len()..].to_owned()
        };
        let fake = Fake::start(ca, sha256, |_| None);
        fake.store.lock().unwrap().authorization = Some("Basic c29tZW9uZTpzZWNyZXQ=".to_owned());
        fake
    }

    /// Writes `bytes` as `password`, a file with `mode`.
    fn password(d: &Path, bytes: &[u8], mode: u32) {
        let path = d.join("password");
        fs::write(&path, bytes).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
    }

    /// The flags that say who pushes.
    const SOMEONE: [&str; 4] = [
        "--registry-user",
        "someone",
        "--registry-password-file",
        "password",
    ];

    #[test]
    fn a_repository_is_pushed_to_a_registry_and_checked_there() {
        let dir = fixture();
        let d = dir.path();
        ok(&init(d, &[]));
        let ca = Ca::new();
        let fake = registry(&ca);
        let url = fake.url();
        password(d, b"secret\r\n", 0o600);
        let push = |extra: &[&str]| {
            trusting(
                d,
                &ca,
                &[&["push", "repo", &url][..], &SOMEONE, extra].concat(),
            )
        };

        let out = push(&["--json"]);
        ok(&out);
        let first = json(&out);
        assert_eq!(first["repository"], "repo");
        assert_eq!(first["registry"], format!("{url}/"));
        assert_eq!(first["timestamp"], 1);
        let none = serde_json::json!({"written": 0, "reused": 0});
        assert_eq!(first["packages"], none);
        // The snapshot, grants, targets, index, snapshot, root and
        // timestamp.
        let seven = serde_json::json!({"written": 7, "reused": 0});
        assert_eq!(first["files"], seven);
        assert!(first["blobs"]["written"].as_u64().unwrap() > 256);
        assert!(first["bytes"].as_u64().unwrap() > 1000);

        // Again, as text: nothing new.
        let out = push(&[]);
        ok(&out);
        assert_eq!(stderr(&out), "");
        let snapshot = first["snapshot"].as_str().unwrap();
        assert_eq!(
            stdout(&out),
            format!(
                "pushed snapshot {snapshot} of repo to {url}/\n0 packages pushed, 0 already there; 0 files pushed, 7 already there\n0 blobs pushed, 0 already there, 0 B\nmetadata: timestamp 1\n"
            )
        );

        // Publishing can push too.
        std::thread::sleep(std::time::Duration::from_millis(1100));
        let publish = |extra: &[&str]| {
            let args = [
                &["publish", "repo", "pkgs/app.ordin", "--oci", &url][..],
                &ONLINE,
                &SOMEONE,
                extra,
            ];
            trusting(d, &ca, &args.concat())
        };
        let out = publish(&["--json"]);
        ok(&out);
        let published = json(&out);
        assert_eq!(published["total"], 1);
        assert_eq!(published["pushed"]["snapshot"], published["snapshot"]);
        assert_eq!(published["pushed"]["packages"]["written"], 1);
        std::thread::sleep(std::time::Duration::from_millis(1100));
        let out = publish(&[]);
        ok(&out);
        let text = stdout(&out);
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines[4], "metadata: index 3, snapshot 3, timestamp 3");
        assert!(lines[5].starts_with("pushed snapshot "), "{text}");
        assert!(
            lines[6].starts_with("0 packages pushed, 1 already there; "),
            "{text}"
        );
        assert_eq!(lines.len(), 9, "{text}");

        // A host reads it from there, with the password (ORD-322).
        let out = verify_at(d, &ca, &[&[&url, "--deep"][..], &SOMEONE].concat());
        ok(&out);
        assert_eq!(stderr(&out), "");
        let out = verify_at(d, &ca, &[&url]);
        assert_eq!(out.status.code(), Some(1));
        assert!(
            stderr(&out).contains("the registry wants credentials"),
            "{}",
            stderr(&out)
        );
        fake.store.lock().unwrap().authorization = None;
        let out = verify_at(d, &ca, &[&url, "--deep", "--json"]);
        ok(&out);
        assert_eq!(json(&out)["repository"], url);
        assert_eq!(json(&out)["packages"], 1);
        let files = Server::directory(&ca, d.join("repo"));
        ok(&verify_at(d, &ca, &[&files.url(), "--mirror", &url]));
        // What isn't pushed is said so.
        std::thread::sleep(std::time::Duration::from_millis(1100));
        let out = self::publish(d, &[], &["--json"]);
        ok(&out);
        assert_eq!(json(&out)["pushed"], Value::Null);
    }

    /// Writes `bytes` as the file `name`, which only its owner may read.
    fn secret(d: &Path, name: &str, bytes: &str) {
        fs::write(d.join(name), bytes).unwrap();
        fs::set_permissions(d.join(name), fs::Permissions::from_mode(0o600)).unwrap();
    }

    #[test]
    fn verify_tells_the_repositorys_own_server_who_asks() {
        let dir = fixture();
        let d = dir.path();
        ok(&init(d, &[]));
        let ca = Ca::new();
        let repo = d.join("repo");
        // It wants a token, a certificate, or both, as its path says.
        let server = Server::start(&ca, move |r| {
            let (wants, path) = r.path.split_once('/').unwrap();
            let token = r.authorization.as_deref() == Some("Bearer secret-token");
            let known = match wants {
                "token" => token && !r.certificate,
                "certificate" => r.certificate && r.authorization.is_none(),
                _ => token && r.certificate,
            };
            if !known {
                return Reply::status(401);
            }
            match fs::read(repo.join(path)) {
                Ok(bytes) => Reply::file(&bytes, r),
                Err(_) => Reply::status(404),
            }
        });
        let mirror = Server::directory(&ca, d.join("repo"));
        let mirror_url = mirror.url();
        secret(d, "token", "secret-token\n");
        let (certificate, key) = certificate(&ca);
        fs::write(d.join("client.pem"), &certificate).unwrap();
        secret(d, "client.key", &key);
        let token = ["--token-file", "token"];
        let certificate = ["--client-cert", "client.pem", "--client-key", "client.key"];
        let both = [&token[..], &certificate].concat();
        for (wants, flags) in [
            ("token", &token[..]),
            ("certificate", &certificate),
            ("both", &both),
        ] {
            let url = format!("{}{wants}/", server.url());
            let out = verify_at(d, &ca, &[&[&url, "--json"][..], flags].concat());
            ok(&out);
            assert_eq!(json(&out)["repository"], url);
            let all = [&[&url, "--mirror", &mirror_url][..], flags].concat();
            ok(&verify_at(d, &ca, &all));
        }
        assert!(mirror.requests().len() >= 3);
        for r in mirror.requests() {
            assert_eq!((r.authorization, r.certificate), (None, false));
        }
        // What it doesn't know it refuses, and the error shows no token.
        secret(d, "token", "wrong-secret");
        let url = format!("{}token/", server.url());
        for (flags, why) in [
            (&token[..], "refuses the credentials it was given"),
            (&[], "wants credentials"),
        ] {
            let out = verify_at(d, &ca, &[&[url.as_str()][..], flags].concat());
            assert_eq!(out.status.code(), Some(1));
            assert!(stderr(&out).contains(why), "{}", stderr(&out));
            assert!(!stderr(&out).contains("wrong-secret"), "{}", stderr(&out));
        }
    }

    #[test]
    fn credentials_that_cant_be_used_are_refused_before_anything_is_asked() {
        let dir = fixture();
        let d = dir.path();
        ok(&init(d, &[]));
        let ca = Ca::new();
        let server = Server::directory(&ca, d.join("repo"));
        let url = server.url();
        let (certificate, key) = certificate(&ca);
        for (name, text) in [
            ("token", "a-token"),
            ("spaced", "wrong secret"),
            ("password", "secret"),
            ("client.pem", &certificate),
            ("client.key", &key),
            ("other.key", &crate::client::certificate(&ca).1),
        ] {
            secret(d, name, text);
        }
        fs::write(d.join("open"), "wrong-secret").unwrap();
        fs::set_permissions(d.join("open"), fs::Permissions::from_mode(0o640)).unwrap();
        let web =
            "--token-file, --client-cert and --client-key are for a web server, at an https:// URL";
        let registry =
            "--registry-user and --registry-password-file are for a registry, at an oci:// URL";
        let nowhere = "repo: is a directory's path; credentials are for a repository at a URL";
        let token = ["--token-file", "token"];
        let client = ["--client-cert", "client.pem", "--client-key", "client.key"];
        for (at, flags, why) in [
            ("oci://localhost/acme/repo", &token[..], web),
            ("oci://localhost/acme/repo", &client, web),
            (&url, &SOMEONE, registry),
            ("repo", &token, nowhere),
            ("repo", &client, nowhere),
            ("repo", &SOMEONE, nowhere),
            (
                &url,
                &["--token-file", "open"],
                "open: a token file must be readable by its owner only, not mode 0640; run chmod 600 open",
            ),
            (
                &url,
                &["--token-file", "spaced"],
                "spaced: a token is one line of ASCII characters without spaces, and not empty",
            ),
            (
                &url,
                &["--token-file", "repo"],
                "repo: a token file must be a regular file",
            ),
            (
                &url,
                &["--client-cert", "client.key", "--client-key", "client.key"],
                "client.key: doesn't hold a certificate in PEM",
            ),
            (
                &url,
                &["--client-cert", "client.pem", "--client-key", "client.pem"],
                "client.pem: doesn't hold one private key in PEM",
            ),
        ] {
            let out = verify_at(d, &ca, &[&[at][..], flags].concat());
            assert_eq!(out.status.code(), Some(1), "{flags:?}");
            assert_eq!(stderr(&out), format!("ordin: error: {why}\n"), "{flags:?}");
        }
        let other = ["--client-cert", "client.pem", "--client-key", "other.key"];
        let out = verify_at(d, &ca, &[&[url.as_str()][..], &other].concat());
        assert_eq!(out.status.code(), Some(1));
        let why = stderr(&out);
        assert!(
            why.contains("the client certificate and its key can't be used together: "),
            "{why}"
        );
        // One flag needs the other.
        for (half, needs) in [
            (&client[..2], "--client-key"),
            (&client[2..], "--client-cert"),
        ] {
            let out = verify_at(d, &ca, &[&[url.as_str()][..], half].concat());
            assert_eq!(out.status.code(), Some(2));
            assert!(stderr(&out).contains(needs), "{}", stderr(&out));
        }
        assert!(server.requests().is_empty());
    }

    #[test]
    fn a_push_that_is_refused_says_why_and_never_shows_the_password() {
        let dir = fixture();
        let d = dir.path();
        ok(&init(d, &[]));
        let before = files(&d.join("repo"));
        let ca = Ca::new();
        let fake = registry(&ca);
        let url = fake.url();
        let refused = |args: &[&str], code: i32, why: &str| {
            let out = trusting(d, &ca, args);
            assert_eq!(out.status.code(), Some(code), "{args:?}");
            let error = stderr(&out);
            assert!(error.contains(why), "{args:?}: {error}");
            assert!(!error.contains("wrong-secret"), "{error}");
            assert_eq!(files(&d.join("repo")), before);
        };
        let push = [&["push", "repo", &url][..], &SOMEONE].concat();
        let publish = [
            &["publish", "repo", "pkgs/app.ordin", "--oci", &url][..],
            &ONLINE,
            &SOMEONE,
        ]
        .concat();
        for args in [&push, &publish] {
            let asked = fake.asked().len();
            // Without a password file.
            let _ = fs::remove_file(d.join("password"));
            refused(args, 1, "password: No such file");
            for (bytes, mode, why) in [
                (&b"secret"[..], 0o640, "must be readable by its owner only"),
                (b"", 0o600, "a password is one line, and not empty"),
                (b"\n", 0o600, "a password is one line, and not empty"),
                (b"a\nb", 0o600, "a password is one line, and not empty"),
                (b"a\xff", 0o600, "password: isn't UTF-8 text"),
                (&[b'a'; (64 << 10) + 1], 0o600, "password: "),
            ] {
                password(d, bytes, mode);
                refused(args, 1, why);
            }
            assert_eq!(fake.asked().len(), asked);
            // With a wrong one, or none.
            password(d, b"wrong-secret", 0o600);
            refused(args, 1, "401");
            let without = &args[..args.len() - SOMEONE.len()];
            refused(without, 1, "401");
            // One flag needs the other.
            refused(&args[..args.len() - 2], 2, "--registry-password-file");
            let file = [without, &SOMEONE[2..]].concat();
            refused(&file, 2, "--registry-user");
        }
        let idle = [&["publish", "repo"][..], &ONLINE, &SOMEONE].concat();
        refused(
            &idle,
            1,
            "--registry-user is for the registry that --oci gives",
        );
        refused(
            &["push", "repo", "https://a.example/"],
            1,
            "https://a.example/: isn't an oci:// URL",
        );
        refused(&["push", "nowhere", &url], 1, "nowhere");
    }

    #[test]
    fn a_snapshot_published_but_not_pushed_is_said_so() {
        let dir = fixture();
        let d = dir.path();
        ok(&init(d, &[]));
        std::thread::sleep(std::time::Duration::from_millis(1100));
        let ca = Ca::new();
        // It can be asked, but not written to.
        let sha256 = |_: &[u8]| String::new();
        let fake = Fake::start(&ca, sha256, |r| {
            (r.method == "POST").then(|| Reply::status(403))
        });
        let url = fake.url();
        let args = [
            &["publish", "repo", "pkgs/app.ordin", "--oci", &url][..],
            &ONLINE,
        ];
        let out = trusting(d, &ca, &args.concat());
        assert_eq!(out.status.code(), Some(1));
        let error = stderr(&out);
        assert!(error.starts_with("ordin: error: snapshot "), "{error}");
        assert!(
            error.contains(" was published to repo, but not pushed; finish with ordin repo push: "),
            "{error}"
        );
        assert!(error.contains("403"), "{error}");
        assert!(fake.asked().iter().any(|(method, _)| method == "POST"));
        assert_eq!(host(d)["packages"], 1);
    }

    /// Runs `ordin repo sign DRAFT --key KEY --yes` with `extra`.
    fn sign_draft(d: &Path, draft: &str, key: &str, extra: &[&str]) -> Output {
        let mut args = vec!["repo", "sign", draft, "--key", key, "--yes"];
        args.extend(extra);
        ordin(d, &args)
    }

    /// Runs `ordin repo apply repo DRAFTS` with the online keys `online`.
    fn apply_drafts(d: &Path, drafts: &[&str], online: [&str; 3], extra: &[&str]) -> Output {
        let mut args = vec!["repo", "apply", "repo"];
        args.extend(drafts);
        let [index, snapshot, timestamp] = online;
        args.extend([
            "--index-key",
            index,
            "--snapshot-key",
            snapshot,
            "--timestamp-key",
            timestamp,
        ]);
        args.extend(extra);
        ordin(d, &args)
    }

    /// Runs `ordin repo publish repo FILES` with the online keys `online`.
    fn publish_with(d: &Path, files: &[&str], online: [&str; 3]) -> Output {
        let mut args = vec!["repo", "publish", "repo"];
        args.extend(files);
        let [index, snapshot, timestamp] = online;
        args.extend([
            "--index-key",
            index,
            "--snapshot-key",
            snapshot,
            "--timestamp-key",
            timestamp,
        ]);
        ordin(d, &args)
    }

    /// Checks `repo` as a host would, from its first root.
    fn host(d: &Path) -> Value {
        let out = ordin(d, &["repo", "verify", "repo", "--root", &pin(d), "--json"]);
        ok(&out);
        json(&out)
    }

    #[test]
    fn offline_keys_sign_drafts_one_at_a_time_up_to_their_thresholds() {
        let dir = fixture();
        let d = dir.path();
        for name in ["root2", "root3", "targets2", "snapshot2", "index2"] {
            ok(&ordin(d, &["key", "generate", name, "--no-passphrase"]));
        }
        let made = init(
            d,
            &[
                "--root-key",
                "root2",
                "--root-key",
                "root3",
                "--root-threshold",
                "2",
                "--targets-key",
                "targets2",
                "--targets-threshold",
                "2",
                "--json",
            ],
        );
        ok(&made);
        let made = json(&made);
        let roots: Vec<String> = ["root", "root2", "root3"].map(|k| public(d, k)).into();
        assert_eq!(made["keys"]["root"], serde_json::json!(roots));
        assert_eq!(made["thresholds"]["root"], 2);
        assert_eq!(made["thresholds"]["targets"], 2);
        // A threshold above the keys is refused.
        let out = ordin(
            d,
            &[
                "repo",
                "init",
                "other",
                "--grants",
                "grants.toml",
                "--root-key",
                "root",
                "--root-threshold",
                "2",
                "--targets-key",
                "targets",
                "--index-key",
                "index",
                "--snapshot-key",
                "snapshot",
                "--timestamp-key",
                "timestamp",
            ],
        );
        assert_eq!(out.status.code(), Some(1));
        assert!(
            stderr(&out).ends_with("needs 2 signatures, but has only 1 key\n"),
            "{}",
            stderr(&out)
        );
        // Grants on one machine need the targets threshold too.
        let out = set_grants(d, &[]);
        assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
        ok(&set_grants(d, &["--targets-key", "targets2"]));
        std::thread::sleep(std::time::Duration::from_millis(1100));
        ok(&publish(d, &["pkgs/app.ordin"], &[]));
        assert_eq!(host(d)["packages"], 1);

        // A new root with a new snapshot key, drafted without any secret key.
        let out = ordin(
            d,
            &[
                "repo",
                "root",
                "repo",
                "--out",
                "root.draft",
                "--snapshot-key",
                "snapshot2.pub",
                "--json",
            ],
        );
        ok(&out);
        let drafted = json(&out);
        assert_eq!(drafted["role"], "root");
        assert_eq!(drafted["version"], 2);
        assert_eq!(drafted["signatures"], 0);
        assert_eq!(drafted["draft"], "root.draft");
        assert_eq!(drafted["contents"]["root"]["threshold"], 2);
        assert_eq!(drafted["contents"]["snapshot"], public(d, "snapshot2"));
        let again = ordin(d, &["repo", "root", "repo", "--out", "root.draft"]);
        assert_eq!(again.status.code(), Some(1));
        assert!(
            stderr(&again).contains("root.draft: File exists"),
            "{}",
            stderr(&again)
        );
        // A secret key file isn't a public one.
        let out = ordin(
            d,
            &["repo", "root", "repo", "--out", "x", "--root-key", "root2"],
        );
        assert_eq!(out.status.code(), Some(1));
        assert!(!d.join("x").exists());

        // Signing asks first, and a script must say --yes.
        let before = fs::read(d.join("root.draft")).unwrap();
        let out = ordin(d, &["repo", "sign", "root.draft", "--key", "root"]);
        assert_eq!(out.status.code(), Some(1));
        assert!(stderr(&out).contains("give --yes"), "{}", stderr(&out));
        assert_eq!(fs::read(d.join("root.draft")).unwrap(), before);
        let out = sign_draft(d, "root.draft", "root", &["--json"]);
        ok(&out);
        let signed = json(&out);
        assert_eq!(signed["signatures"], 1);
        assert_eq!(signed["key"], public(d, "root"));
        let out = sign_draft(d, "root.draft", "root", &[]);
        assert_eq!(out.status.code(), Some(1));
        assert!(stderr(&out).contains("already"), "{}", stderr(&out));
        let out = sign_draft(d, "root.draft", "root", &["--grants", "grants.toml"]);
        assert_eq!(out.status.code(), Some(1));
        assert!(
            stderr(&out).contains("a root draft lists no grants"),
            "{}",
            stderr(&out)
        );
        // One signature of a threshold of two isn't enough.
        let online = ["index", "snapshot2", "timestamp"];
        let out = apply_drafts(d, &["root.draft"], online, &[]);
        assert_eq!(out.status.code(), Some(1));
        assert!(
            stderr(&out).contains("isn't signed by enough keys"),
            "{}",
            stderr(&out)
        );
        let out = sign_draft(d, "root.draft", "root3", &[]);
        ok(&out);
        let text = stdout(&out);
        assert!(
            text.starts_with(&format!(
                "signed root.draft with {}\nroot version 2, expires ",
                public(d, "root3")
            )),
            "{text}"
        );
        assert!(text.contains("root: 2 of 3 keys must sign\n"), "{text}");
        assert!(
            text.contains(&format!("  key {} (signed)\n", public(d, "root3"))),
            "{text}"
        );
        assert!(
            text.contains(&format!("  key {}\n", public(d, "root2"))),
            "{text}"
        );
        assert!(text.ends_with("2 signatures\n"), "{text}");
        // The old snapshot key is no longer trusted.
        let out = apply_drafts(d, &["root.draft"], ["index", "snapshot", "timestamp"], &[]);
        assert_eq!(out.status.code(), Some(1));
        assert!(
            stderr(&out).contains("snapshot key given"),
            "{}",
            stderr(&out)
        );
        let out = apply_drafts(d, &["root.draft"], online, &["--json"]);
        ok(&out);
        let applied = json(&out);
        assert_eq!(
            applied["root"],
            serde_json::json!({"before": 1, "after": 2})
        );
        assert_eq!(
            applied["targets"],
            serde_json::json!({"before": 2, "after": 2})
        );
        let checked = host(d);
        assert_eq!(
            (
                checked["versions"]["root"].clone(),
                checked["packages"].clone()
            ),
            (2.into(), 1.into())
        );
        // Publishing goes on with the new snapshot key.
        std::thread::sleep(std::time::Duration::from_millis(1100));
        assert_eq!(publish(d, &[], &[]).status.code(), Some(1));
        // A refused publish has written that second's index file already.
        std::thread::sleep(std::time::Duration::from_millis(1100));
        ok(&publish_with(d, &[], online));

        // New grants and a new index key, in a targets draft.
        pack(d, "tool", "1.0");
        fs::write(
            d.join("grants2.toml"),
            format!(
                "[namespace.alice]\nprovides = [\"app\", \"tool\"]\nkeys = [\"{}\"]\nidentities = [{{ identity = \"https://ci.example/build\\u001b[2J\", issuer = \"https://issuer.example\" }}]\n",
                public(d, "alice")
            ),
        )
        .unwrap();
        let out = ordin(
            d,
            &[
                "repo",
                "targets",
                "repo",
                "--out",
                "targets.draft",
                "--grants",
                "grants2.toml",
                "--index-key",
                "index2.pub",
            ],
        );
        ok(&out);
        let text = stdout(&out);
        assert!(
            text.starts_with("drafted targets version 3 of repo in targets.draft\n"),
            "{text}"
        );
        assert!(
            text.contains(&format!("\nindex: key {}\n", public(d, "index2"))),
            "{text}"
        );
        assert!(
            text.ends_with("sign it with ordin repo sign, then apply it with ordin repo apply\n"),
            "{text}"
        );
        // Its grants are shown, and must be the ones it lists.
        let out = sign_draft(d, "targets.draft", "targets", &[]);
        assert_eq!(out.status.code(), Some(1));
        assert!(stderr(&out).contains("--grants"), "{}", stderr(&out));
        let out = sign_draft(d, "targets.draft", "targets", &["--grants", "grants.toml"]);
        assert_eq!(out.status.code(), Some(1));
        assert!(
            stderr(&out).contains("aren't the grants the draft lists"),
            "{}",
            stderr(&out)
        );
        let out = sign_draft(d, "targets.draft", "targets", &["--grants", "grants2.toml"]);
        ok(&out);
        let text = stdout(&out);
        assert!(
            text.contains("\n  namespace alice: may publish app, tool\n"),
            "{text}"
        );
        assert!(
            text.contains(&format!("\n    key {}\n", public(d, "alice"))),
            "{text}"
        );
        // What the grants say is shown safely for a terminal.
        assert!(
            text.contains("\n    sigstore identity https://ci.example/build\\u{1b}[2J (issuer https://issuer.example)\n"),
            "{text}"
        );
        ok(&sign_draft(
            d,
            "targets.draft",
            "targets2",
            &["--grants", "grants2.toml", "--json"],
        ));
        let online = ["index2", "snapshot2", "timestamp"];
        let out = apply_drafts(d, &["targets.draft"], online, &[]);
        ok(&out);
        let text = stdout(&out);
        assert!(
            text.starts_with(
                "applied drafts to repo\nroot version 2, as it was\ntargets version 2 -> 3\n"
            ),
            "{text}"
        );
        assert_eq!(host(d)["packages"], 1);
        std::thread::sleep(std::time::Duration::from_millis(1100));
        ok(&publish_with(d, &["pkgs/tool.ordin"], online));
        assert_eq!(host(d)["packages"], 2);

        // A draft is read strictly, and something must be applied.
        fs::write(d.join("bad.draft"), b"{}").unwrap();
        let out = apply_drafts(d, &["bad.draft"], online, &["--json"]);
        assert_eq!(out.status.code(), Some(1));
        assert!(
            json(&out)["error"]
                .as_str()
                .unwrap()
                .starts_with("bad.draft: "),
            "{}",
            stdout(&out)
        );
        let out = ordin(
            d,
            &[
                "repo",
                "apply",
                "repo",
                "--index-key",
                "index2",
                "--snapshot-key",
                "snapshot2",
                "--timestamp-key",
                "timestamp",
            ],
        );
        assert_eq!(out.status.code(), Some(2));
    }
}
