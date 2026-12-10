// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! `ordin repo init` and `ordin repo publish` (ORD-300), `ordin repo
//! grants` (ORD-301), `ordin repo gc` (ORD-302) and `ordin repo verify`
//! (ORD-310), with keys from `ordin key generate` and packages from
//! `ordin pack` and `ordin sign`.

#[cfg(test)]
mod repo {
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
        for role in ROLES {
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
        assert_eq!(lines.len(), 3 + ROLES.len());
        for (line, role) in lines[3..].iter().zip(ROLES) {
            assert_eq!(*line, format!("{role} key {}", public(d, role)));
        }
        // A directory that can't be made says why.
        use std::os::unix::fs::PermissionsExt;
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
        // The same key for two roles is refused before anything is made
        // of the repository but its directory.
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
}
