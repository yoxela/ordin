// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! `ordin repo init` and `ordin repo publish` (ORD-300), with keys from
//! `ordin key generate` and packages from `ordin pack` and `ordin sign`.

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

    /// A directory with alice's key, a key for each role, and `app`
    /// packed and signed.
    fn fixture() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        fs::create_dir(d.join("pkgs")).unwrap();
        for name in ["alice"].iter().chain(&ROLES) {
            ok(&ordin(d, &["key", "generate", name, "--no-passphrase"]));
        }
        pack(d, "app", "1.0");
        dir
    }

    fn init(d: &Path, extra: &[&str]) -> Output {
        let mut args = vec![
            "repo",
            "init",
            "repo",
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
        for (line, role) in lines[2..].iter().zip(ROLES) {
            assert_eq!(*line, format!("{role} key {}", public(d, role)));
        }
        // A directory that can't be made says why.
        use std::os::unix::fs::PermissionsExt;
        fs::create_dir(d.join("ro")).unwrap();
        fs::set_permissions(d.join("ro"), fs::Permissions::from_mode(0o555)).unwrap();
        if fs::write(d.join("ro/probe"), b"").is_ok() {
            eprintln!("skipped: directory permissions aren't enforced (root?)");
        } else {
            let mut args = vec!["repo", "init", "ro/repo", "--root-key", "root"];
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
        assert!(
            stderr(&out).contains("--targets-key <NAME>"),
            "{}",
            stderr(&out)
        );
        assert!(!d.join("repo").exists());
        // The same key for two roles is refused before anything is made
        // of the repository but its directory.
        let out = ordin(
            d,
            &[
                "repo",
                "init",
                "repo",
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
}
