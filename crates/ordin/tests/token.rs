// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! Repository keys in a hardware token (ORD-313), with SoftHSM standing in
//! for one: `ordin key generate --pkcs11` and `ordin key public`, and
//! `ordin repo init`, `grants` and `sign` with `pkcs11:` URIs. These tests
//! need SoftHSM's module and `softhsm2-util`, and fail without them:
//! install `softhsm2`, or name its module in `ORDIN_TEST_SOFTHSM`.

#[cfg(test)]
mod token {
    use std::env;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Output};

    use serde_json::Value;

    const MODULE: &str = "/usr/lib/softhsm/libsofthsm2.so";
    const PIN: &str = "1234-ordin";

    /// A directory with its own SoftHSM tokens, and a token labelled
    /// `ordin` whose PIN is in the file `pin`.
    struct Hsm {
        dir: tempfile::TempDir,
        conf: PathBuf,
        module: String,
    }

    impl Hsm {
        fn new() -> Self {
            let module = env::var("ORDIN_TEST_SOFTHSM").unwrap_or_else(|_| MODULE.to_owned());
            assert!(
                Path::new(&module).exists(),
                "SoftHSM's module isn't at {module}: install softhsm2, or name it in ORDIN_TEST_SOFTHSM"
            );
            let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
            let tokens = dir.path().join("tokens");
            fs::create_dir(&tokens).unwrap();
            let conf = dir.path().join("softhsm2.conf");
            fs::write(
                &conf,
                format!(
                    "directories.tokendir = {}\nobjectstore.backend = file\nlog.level = ERROR\n",
                    tokens.display()
                ),
            )
            .unwrap();
            let hsm = Self { dir, conf, module };
            let made = Command::new("softhsm2-util")
                .args(["--init-token", "--free", "--label", "ordin"])
                .args(["--pin", PIN, "--so-pin", "so-5678"])
                .env("SOFTHSM2_CONF", &hsm.conf)
                .output()
                .expect("softhsm2-util is needed: install softhsm2");
            assert!(made.status.success(), "{}", stderr(&made));
            let pin = hsm.d().join("pin");
            fs::write(&pin, format!("{PIN}\n")).unwrap();
            fs::set_permissions(&pin, fs::Permissions::from_mode(0o600)).unwrap();
            fs::create_dir(hsm.d().join("pkgs")).unwrap();
            for name in ["alice", "index", "snapshot", "timestamp"] {
                ok(&hsm.ordin(&["key", "generate", name, "--no-passphrase"]));
            }
            hsm.pack("app");
            fs::write(
                hsm.d().join("grants.toml"),
                format!(
                    "[namespace.alice]\nprovides = [\"*\"]\nkeys = [\"{}\"]\n",
                    public(hsm.d(), "alice")
                ),
            )
            .unwrap();
            hsm
        }

        fn d(&self) -> &Path {
            self.dir.path()
        }

        fn ordin(&self, args: &[&str]) -> Output {
            Command::new(env!("CARGO_BIN_EXE_ordin"))
                .current_dir(self.d())
                .args(args)
                .env("SOFTHSM2_CONF", &self.conf)
                .output()
                .unwrap()
        }

        /// `ordin` with the token's module and PIN file added.
        fn with_token(&self, args: &[&str]) -> Output {
            let mut all = args.to_vec();
            all.extend(["--pkcs11-module", &self.module, "--pin-file", "pin"]);
            self.ordin(&all)
        }

        fn pack(&self, name: &str) {
            let root = self.d().join("trees").join(name);
            fs::create_dir_all(root.join("usr/share").join(name)).unwrap();
            fs::write(root.join("usr/share").join(name).join("README"), "hi\n").unwrap();
            let recipe = self.d().join(format!("{name}.toml"));
            fs::write(
                &recipe,
                format!(
                    "format = 1\n\n[package]\nname = \"{name}\"\nversion = \"1.0\"\narch = \"noarch\"\nsummary = \"A test package\"\nlicense = \"NONE\"\n"
                ),
            )
            .unwrap();
            let out = format!("pkgs/{name}.ordin");
            ok(&self.ordin(&[
                "pack",
                root.to_str().unwrap(),
                "--manifest",
                recipe.to_str().unwrap(),
                "-o",
                &out,
            ]));
            ok(&self.ordin(&["sign", &out, "--key", "alice"]));
        }

        /// Makes a key in the token labelled `label`, of `kind`, with its
        /// public key file `LABEL.pub`; returns its public key.
        fn generate(&self, label: &str, kind: &str) -> String {
            let uri = format!("pkcs11:token=ordin;object={label}");
            let public = format!("{label}.pub");
            let out = self.with_token(&[
                "key", "generate", &public, "--pkcs11", &uri, "--type", kind, "--json",
            ]);
            ok(&out);
            let made = json(&out);
            assert_eq!(made["made"], true);
            assert_eq!(made["token"], uri);
            assert_eq!(made["public"], public);
            made["key"].as_str().unwrap().to_owned()
        }
    }

    const ONLINE: [&str; 6] = [
        "--index-key",
        "index",
        "--snapshot-key",
        "snapshot",
        "--timestamp-key",
        "timestamp",
    ];

    fn stdout(o: &Output) -> String {
        String::from_utf8(o.stdout.clone()).unwrap()
    }

    fn stderr(o: &Output) -> String {
        String::from_utf8(o.stderr.clone()).unwrap()
    }

    fn ok(o: &Output) {
        assert_eq!(o.status.code(), Some(0), "{}", stderr(o));
    }

    fn refused(o: &Output, end: &str) {
        assert_eq!(o.status.code(), Some(1), "{}\n{}", stdout(o), stderr(o));
        assert!(stderr(o).trim_end().ends_with(end), "{}", stderr(o));
    }

    fn json(o: &Output) -> Value {
        serde_json::from_str(&stdout(o)).unwrap()
    }

    fn public(d: &Path, name: &str) -> String {
        let text = fs::read_to_string(d.join(format!("{name}.pub"))).unwrap();
        let hex = text.strip_prefix("ordin-ed25519 ").unwrap().trim_end();
        format!("ed25519:{hex}")
    }

    fn uri(label: &str) -> String {
        format!("pkcs11:token=ordin;object={label}")
    }

    /// Checks the repository as a host would, from its first root.
    fn host(hsm: &Hsm) -> Value {
        let first = fs::read(hsm.d().join("repo/metadata/1.root.json")).unwrap();
        let pin = ordin_repo::RootPin::of(&first).to_string();
        let out = hsm.ordin(&["repo", "verify", "repo", "--root", &pin, "--json"]);
        ok(&out);
        json(&out)
    }

    #[test]
    fn a_repository_is_kept_by_keys_in_a_token() {
        let hsm = Hsm::new();
        let d = hsm.d();
        let root = hsm.generate("root-1", "p256");
        assert!(root.starts_with("ecdsa-p256:"), "{root}");
        let targets = hsm.generate("targets-1", "ed25519");
        assert!(targets.starts_with("ed25519:"), "{targets}");
        let text = fs::read_to_string(d.join("root-1.pub")).unwrap();
        assert_eq!(
            text,
            format!("ordin-ecdsa-p256 {}\n", &root["ecdsa-p256:".len()..])
        );

        let (root_uri, targets_uri) = (uri("root-1"), uri("targets-1"));
        let mut args = vec![
            "repo",
            "init",
            "repo",
            "--grants",
            "grants.toml",
            "--root-key",
            &root_uri,
            "--targets-key",
            &targets_uri,
            "--json",
        ];
        args.extend(ONLINE);
        let out = hsm.with_token(&args);
        ok(&out);
        let made = json(&out);
        assert_eq!(made["keys"]["root"], serde_json::json!([root]));
        assert_eq!(made["keys"]["targets"], serde_json::json!([targets]));
        std::thread::sleep(std::time::Duration::from_millis(1100));
        let mut args = vec!["repo", "publish", "repo", "pkgs/app.ordin"];
        args.extend(ONLINE);
        ok(&hsm.ordin(&args));
        assert_eq!(host(&hsm)["packages"], 1);

        // The grants change with the targets key in the token.
        let mut args = vec![
            "repo",
            "grants",
            "repo",
            "grants.toml",
            "--targets-key",
            &targets_uri,
        ];
        args.extend(ONLINE);
        ok(&hsm.with_token(&args));

        // A new root key in the token, drafted from its public key file,
        // signed by the old root key and the new, both in the token.
        let next = hsm.generate("root-2", "p256");
        let out = hsm.ordin(&[
            "repo",
            "root",
            "repo",
            "--out",
            "root.draft",
            "--root-key",
            "root-2.pub",
            "--json",
        ]);
        ok(&out);
        assert_eq!(
            json(&out)["contents"]["root"]["keys"],
            serde_json::json!([next])
        );
        // A key in a token takes its PIN, not a passphrase.
        let out = hsm.with_token(&[
            "repo",
            "sign",
            "root.draft",
            "--key",
            &root_uri,
            "--yes",
            "--passphrase-file",
            "pin",
        ]);
        refused(
            &out,
            "a key in a token takes its PIN, not a --passphrase-file",
        );
        for label in ["root-1", "root-2"] {
            let key = uri(label);
            let out = hsm.with_token(&[
                "repo",
                "sign",
                "root.draft",
                "--key",
                &key,
                "--yes",
                "--json",
            ]);
            ok(&out);
            let signed = json(&out);
            assert_eq!(
                signed["key"],
                if label == "root-1" { &root } else { &next }.as_str()
            );
        }
        let mut args = vec!["repo", "apply", "repo", "root.draft"];
        args.extend(ONLINE);
        ok(&hsm.ordin(&args));
        // A host that pinned the first root follows to the second.
        let checked = host(&hsm);
        assert_eq!(checked["versions"]["root"], 2, "{checked}");
        assert_eq!(checked["packages"], 1);
    }

    #[test]
    fn token_keys_go_only_where_they_belong() {
        let hsm = Hsm::new();
        hsm.generate("root-1", "ed25519");
        let key = uri("root-1");
        // An online key is a file.
        let out = hsm.with_token(&[
            "repo",
            "init",
            "repo",
            "--grants",
            "grants.toml",
            "--root-key",
            &key,
            "--targets-key",
            &key,
            "--index-key",
            &key,
            "--snapshot-key",
            "snapshot",
            "--timestamp-key",
            "timestamp",
        ]);
        refused(
            &out,
            &format!(
                "{key}: an online role's key is a secret key file; pkcs11: URIs are for root and targets keys"
            ),
        );
        // A URI needs the module, and the module a URI.
        let mut args = vec![
            "repo",
            "init",
            "repo",
            "--grants",
            "grants.toml",
            "--root-key",
            &key,
            "--targets-key",
            "index",
        ];
        args.extend(ONLINE);
        refused(
            &hsm.ordin(&args),
            "a key is a pkcs11: URI, so --pkcs11-module is needed",
        );
        let mut args = vec![
            "repo",
            "init",
            "repo",
            "--grants",
            "grants.toml",
            "--root-key",
            "alice",
            "--targets-key",
            "index",
        ];
        args.extend(ONLINE);
        refused(
            &hsm.with_token(&args),
            "no key is a pkcs11: URI, so --pkcs11-module isn't needed",
        );
        assert!(!hsm.d().join("repo").exists());
        // A URI that could carry a PIN is refused before the module loads.
        let out = hsm.with_token(&[
            "key",
            "public",
            "pkcs11:object=root-1?pin-value=1234",
            "--out",
            "x.pub",
        ]);
        refused(
            &out,
            "a key's PKCS#11 URI takes no query: give the PIN at the prompt or with --pin-file, and the module with --pkcs11-module",
        );
    }

    #[test]
    fn the_pin_is_read_only_from_a_secret_file_or_asked_for() {
        let hsm = Hsm::new();
        let d = hsm.d();
        hsm.generate("k", "p256");
        let key = uri("k");
        let public_with = |pin: &str, out: &str| {
            hsm.ordin(&[
                "key",
                "public",
                &key,
                "--out",
                out,
                "--pkcs11-module",
                &hsm.module,
                "--pin-file",
                pin,
            ])
        };
        let wrong = d.join("wrong");
        fs::write(&wrong, "0000\n").unwrap();
        fs::set_permissions(&wrong, fs::Permissions::from_mode(0o600)).unwrap();
        refused(
            &public_with("wrong", "a.pub"),
            "the token \"ordin\" refused the PIN",
        );
        fs::set_permissions(d.join("pin"), fs::Permissions::from_mode(0o640)).unwrap();
        refused(
            &public_with("pin", "a.pub"),
            "a PIN file must be readable by its owner only, not mode 0640",
        );
        fs::set_permissions(d.join("pin"), fs::Permissions::from_mode(0o600)).unwrap();
        assert!(!d.join("a.pub").exists());
        // Without a PIN file, and no terminal to ask on, nothing is done.
        let out = hsm.ordin(&[
            "key",
            "public",
            &key,
            "--out",
            "a.pub",
            "--pkcs11-module",
            &hsm.module,
        ]);
        refused(
            &out,
            "no terminal to ask for the PIN of the token \"ordin\" on; give it with --pin-file",
        );
    }

    #[test]
    fn a_tokens_public_key_file_is_written_once() {
        let hsm = Hsm::new();
        let d = hsm.d();
        let made = hsm.generate("k", "p256");
        let key = uri("k");
        let out = hsm.with_token(&[
            "key",
            "public",
            &key,
            "--out",
            "again.pub",
            "--comment",
            "root 1",
        ]);
        ok(&out);
        assert_eq!(
            stdout(&out),
            format!("found {made} in the token, as {key}\nwrote again.pub (the public key)\n")
        );
        let text = fs::read_to_string(d.join("again.pub")).unwrap();
        assert_eq!(
            text,
            format!("ordin-ecdsa-p256 {} root 1\n", &made["ecdsa-p256:".len()..])
        );
        let out = hsm.with_token(&["key", "public", &key, "--out", "again.pub"]);
        refused(
            &out,
            "again.pub: already exists; a key file is never replaced",
        );
        let out = hsm.with_token(&["key", "public", &key, "--out", "j.pub", "--json"]);
        ok(&out);
        assert_eq!(
            json(&out),
            serde_json::json!({"key": made, "made": false, "public": "j.pub", "token": key})
        );
        // Making a key whose file exists touches nothing in the token.
        let out = hsm.with_token(&["key", "generate", "j.pub", "--pkcs11", &uri("other")]);
        refused(&out, "j.pub: already exists; a key file is never replaced");
        let out = hsm.with_token(&["key", "public", &uri("other"), "--out", "o.pub"]);
        refused(
            &out,
            "no key on the token is the one pkcs11:token=ordin;object=other names",
        );
        // A label taken already is refused by the token's check.
        let out = hsm.with_token(&["key", "generate", "k2.pub", "--pkcs11", &key]);
        refused(
            &out,
            &format!("the token holds a key with the label or ID {key} gives already"),
        );
        assert!(!d.join("k2.pub").exists());
        // A bad comment is refused before the token is asked.
        let out = hsm.with_token(&[
            "key",
            "generate",
            "c.pub",
            "--pkcs11",
            &uri("c"),
            "--comment",
            " padded",
        ]);
        refused(&out, "a comment can't start or end with a space");
        let out = hsm.with_token(&["key", "public", &uri("c"), "--out", "c.pub"]);
        refused(
            &out,
            "no key on the token is the one pkcs11:token=ordin;object=c names",
        );
        // An Ed25519 key in a token is the default, and text says so.
        let out = hsm.with_token(&["key", "generate", "e.pub", "--pkcs11", &uri("e")]);
        ok(&out);
        let text = stdout(&out);
        assert!(text.starts_with("made ed25519:"), "{text}");
        assert!(
            text.ends_with(&format!(
                " in the token, as {}\nwrote e.pub (the public key)\n",
                uri("e")
            )),
            "{text}"
        );
    }
}
