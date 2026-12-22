// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! `ordin verify --store` (ORD-202), run against stores made with
//! `ordin-store`.

#[cfg(test)]
mod verify_store {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Output};

    use ordin_core::{Arch, Digest};
    use ordin_plan::{Lock, Policy};
    use ordin_store::{RefName, Store, Verity};
    use serde_json::Value;

    fn lock(arch: Arch) -> Lock {
        Lock {
            arch,
            request: Vec::new(),
            snapshot: None,
            policy: Policy::default(),
            packages: Vec::new(),
            choices: Vec::new(),
            soft: Vec::new(),
        }
    }

    /// A system root whose store has two generations, the second current.
    fn root() -> (tempfile::TempDir, Store) {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path().join("var/lib")).unwrap();
        let store =
            Store::create(&dir.path().join("var/lib/ordin"), Verity::WhereSupported).unwrap();
        store
            .new_generation(&lock(Arch::X86_64), None, None)
            .unwrap();
        store
            .new_generation(&lock(Arch::Aarch64), Some(1), None)
            .unwrap();
        store.set_ref(RefName::Current, 2).unwrap();
        (dir, store)
    }

    fn ordin(args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_ordin"))
            .args(args)
            .output()
            .unwrap()
    }

    fn verify(root: &Path, extra: &[&str]) -> Output {
        let root = root.to_str().unwrap();
        let mut args = vec!["verify", "--store", "--root", root];
        args.extend(extra);
        ordin(&args)
    }

    fn json(o: &Output) -> Value {
        serde_json::from_slice(&o.stdout).unwrap()
    }

    fn meta_path(root: &Path, d: &Digest) -> PathBuf {
        let h: String = d.bytes().iter().map(|b| format!("{b:02x}")).collect();
        root.join("var/lib/ordin/objects/meta")
            .join(&h[..2])
            .join(&h[2..])
    }

    #[test]
    fn an_intact_store_exits_0() {
        let (r, _) = root();
        let o = verify(r.path(), &[]);
        assert_eq!(o.status.code(), Some(0));
        let text = String::from_utf8(o.stdout).unwrap();
        assert_eq!(
            text,
            format!(
                "store {}\nchecked 2 generations, 2 metadata objects and 0 file objects\nevery generation is intact\n",
                r.path().join("var/lib/ordin").display()
            )
        );
        let v = json(&verify(r.path(), &["--json"]));
        assert_eq!(v["damaged"], false);
        assert_eq!(v["generations"], serde_json::json!([1, 2]));
        assert_eq!(v["meta"], 2);
        assert_eq!(v["files"], 0);
        assert_eq!(v["findings"], serde_json::json!([]));
    }

    #[test]
    fn orphans_are_listed_and_exit_0() {
        let (r, store) = root();
        let d = Digest::blake3(b"nobody's");
        store.add_meta(&d, b"nobody's").unwrap();
        let o = verify(r.path(), &[]);
        assert_eq!(o.status.code(), Some(0));
        let text = String::from_utf8(o.stdout).unwrap();
        let h: String = d.bytes().iter().map(|b| format!("{b:02x}")).collect();
        assert!(
            text.ends_with(&format!(
                "every generation is intact\norphaned: 1 object, which `ordin gc` removes\n  objects/meta/{}/{}: orphaned\n",
                &h[..2],
                &h[2..]
            )),
            "{text}"
        );
        let v = json(&verify(r.path(), &["--json"]));
        assert_eq!(v["damaged"], false);
        assert_eq!(v["findings"][0]["problem"], "orphaned");
        assert_eq!(v["findings"][0]["generations"], serde_json::json!([]));
        assert!(v["findings"][0].get("why").is_none());
    }

    #[test]
    fn damage_exits_3_and_names_the_generations() {
        let (r, store) = root();
        let lock2 = store.generation(2).unwrap().0.lock;
        let path = meta_path(r.path(), &lock2);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        fs::write(&path, b"damaged").unwrap();
        let lock1 = store.generation(1).unwrap().0.lock;
        fs::remove_file(meta_path(r.path(), &lock1)).unwrap();
        let o = verify(r.path(), &[]);
        assert_eq!(o.status.code(), Some(3));
        let text = String::from_utf8(o.stdout).unwrap();
        assert!(text.contains("damaged: 2 problems\n"), "{text}");
        assert!(
            text.contains(&format!("  lock {lock1}: missing (generation 1)\n")),
            "{text}"
        );
        assert!(
            text.contains(&format!("  lock {lock2}: corrupt: ")),
            "{text}"
        );
        let o = verify(r.path(), &["--json"]);
        assert_eq!(o.status.code(), Some(3));
        let v = json(&o);
        assert_eq!(v["damaged"], true);
        let corrupt: Vec<&Value> = v["findings"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|f| f["problem"] == "corrupt")
            .collect();
        assert_eq!(corrupt.len(), 1);
        assert_eq!(corrupt[0]["generations"], serde_json::json!([2]));
        assert!(corrupt[0]["why"].as_str().is_some());
        // Several generations are named as such.
        let (r, store) = root();
        store
            .new_generation(&lock(Arch::X86_64), Some(2), None)
            .unwrap();
        let lock1 = store.generation(1).unwrap().0.lock;
        fs::remove_file(meta_path(r.path(), &lock1)).unwrap();
        let text = String::from_utf8(verify(r.path(), &[]).stdout).unwrap();
        assert!(text.contains("(generations 1, 3)\n"), "{text}");
    }

    #[test]
    fn a_store_that_isnt_there_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        // Said once, with its cause once.
        let said = format!(
            "opening the store {}: {}",
            dir.path().join("var/lib/ordin").display(),
            std::io::Error::from_raw_os_error(rustix::io::Errno::NOENT.raw_os_error())
        );
        let o = verify(dir.path(), &["--json"]);
        assert_eq!(o.status.code(), Some(1));
        assert_eq!(json(&o)["error"], said);
        let o = verify(dir.path(), &[]);
        assert_eq!(o.status.code(), Some(1));
        assert_eq!(
            String::from_utf8(o.stderr).unwrap(),
            format!("ordin: error: {said}\n")
        );
        // Without --root, the store is /var/lib/ordin.
        if !Path::new("/var/lib/ordin").exists() {
            let o = ordin(&["verify", "--store"]);
            assert_eq!(o.status.code(), Some(1));
            assert!(
                String::from_utf8(o.stderr)
                    .unwrap()
                    .contains("/var/lib/ordin")
            );
        }
    }

    #[test]
    fn a_store_or_a_package_but_not_both() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_str().unwrap();
        for args in [
            &["verify"][..],
            // --root alone checks that root's store (ORD-240), but never
            // with a package.
            &["verify", "--root", root, "package.ordin"],
            &["verify", "--store", "package.ordin"],
            &["verify", "--store", "--trust", "k.pub"],
        ] {
            let o = ordin(args);
            assert_eq!(o.status.code(), Some(2), "{args:?}");
        }
    }
}
