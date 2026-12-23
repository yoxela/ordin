// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! `ordin gc` (ORD-201), run against a store made with `ordin-store`.

#[cfg(test)]
mod gc {
    use std::path::Path;
    use std::process::{Command, Output};

    use ordin_core::Arch;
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

    /// A system root whose store has three generations, the last current.
    fn root() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("var/lib")).unwrap();
        let store =
            Store::create(&dir.path().join("var/lib/ordin"), Verity::WhereSupported).unwrap();
        store
            .new_generation(&lock(Arch::X86_64), None, None)
            .unwrap();
        store
            .new_generation(&lock(Arch::Aarch64), Some(1), None)
            .unwrap();
        store
            .new_generation(&lock(Arch::X86_64), Some(2), None)
            .unwrap();
        store.set_ref(RefName::Current, 3).unwrap();
        dir
    }

    fn ordin(root: &Path, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_ordin"))
            .arg("gc")
            .arg("--root")
            .arg(root)
            .args(args)
            .output()
            .unwrap()
    }

    fn json(o: &Output) -> Value {
        serde_json::from_slice(&o.stdout).unwrap()
    }

    #[test]
    fn gc_reports_what_it_removed() {
        let r = root();
        let dry = ordin(r.path(), &["--keep", "1", "--dry-run", "--json"]);
        assert_eq!(dry.status.code(), Some(0));
        let v = json(&dry);
        assert_eq!(v["dry_run"], true);
        assert_eq!(v["kept"], serde_json::json!([3]));
        assert_eq!(v["removed"], serde_json::json!([1, 2]));
        // The two other generations' locks; 1 and 3 have the same lock.
        assert_eq!(v["meta"], 1);
        assert_eq!(v["files"], 0);
        assert!(r.path().join("var/lib/ordin/generations/1").exists());
        let text = ordin(r.path(), &["--keep", "1", "--dry-run"]);
        assert_eq!(
            String::from_utf8(text.stdout).unwrap(),
            format!(
                "kept generations: 3\nwould remove generations: 1, 2\nwould remove 0 file objects and 1 metadata object, {}\n",
                size(&v)
            )
        );
        let done = ordin(r.path(), &["--keep", "1"]);
        assert_eq!(done.status.code(), Some(0));
        assert!(
            String::from_utf8(done.stdout)
                .unwrap()
                .contains("removed generations: 1, 2\n")
        );
        assert!(!r.path().join("var/lib/ordin/generations/1").exists());
        let again = json(&ordin(r.path(), &["--json"]));
        assert_eq!(again["removed"], serde_json::json!([]));
        assert_eq!(again["kept"], serde_json::json!([3]));
        assert_eq!(again["dry_run"], false);
        assert!(
            String::from_utf8(ordin(r.path(), &[]).stdout)
                .unwrap()
                .contains("removed generations: none\n")
        );
    }

    /// The size the text output shows for the bytes in `v`.
    fn size(v: &Value) -> String {
        let bytes = v["bytes"].as_u64().unwrap();
        format!("{bytes} B")
    }

    #[test]
    fn a_root_without_a_store_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        // Said once, with its cause once: the store names itself, so
        // nothing adds its name again, and the cause isn't repeated.
        let said = format!(
            "opening the store {}: {}",
            dir.path().join("var/lib/ordin").display(),
            std::io::Error::from_raw_os_error(rustix::io::Errno::NOENT.raw_os_error())
        );
        let o = ordin(dir.path(), &["--json"]);
        assert_eq!(o.status.code(), Some(1));
        let v = json(&o);
        assert_eq!(v["error"], said, "{v}");
        let o = ordin(dir.path(), &[]);
        assert_eq!(o.status.code(), Some(1));
        assert_eq!(
            String::from_utf8(o.stderr).unwrap(),
            format!("ordin: error: {said}\n")
        );
    }
}
