// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! Split visibility (ORD-341): `app`'s base is in an entitled repository,
//! `repo`, whose server wants a token, and its update in a public one,
//! `public`. `ordin repo publish --bases-in` publishes the update there,
//! and `ordin resolve`, `ordin install` and `ordin repo verify` read both
//! with `--updates-repo`.

use super::packages::app_update;
use super::*;

/// `ordin install`, into `host`, on any file system.
const INSTALL: [&str; 5] = ["install", "--root", "host", "--verity", "where-supported"];

/// The pin of the first root of the repository in `d/name`.
fn pin_of(d: &Path, name: &str) -> String {
    ordin_repo::RootPin::of(&fs::read(d.join(name).join("metadata/1.root.json")).unwrap())
        .to_string()
}

/// `ordin repo publish public FILES` with the online keys and `extra`.
fn publish_public(d: &Path, files: &[&str], extra: &[&str]) -> Output {
    let mut args = vec!["repo", "publish", "public"];
    args.extend(files);
    args.extend(ONLINE);
    args.extend(extra);
    ordin(d, &args)
}

/// [`fixture`] with `app` published to `repo`, and its update 1 to
/// `public`, both granting alice every name. Returns the update's
/// identity.
fn split(d: &Path) -> String {
    let one = app_update(d, 1);
    ok(&init(d, &[]));
    let mut args = vec![
        "repo",
        "init",
        "public",
        "--grants",
        "grants.toml",
        "--root-key",
        "root",
        "--targets-key",
        "targets",
    ];
    args.extend(ONLINE);
    ok(&ordin(d, &args));
    std::thread::sleep(std::time::Duration::from_millis(1100));
    ok(&publish(d, &["pkgs/app.ordin"], &[]));
    let bases = ["--bases-in", "repo", "--bases-pin", &pin(d)];
    ok(&publish_public(d, &["pkgs/app-u1.ordin"], &bases));
    one
}

#[test]
fn an_update_is_published_to_a_repository_without_its_base_only_with_the_bases_repository() {
    let dir = fixture();
    let d = dir.path();
    app_update(d, 1);
    ok(&init(d, &[]));
    let mut args = vec![
        "repo",
        "init",
        "public",
        "--grants",
        "grants.toml",
        "--root-key",
        "root",
        "--targets-key",
        "targets",
    ];
    args.extend(ONLINE);
    ok(&ordin(d, &args));
    std::thread::sleep(std::time::Duration::from_millis(1100));
    ok(&publish(d, &["pkgs/app.ordin"], &[]));
    let update = ["pkgs/app-u1.ordin"];
    // Without the bases' repository, it is refused.
    let out = publish_public(d, &update, &[]);
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    assert!(
        stderr(&out).contains("which the repository hasn't got; publish the base first"),
        "{}",
        stderr(&out)
    );
    // Each option needs the other.
    for given in [&["--bases-in", "repo"][..], &["--bases-pin", &pin(d)]] {
        let out = publish_public(d, &update, given);
        assert_eq!(out.status.code(), Some(2), "{given:?}: {}", stderr(&out));
    }
    // The bases' repository is trusted only from its own root.
    let wrong = ["--bases-in", "repo", "--bases-pin", &pin_of(d, "public")];
    let out = publish_public(d, &update, &wrong);
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    assert!(
        stderr(&out).starts_with("ordin: error: the bases' repository, repo: "),
        "{}",
        stderr(&out)
    );
    // With it, the update is published.
    let bases = ["--bases-in", "repo", "--bases-pin", &pin(d), "--json"];
    let out = publish_public(d, &update, &bases);
    ok(&out);
    assert_eq!(json(&out)["total"], 1);
}

/// A server for `d/repo` that gives a file only to whoever sends the
/// token `secret-token`.
fn entitled(d: &Path, ca: &Ca) -> Server {
    let repo = d.join("repo");
    Server::start(ca, move |r| {
        if r.authorization.as_deref() != Some("Bearer secret-token") {
            return Reply::status(401);
        }
        match fs::read(repo.join(&r.path)) {
            Ok(bytes) => Reply::file(&bytes, r),
            Err(_) => Reply::status(404),
        }
    })
}

#[test]
fn a_host_reads_its_bases_from_one_repository_and_their_updates_from_another() {
    let dir = fixture();
    let d = dir.path();
    let one = split(d);
    let ca = Ca::new();
    let (bases, updates) = (entitled(d, &ca), Server::directory(&ca, d.join("public")));
    let (bases_url, updates_url) = (bases.url(), updates.url());
    secret(d, "token", "secret-token\n");
    let (pin, public_pin) = (pin(d), pin_of(d, "public"));
    let given = |command: &[&str], more: &[&str]| -> Output {
        let both = [
            "app",
            "--repo",
            &bases_url,
            "--repo-pin",
            &pin,
            "--token-file",
            "token",
            "--updates-repo",
            &updates_url,
            "--updates-pin",
            &public_pin,
            "--arch",
            "x86_64",
        ];
        run_trusting(d, &ca, &[command, &both[..], more].concat())
    };

    let out = given(&["resolve"], &[]);
    ok(&out);
    assert_eq!(stderr(&out), "");
    let text = stdout(&out);
    assert!(
        text.starts_with(&format!("from {bases_url}: snapshot ")),
        "{text}"
    );
    assert!(
        text.lines()
            .nth(1)
            .unwrap()
            .starts_with(&format!("updates from {updates_url}: snapshot ")),
        "{text}"
    );
    assert!(
        text.ends_with(&format!(
            "updates not applied yet:\n  app 1.0-1+u1 {one} (from the updates repository)\n"
        )),
        "{text}"
    );
    let out = given(&["resolve"], &["--json"]);
    ok(&out);
    let resolved = json(&out);
    assert_eq!(resolved["repository"]["url"], bases_url);
    assert_eq!(resolved["updates_repository"]["url"], updates_url);
    assert_eq!(resolved["updates_repository"]["packages"], 1);
    assert_eq!(
        resolved["updates"],
        serde_json::json!([
            {"from_updates_repository": true, "name": "app", "package": one, "version": "1.0-1+u1"},
        ])
    );
    // Only the base is installed.
    fs::create_dir(d.join("host")).unwrap();
    let out = given(&INSTALL, &["--json"]);
    ok(&out);
    let installed = json(&out);
    assert_eq!(installed["lock"], resolved["lock"]);
    assert_eq!(installed["updates"], resolved["updates"]);
    let locked: Vec<&str> = installed["lock"]["packages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["version"].as_str().unwrap())
        .collect();
    assert_eq!(locked, ["1.0-1"]);
    // The updates repository is never told who asks.
    assert!(!updates.requests().is_empty());
    for r in updates.requests() {
        assert_eq!((r.authorization, r.certificate), (None, false));
    }
    // Without it, the update isn't found.
    let alone = run_trusting(
        d,
        &ca,
        &[
            "resolve",
            "app",
            "--repo",
            &bases_url,
            "--repo-pin",
            &pin,
            "--token-file",
            "token",
            "--json",
        ],
    );
    ok(&alone);
    assert_eq!(json(&alone)["updates"], serde_json::json!([]));
    assert!(json(&alone).get("updates_repository").is_none());
}

#[test]
fn verify_checks_the_updates_repository_against_the_bases() {
    let dir = fixture();
    let d = dir.path();
    split(d);
    let ca = Ca::new();
    let updates = Server::directory(&ca, d.join("public"));
    let updates_url = updates.url();
    let public_pin = pin_of(d, "public");
    let with = ["--updates-repo", &updates_url, "--updates-pin", &public_pin];

    // Alone, the public repository holds an update without its base.
    let out = trusting(d, &ca, &["verify", "public", "--root", &public_pin]);
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    assert!(
        stderr(&out).contains("which the snapshot hasn't got"),
        "{}",
        stderr(&out)
    );
    // With the repository of its bases, it checks.
    let out = verify_at(d, &ca, &[&["repo"][..], &with, &["--json"]].concat());
    ok(&out);
    assert_eq!(stderr(&out), "");
    let v = json(&out);
    assert_eq!(
        (v["packages"].clone(), v["updates"].clone()),
        (1.into(), 0.into())
    );
    let u = &v["updates_repository"];
    assert_eq!(u["url"], updates_url);
    assert_eq!(u["root"], public_pin);
    assert_eq!(u["state"], Value::Null);
    assert_eq!(
        (
            u["packages"].clone(),
            u["updates"].clone(),
            u["on_other_bases"].clone()
        ),
        (1.into(), 1.into(), 1.into())
    );
    let out = verify_at(
        d,
        &ca,
        &[&["repo"][..], &with, &["--deep", "--updates-state", "kept"]].concat(),
    );
    ok(&out);
    let text = stdout(&out);
    assert!(
        text.contains(&format!(
            "\nverified updates repository {updates_url}\nroot {public_pin}\n"
        )),
        "{text}"
    );
    assert!(
        text.contains(
            "\n1 update package: 1 on a base the repository holds, 0 on one this snapshot holds\n"
        ),
        "{text}"
    );
    assert!(text.ends_with("\ntrusted state kept in kept\n"), "{text}");
    assert!(d.join("kept/pin").is_file());

    // The repository of bases may be at a URL too, with its credentials.
    let bases = entitled(d, &ca);
    secret(d, "token", "secret-token\n");
    let at_url = [&bases.url(), "--token-file", "token", "--json"];
    let out = verify_at(d, &ca, &[&at_url[..], &with].concat());
    ok(&out);
    assert_eq!(json(&out)["updates_repository"]["on_other_bases"], 1);
    // A credential that can't be read is refused before anything is asked.
    let before = bases.requests().len();
    let out = verify_at(
        d,
        &ca,
        &[
            &[bases.url().as_str(), "--token-file", "missing"][..],
            &with,
        ]
        .concat(),
    );
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    assert_eq!(bases.requests().len(), before);
    // A pin either repository's roots don't match trusts nothing.
    for wrong in [
        &[
            "repo",
            "--updates-repo",
            &updates_url,
            "--updates-pin",
            &pin(d),
        ][..],
        &[
            "public",
            "--updates-repo",
            &updates_url,
            "--updates-pin",
            &public_pin,
        ],
    ] {
        let out = verify_at(d, &ca, wrong);
        assert_eq!(out.status.code(), Some(1), "{wrong:?}: {}", stderr(&out));
    }
    let out = run_trusting(
        d,
        &ca,
        &[
            "resolve",
            "app",
            "--repo",
            &bases.url(),
            "--repo-pin",
            &pin(d),
            "--token-file",
            "token",
            "--updates-repo",
            &updates_url,
            "--updates-pin",
            &pin(d),
        ],
    );
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
}

#[test]
fn the_updates_repository_options_are_checked() {
    let dir = fixture();
    let d = dir.path();
    split(d);
    let ca = Ca::new();
    let url = "https://updates.example/";
    let public_pin = pin_of(d, "public");
    // Each repository keeps its trusted state apart.
    let out = verify_at(
        d,
        &ca,
        &[
            "repo",
            "--updates-repo",
            url,
            "--updates-pin",
            &public_pin,
            "--state",
            "trust",
            "--updates-state",
            "./trust",
        ],
    );
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    assert_eq!(
        stderr(&out),
        "ordin: error: --updates-state must be another directory than --state's: each holds one repository's metadata\n"
    );
    assert!(!d.join("trust").exists());
    // An updates repository needs its pin, and is for a repository, not a
    // directory of packages.
    for args in [
        &[
            "resolve",
            "app",
            "--from",
            "pkgs",
            "--updates-repo",
            url,
            "--updates-pin",
            &public_pin,
        ][..],
        &[
            "resolve",
            "app",
            "--repo",
            url,
            "--repo-pin",
            &public_pin,
            "--updates-repo",
            url,
        ],
        &[
            "resolve",
            "app",
            "--from",
            "pkgs",
            "--updates-pin",
            &public_pin,
        ],
        &[
            "repo",
            "verify",
            "repo",
            "--root",
            &public_pin,
            "--updates-mirror",
            url,
        ],
    ] {
        let out = ordin(d, args);
        assert_eq!(out.status.code(), Some(2), "{args:?}: {}", stderr(&out));
    }
}
