// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! `ordin resolve`, `ordin install` and `ordin image` with `--repo`
//! (ORD-323): the options they take, what they print, and that the
//! repository's checks and credentials apply.

use super::*;

/// [`fixture`] with `repo` made, and `app` and `other` published to it.
fn published() -> tempfile::TempDir {
    let dir = fixture();
    let d = dir.path();
    pack(d, "other", "2.0");
    ok(&init(d, &[]));
    std::thread::sleep(std::time::Duration::from_millis(1100));
    ok(&publish(d, &["pkgs/app.ordin", "pkgs/other.ordin"], &[]));
    dir
}

/// Runs `ordin COMMAND app` from the repository at `url`.
fn from_repo(d: &Path, ca: &Ca, command: &[&str], url: &str, more: &[&str]) -> Output {
    let pin = pin(d);
    let given = ["app", "--repo", url, "--repo-pin", &pin, "--arch", "x86_64"];
    run_trusting(d, ca, &[command, &given, more].concat())
}

/// `ordin install`, into `host`, on any file system.
const INSTALL: [&str; 5] = ["install", "--root", "host", "--verity", "where-supported"];

#[test]
fn a_package_is_resolved_and_installed_over_https() {
    let dir = published();
    let d = dir.path();
    let ca = Ca::new();
    let server = Server::directory(&ca, d.join("repo"));
    let url = server.url();

    let out = from_repo(d, &ca, &["resolve"], &url, &[]);
    ok(&out);
    assert_eq!(stderr(&out), "");
    let text = stdout(&out);
    let from = format!("from {url}: snapshot ");
    assert!(text.starts_with(&from), "{text}");
    assert!(
        text.lines().next().unwrap().ends_with(" of 2 packages"),
        "{text}"
    );
    assert!(text.contains("app 1.0"), "{text}");

    let out = from_repo(d, &ca, &["resolve"], &url, &["--json"]);
    ok(&out);
    assert_eq!(stderr(&out), "");
    let resolved = json(&out);
    let of = &resolved["repository"];
    assert_eq!(of["url"], url);
    assert_eq!(of["packages"], 2);
    assert_eq!(of["stale"], serde_json::json!([]));
    assert_eq!(of["passed_over"], serde_json::json!([]));
    assert_eq!(resolved["skipped"], serde_json::json!([]));
    // The lock names the snapshot it was made from.
    let snapshot = &resolved["lock"]["snapshot"];
    assert_eq!(snapshot["name"], of["snapshot"]);
    assert_eq!(snapshot["index"], of["index"]);
    let file = format!(
        "repo/snapshots/{}.{}.index.json",
        of["index"]
            .as_str()
            .unwrap()
            .strip_prefix("sha256:")
            .unwrap(),
        of["snapshot"].as_str().unwrap()
    );
    assert!(d.join(&file).is_file(), "{file}");

    fs::create_dir(d.join("host")).unwrap();
    let out = from_repo(d, &ca, &INSTALL, &url, &["--json"]);
    ok(&out);
    assert_eq!(stderr(&out), "");
    let installed = json(&out);
    assert_eq!(installed["lock"], resolved["lock"]);
    assert_eq!(installed["repository"], resolved["repository"]);
    ok(&ordin(d, &["verify", "--root", "host"]));
    let out = ordin(d, &["list", "--root", "host"]);
    ok(&out);
    assert!(stdout(&out).contains("app"), "{}", stdout(&out));
    assert!(!stdout(&out).contains("other"), "{}", stdout(&out));

    // As text, into another root.
    fs::remove_dir_all(d.join("host")).unwrap();
    fs::create_dir(d.join("host")).unwrap();
    let out = from_repo(d, &ca, &INSTALL, &url, &[]);
    ok(&out);
    assert_eq!(stderr(&out), "");
    assert!(stdout(&out).starts_with(&from), "{}", stdout(&out));
}

#[test]
fn a_request_a_repository_cant_meet_exits_with_6_and_writes_nothing() {
    let dir = published();
    let d = dir.path();
    let ca = Ca::new();
    let server = Server::directory(&ca, d.join("repo"));
    fs::create_dir(d.join("host")).unwrap();
    for command in [&["resolve"][..], &INSTALL] {
        let out = from_repo(d, &ca, command, &server.url(), &["missing", "--json"]);
        assert_eq!(out.status.code(), Some(6), "{}", stderr(&out));
        let j = json(&out);
        assert!(j["unsolvable"].as_str().unwrap().contains("missing"), "{j}");
        assert_eq!(j["repository"]["url"], server.url());
    }
    assert_eq!(fs::read_dir(d.join("host")).unwrap().count(), 0);
}

#[test]
fn mirrors_downloads_and_state_are_used() {
    let dir = published();
    let d = dir.path();
    let ca = Ca::new();
    let server = Server::directory(&ca, d.join("repo"));
    let url = server.url();
    let gone = Server::start(&ca, |_| Reply::status(404));
    let with = [
        "--mirror",
        &url,
        "--download-dir",
        "downloads",
        "--state",
        "trust",
    ];
    ok(&from_repo(d, &ca, &["resolve"], &gone.url(), &with));
    assert!(!gone.requests().is_empty());
    assert!(d.join("downloads").is_dir());
    assert!(d.join("trust/pin").is_file());

    // What was downloaded isn't fetched again: an install after it asks
    // for the package's contents, and a second install only for metadata.
    fs::create_dir(d.join("host")).unwrap();
    ok(&from_repo(d, &ca, &INSTALL, &url, &with[2..]));
    let before = server.requests().len();
    fs::remove_dir_all(d.join("host")).unwrap();
    fs::create_dir(d.join("host")).unwrap();
    ok(&from_repo(d, &ca, &INSTALL, &url, &with[2..]));
    let requests = server.requests();
    assert!(requests.len() > before);
    for request in &requests[before..] {
        let top = request.path.split('/').next().unwrap();
        assert!(["metadata", "snapshots"].contains(&top), "{request:?}");
    }

    // With the state kept, an older repository is refused; without it,
    // nothing is known of the newer one.
    let older = tempfile::tempdir().unwrap();
    let o = older.path();
    for entry in fs::read_dir(d).unwrap().map(Result::unwrap) {
        if entry.file_type().unwrap().is_file() {
            fs::copy(entry.path(), o.join(entry.file_name())).unwrap();
        }
    }
    assert!(
        Command::new("cp")
            .arg("-r")
            .args([d.join("repo"), o.join("repo")])
            .status()
            .unwrap()
            .success()
    );
    std::thread::sleep(std::time::Duration::from_millis(1100));
    pack(d, "more", "1.0");
    ok(&publish(d, &["pkgs/more.ordin"], &[]));
    let state = ["--state", "trust"];
    ok(&from_repo(d, &ca, &["resolve"], &url, &state));
    let old = Server::directory(&ca, o.join("repo"));
    ok(&from_repo(d, &ca, &["resolve"], &old.url(), &[]));
    fs::remove_dir_all(d.join("host")).unwrap();
    fs::create_dir(d.join("host")).unwrap();
    for command in [&["resolve"][..], &INSTALL] {
        let out = from_repo(d, &ca, command, &old.url(), &state);
        assert_eq!(out.status.code(), Some(1), "{}", stdout(&out));
        assert!(stderr(&out).contains("timestamp"), "{}", stderr(&out));
    }
    assert_eq!(fs::read_dir(d.join("host")).unwrap().count(), 0);
}

#[test]
fn a_registry_and_a_web_server_are_told_who_asks() {
    let dir = published();
    let d = dir.path();
    let ca = Ca::new();
    fs::create_dir(d.join("host")).unwrap();

    let fake = registry(&ca);
    let oci = fake.url();
    password(d, b"secret\n", 0o600);
    ok(&trusting(
        d,
        &ca,
        &[&["push", "repo", &oci][..], &SOMEONE].concat(),
    ));
    for command in [&["resolve"][..], &INSTALL] {
        let out = from_repo(d, &ca, command, &oci, &[]);
        assert_eq!(out.status.code(), Some(1));
        assert!(
            stderr(&out).contains("the registry wants credentials"),
            "{}",
            stderr(&out)
        );
    }
    assert_eq!(fs::read_dir(d.join("host")).unwrap().count(), 0);
    let out = from_repo(
        d,
        &ca,
        &INSTALL,
        &oci,
        &[&SOMEONE[..], &["--json"]].concat(),
    );
    ok(&out);
    assert_eq!(json(&out)["repository"]["url"], oci.as_str());
    ok(&ordin(d, &["verify", "--root", "host"]));

    let repo = d.join("repo");
    let server = Server::start(&ca, move |r| {
        if r.authorization.as_deref() != Some("Bearer secret-token") {
            return Reply::status(401);
        }
        fs::read(repo.join(&r.path)).map_or(Reply::status(404), |b| Reply::file(&b, r))
    });
    secret(d, "token", "secret-token\n");
    let out = from_repo(d, &ca, &["resolve"], &server.url(), &[]);
    assert_eq!(out.status.code(), Some(1));
    let token = ["--token-file", "token"];
    ok(&from_repo(d, &ca, &["resolve"], &server.url(), &token));
}

#[test]
fn an_image_takes_its_packages_from_a_repository_too() {
    // Making one needs root, and CI's fs-verity job does that from a
    // directory; what is asked for is worked out the same way.
    if rustix::process::geteuid().is_root() {
        return;
    }
    let dir = published();
    let d = dir.path();
    let ca = Ca::new();
    let server = Server::directory(&ca, d.join("repo"));
    let image = ["image", "--out", "disk.raw"];
    let out = from_repo(d, &ca, &image, &server.url(), &[]);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        stderr(&out).starts_with("ordin: error: making a disk image needs root"),
        "{}",
        stderr(&out)
    );
    assert!(!server.requests().is_empty());
    assert!(!d.join("disk.raw").exists());
}

#[test]
fn packages_come_from_a_directory_or_a_repository() {
    let dir = published();
    let d = dir.path();
    let pin = pin(d);
    let url = "https://a.example/";
    let repo = ["--repo", url, "--repo-pin", &pin];
    let from = ["--from", "pkgs", "--unchecked"];
    let wrong = |args: &[&str], why: &str| {
        for command in [
            &["resolve"][..],
            &["install", "--root", "host"],
            &["image", "--out", "disk.raw"],
        ] {
            let out = ordin(d, &[command, &["app", "--arch", "x86_64"], args].concat());
            assert_eq!(out.status.code(), Some(2), "{args:?}: {}", stderr(&out));
            assert!(stderr(&out).contains(why), "{args:?}: {}", stderr(&out));
        }
    };
    wrong(&[], "--from <DIR>");
    wrong(&["--repo", url], "--repo-pin <PIN>");
    wrong(&["--repo-pin", &pin], "--repo <URL>");
    wrong(&["--repo", url, "--repo-pin", "abc"], "--repo-pin <PIN>");
    wrong(&[&repo[..], &["--from", "pkgs"]].concat(), "--from <DIR>");
    for trust in [
        &["--trust", "alice.pub"][..],
        &["--unchecked"],
        &["--identity", "i", "--issuer", "https://b.example"],
        &["--issuer", "https://b.example"],
    ] {
        wrong(&[&repo[..], trust].concat(), trust[0]);
    }
    for only in [
        &["--mirror", url][..],
        &["--download-dir", "x"],
        &["--state", "x"],
        &["--allow-stale"],
        &["--repo-pin", &pin],
    ] {
        wrong(&[&from[..], only].concat(), only[0]);
    }
    for credentials in [
        &["--token-file", "alice"][..],
        &["--client-cert", "a", "--client-key", "b"],
        &SOMEONE,
    ] {
        let args = [&["resolve", "app"][..], &from, credentials].concat();
        let out = ordin(d, &args);
        assert_eq!(out.status.code(), Some(1), "{credentials:?}");
        assert_eq!(
            stderr(&out),
            "ordin: error: credentials are for a repository, which --repo gives\n"
        );
    }
}

/// Packs `pkgs/app-uLEVEL.ordin`, update `level` on `pkgs/app.ordin`, and
/// signs it as alice; returns its identity.
pub(super) fn app_update(d: &Path, level: u32) -> String {
    let root = d.join("trees").join(format!("app-u{level}"));
    fs::create_dir_all(root.join("usr/share/app")).unwrap();
    fs::write(
        root.join("usr/share/app/README"),
        format!("app, fix {level}\n"),
    )
    .unwrap();
    let file = format!("pkgs/app-u{level}.ordin");
    let level = level.to_string();
    ok(&ordin(
        d,
        &[
            "pack",
            root.to_str().unwrap(),
            "--update-of",
            "pkgs/app.ordin",
            "--update-level",
            &level,
            "-o",
            &file,
        ],
    ));
    ok(&ordin(d, &["sign", &file, "--key", "alice"]));
    let out = ordin(d, &["show", &file, "--json"]);
    ok(&out);
    json(&out)["package"].as_str().unwrap().to_owned()
}

#[test]
fn a_repositorys_updates_are_reported_and_never_installed_as_whole_packages() {
    let dir = fixture();
    let d = dir.path();
    let (one, two) = (app_update(d, 1), app_update(d, 2));
    ok(&init(d, &[]));
    std::thread::sleep(std::time::Duration::from_millis(1100));
    // An update without its base isn't published.
    let out = publish(d, &["pkgs/app-u1.ordin"], &[]);
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    assert!(
        stderr(&out).contains(
            "it is an update on app 1.0-1 for noarch, which the repository hasn't got; publish the base first, or with it"
        ),
        "{}",
        stderr(&out)
    );
    ok(&publish(
        d,
        &["pkgs/app-u2.ordin", "pkgs/app.ordin", "pkgs/app-u1.ordin"],
        &[],
    ));
    let ca = Ca::new();
    let server = Server::directory(&ca, d.join("repo"));
    let url = server.url();
    for command in [&["resolve"][..], &INSTALL] {
        fs::create_dir_all(d.join("host")).unwrap();
        let out = from_repo(d, &ca, command, &url, &["--json"]);
        ok(&out);
        let v = json(&out);
        assert_eq!(v["repository"]["packages"], 3);
        assert_eq!(
            v["updates"],
            serde_json::json!([
                {"from_updates_repository": false, "name": "app", "package": two, "version": "1.0-1+u2"},
                {"from_updates_repository": false, "name": "app", "package": one, "version": "1.0-1+u1"},
            ])
        );
        let locked: Vec<&str> = v["lock"]["packages"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| p["version"].as_str().unwrap())
            .collect();
        assert_eq!(locked, ["1.0-1"]);
    }
    let out = from_repo(d, &ca, &["resolve"], &url, &[]);
    ok(&out);
    assert!(
        stdout(&out).contains(&format!(
            "updates not applied yet:\n  app 1.0-1+u2 {two}\n  app 1.0-1+u1 {one}\n"
        )),
        "{}",
        stdout(&out)
    );
}
