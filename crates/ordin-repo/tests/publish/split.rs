// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! Split visibility (ORD-341): a vendor keeps its base packages in an
//! entitled repository and publishes their updates in a public one. The
//! public one takes an update on a base the entitled one holds, and checks
//! it as a host does, only if one of its signers is granted its names by
//! both repositories' grants.

use super::*;
use ordin_repo::index::Entry as IndexEntry;
use ordin_repo::{Checked, Freshness, RootPin, Snapshot, publish_with_bases};

/// The repository's pin: its first root.
fn pin(repo: &Repo) -> RootPin {
    RootPin::of(&fs::read(repo.path.join("metadata/1.root.json")).unwrap())
}

/// A vendor's two repositories: `entitled` holds the bases, `public` the
/// updates, and `vendor` signs both. Each repository's own signer may
/// publish anything in it; the public one also grants `vendor` the name
/// `web`, and the entitled one grants `vendor` everything.
struct Split {
    entitled: Repo,
    public: Repo,
    vendor: SecretKey,
}

impl Split {
    fn new() -> Self {
        let (entitled, public) = (Repo::new(), Repo::new());
        let vendor = SecretKey::generate().unwrap();
        entitled
            .set(
                &grants(vec![namespace(
                    "all",
                    &["*"],
                    &[entitled.signer.public_key(), vendor.public_key()],
                    &[],
                )]),
                1,
            )
            .unwrap();
        public
            .set(
                &grants(vec![
                    namespace("all", &["*"], &[public.signer.public_key()], &[]),
                    namespace("vendor", &["web"], &[vendor.public_key()], &[]),
                ]),
                1,
            )
            .unwrap();
        Self {
            entitled,
            public,
            vendor,
        }
    }

    /// `web` 1.0-1, by the vendor, published to the entitled repository.
    fn publish_base(&self) {
        let base = web(&self.entitled, "1.0", 1, &[&self.vendor]);
        self.entitled.publish(&[base], 2).unwrap();
    }

    /// The file of `web` `version`-1's update at `level`, signed by `key`.
    fn update(&self, version: &str, level: u32, key: &SecretKey) -> PathBuf {
        let files = vec![file("/web.txt", format!("{version}+u{level}").as_bytes())];
        let bytes = update("web", version, level, files, &[key]);
        self.public.add(
            &format!("web-{version}+u{level}-{}.ordin", key.public_key()),
            &bytes,
        )
    }
}

/// The current snapshot of `repo`'s directory, from its pinned root.
fn snapshot(repo: &Repo) -> Snapshot<'_> {
    let state = tempfile::tempdir().unwrap();
    Snapshot::open_local(
        &repo.path,
        &state.path().join("state"),
        &pin(repo),
        Freshness::Enforce,
        &repo.sigstore,
    )
    .unwrap()
}

/// Publishes `files` to `public`, `seconds` after it was made, with the
/// updates' bases maybe in `bases`.
fn publish_on(
    public: &Repo,
    files: &[PathBuf],
    seconds: i64,
    bases: Option<&Snapshot<'_>>,
) -> Result<Published, Error> {
    let mut out = LocalDir::open(&public.path).unwrap();
    publish_with_bases(
        &mut out,
        files,
        &public.online(),
        &public.sigstore,
        public.at(seconds),
        &Lifetimes::default(),
        bases,
    )
}

/// The entry of `web` at `version` in `repo`'s current snapshot.
fn web_entry(repo: &Repo, version: &str) -> IndexEntry {
    repo.shard("web").keys["web"]
        .iter()
        .find(|e| e.identity().version.to_string() == version)
        .unwrap()
        .clone()
}

#[test]
fn an_update_is_published_where_its_base_isnt_if_the_bases_repository_has_it() {
    let split = Split::new();
    split.publish_base();
    let bases = snapshot(&split.entitled);
    let one = split.update("1.0", 1, &split.vendor);
    let before = split.public.files();

    // Without the bases' repository, it is refused as ever.
    let e = publish_on(&split.public, std::slice::from_ref(&one), 2, None).unwrap_err();
    assert_eq!(
        e.to_string(),
        format!(
            "{}: it is an update on web 1.0-1 for x86_64, which the repository hasn't got; publish the base first, or with it",
            one.display()
        )
    );
    // An update of a version neither has is refused with it.
    let two = split.update("2.0", 1, &split.vendor);
    let e = publish_on(&split.public, std::slice::from_ref(&two), 2, Some(&bases)).unwrap_err();
    assert!(matches!(e, Error::Refused { .. }), "{e}");
    assert_eq!(
        e.to_string(),
        format!(
            "{}: it is an update on web 2.0-1 for x86_64, which neither the repository nor the bases' repository has got",
            two.display()
        )
    );
    // So is one whose signer the public repository grants it, but the
    // entitled one doesn't: only who the base's repository trusts with the
    // name may update it.
    let public_only = split.update("1.0", 2, &split.public.signer);
    let e = publish_on(
        &split.public,
        std::slice::from_ref(&public_only),
        2,
        Some(&bases),
    )
    .unwrap_err();
    assert_eq!(
        e.to_string(),
        format!(
            "{}: none of its signers is granted every name it is listed under: key {} isn't granted \"web\" by the bases' repository",
            public_only.display(),
            split.public.signer.public_key()
        )
    );
    // And one the entitled repository grants, but the public one doesn't.
    let entitled_only = split.update("1.0", 3, &split.entitled.signer);
    let e = publish_on(
        &split.public,
        std::slice::from_ref(&entitled_only),
        2,
        Some(&bases),
    )
    .unwrap_err();
    assert_eq!(
        e.to_string(),
        format!(
            "{}: none of its signers is granted every name it is listed under: key {} isn't granted \"web\"",
            entitled_only.display(),
            split.entitled.signer.public_key()
        )
    );
    // Each refusal wrote nothing.
    assert_eq!(split.public.files(), before);

    // Signed by the vendor, it is published, and listed under its base's
    // name as any update is.
    let published = publish_on(&split.public, std::slice::from_ref(&one), 2, Some(&bases)).unwrap();
    assert_eq!(published.total, 1);
    assert_eq!(
        web_entry(&split.public, "1.0-1+u1").manifest,
        published.packages[0].package
    );
    // A later publish with the bases' repository keeps taking updates; a
    // base of its own needs no other repository.
    let base_here = web(&split.public, "3.0", 3, &[&split.public.signer]);
    let three = split.update("3.0", 1, &split.public.signer);
    assert_eq!(
        publish_on(&split.public, &[base_here, three], 3, None)
            .unwrap()
            .total,
        3
    );
}

#[test]
fn the_bases_repository_is_trusted_only_from_its_pinned_root() {
    let split = Split::new();
    let state = tempfile::tempdir().unwrap();
    let e = Snapshot::open_local(
        &split.entitled.path,
        &state.path().join("state"),
        &pin(&split.public),
        Freshness::Enforce,
        &split.entitled.sigstore,
    )
    .unwrap_err();
    assert!(matches!(e, Error::Tuf(_)), "{e}");
    // A directory that isn't a repository has no root to trust.
    let e = Snapshot::open_local(
        &split.entitled.packages,
        &state.path().join("other"),
        &pin(&split.entitled),
        Freshness::Enforce,
        &split.entitled.sigstore,
    )
    .unwrap_err();
    assert!(matches!(e, Error::Tuf(_) | Error::Io { .. }), "{e}");
    // Nor has a path that isn't one.
    let e = Snapshot::open_local(
        Path::new(""),
        &state.path().join("none"),
        &pin(&split.entitled),
        Freshness::Enforce,
        &split.entitled.sigstore,
    )
    .unwrap_err();
    assert!(matches!(e, Error::Io { .. }), "{e}");
}

/// Checks `repo`'s current snapshot with the bases' snapshot `bases`.
fn check(repo: &Repo, bases: Option<&Snapshot<'_>>, depth: Depth) -> Result<Checked, Error> {
    snapshot(repo).check(bases, depth)
}

#[test]
fn a_host_checks_an_update_against_the_bases_repository_too() {
    let split = Split::new();
    split.publish_base();
    let bases = snapshot(&split.entitled);
    // An update on the other repository's base, and a base and update of
    // the public repository's own.
    let one = split.update("1.0", 1, &split.vendor);
    publish_on(&split.public, &[one], 2, Some(&bases)).unwrap();
    let own = web(&split.public, "3.0", 3, &[&split.public.signer]);
    let three = split.update("3.0", 1, &split.public.signer);
    split.public.publish(&[own, three], 3).unwrap();

    // Alone, the public repository holds an update without its base.
    let update = web_entry(&split.public, "1.0-1+u1");
    let e = check(&split.public, None, Depth::Packages).unwrap_err();
    assert!(matches!(e, Error::Refused { .. }), "{e}");
    assert!(
        e.to_string()
            .ends_with("it is an update on web 1.0-1 for x86_64, which the snapshot hasn't got"),
        "{e}"
    );
    // With the entitled one, it checks: one of its two updates is on a
    // base there, deep or not.
    for depth in [Depth::Packages, Depth::Contents] {
        let checked = check(&split.public, Some(&bases), depth).unwrap();
        assert_eq!(
            (checked.packages, checked.updates, checked.on_other_bases),
            (3, 2, 1)
        );
    }
    // The entitled repository checks alone, its updates elsewhere unseen.
    let checked = check(&split.entitled, None, Depth::Packages).unwrap();
    assert_eq!((checked.updates, checked.on_other_bases), (0, 0));

    // Once the entitled repository no longer grants the vendor `web`, the
    // update is refused: the public repository's grants alone aren't
    // enough.
    split
        .entitled
        .set(
            &grants(vec![
                namespace("all", &["*"], &[split.entitled.signer.public_key()], &[]),
                namespace("vendor", &["lib*"], &[split.vendor.public_key()], &[]),
            ]),
            4,
        )
        .unwrap();
    let bases = snapshot(&split.entitled);
    let e = check(&split.public, Some(&bases), Depth::Packages).unwrap_err();
    assert_eq!(
        e.to_string(),
        format!(
            "package {} ({}): none of its signers is granted every name it is listed under: key {} isn't granted \"web\" by the bases' repository",
            update.manifest,
            update.identity(),
            split.vendor.public_key()
        )
    );
    // Nor do the updates of a base the entitled repository hasn't got
    // check with it.
    let other = Repo::new();
    let e = check(&split.public, Some(&snapshot(&other)), Depth::Packages).unwrap_err();
    assert!(
        e.to_string().ends_with(
            "it is an update on web 1.0-1 for x86_64, which neither the snapshot nor the bases' repository has got"
        ),
        "{e}"
    );
}

#[test]
fn a_host_finds_the_updates_of_its_bases_in_the_updates_repository() {
    let split = Split::new();
    split.publish_base();
    let bases = snapshot(&split.entitled);
    let (one, two) = (
        split.update("1.0", 1, &split.vendor),
        split.update("1.0", 2, &split.vendor),
    );
    publish_on(&split.public, &[one, two], 2, Some(&bases)).unwrap();
    let base = web_entry(&split.entitled, "1.0-1");
    let updates = snapshot(&split.public);

    // Each is read and checked, the highest level first.
    let found = updates.updates_of(&bases, &[&base]).unwrap();
    let versions: Vec<String> = found
        .iter()
        .map(|p| p.manifest().version.to_string())
        .collect();
    assert_eq!(versions, ["1.0-1+u2", "1.0-1+u1"]);
    for package in &found {
        assert_eq!(
            package.signer(),
            format!("key {}", split.vendor.public_key())
        );
        assert_eq!(
            package.digest(),
            web_entry(&split.public, &package.manifest().version.to_string()).manifest
        );
    }
    // A base without updates there has none.
    let lone = web(&split.entitled, "2.0", 2, &[&split.vendor]);
    split.entitled.publish(&[lone], 3).unwrap();
    let bases = snapshot(&split.entitled);
    let lone = web_entry(&split.entitled, "2.0-1");
    assert!(updates.updates_of(&bases, &[&lone]).unwrap().is_empty());

    // Once the entitled repository stops granting the vendor `web`, its
    // updates in the public repository are refused.
    split
        .entitled
        .set(
            &grants(vec![namespace(
                "all",
                &["*"],
                &[split.entitled.signer.public_key()],
                &[],
            )]),
            4,
        )
        .unwrap();
    let bases = snapshot(&split.entitled);
    let e = updates.updates_of(&bases, &[&base]).unwrap_err();
    assert!(matches!(e, Error::Refused { .. }), "{e}");
    assert!(
        e.to_string().ends_with(&format!(
            "key {} isn't granted \"web\" by the bases' repository",
            split.vendor.public_key()
        )),
        "{e}"
    );
}

#[test]
fn a_keyless_signer_must_be_in_both_repositories_grants() {
    let reader = ordin_archive::Reader::open(Cursor::new(KEYLESS)).unwrap();
    let bundles = reader.bundles();
    assert_eq!(bundles.len(), 1);
    let pin = keyless_pin();
    let root = TrustedRoot::public_good().unwrap();
    let keys = vec!["web".to_owned()];
    let pinned = |provides: &[&str]| {
        grants(vec![namespace(
            "ci",
            provides,
            &[],
            std::slice::from_ref(&pin),
        )])
    };
    let check = |all: &[&Grants]| Grants::check_signers_in(all, &[], bundles, &keys, &root);
    let (both, web_only) = (pinned(&["*"]), pinned(&["web"]));
    let unpinned = grants(vec![namespace("all", &["*"], &[key()], &[])]);
    let prefix = "none of its signers is granted every name it is listed under: ";
    // Granted by both, its bundle verified with the pin.
    assert_eq!(
        check(&[&both, &web_only]).unwrap().to_string(),
        format!("{} from {}", pin.identity, pin.issuer)
    );
    // Not in the bases' repository's grants at all.
    assert_eq!(
        check(&[&both, &unpinned]).unwrap_err(),
        format!(
            "{prefix}{} from {} isn't in the grants of the bases' repository",
            pin.identity, pin.issuer
        )
    );
    // Nor in its own.
    assert_eq!(
        check(&[&unpinned, &both]).unwrap_err(),
        format!(
            "{prefix}{} from {} isn't in the grants",
            pin.identity, pin.issuer
        )
    );
    // In both, but not granted the name by the bases' repository.
    let elsewhere = pinned(&["lib"]);
    assert_eq!(
        check(&[&both, &elsewhere]).unwrap_err(),
        format!(
            "{prefix}{} from {} isn't granted \"web\" by the bases' repository",
            pin.identity, pin.issuer
        )
    );
    // With no grants, nothing is granted.
    assert_eq!(
        check(&[]).unwrap_err(),
        "there are no grants to check its signers against"
    );
}

/// A new public key.
fn key() -> PublicKey {
    SecretKey::generate().unwrap().public_key()
}
