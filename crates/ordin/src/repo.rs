// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! `ordin repo init` and `ordin repo publish` (ORD-300), `ordin repo
//! grants` (ORD-301), `ordin repo gc` (ORD-302), `ordin repo verify`
//! (ORD-310, and over HTTPS ORD-320), `ordin repo push` (ORD-321), and
//! `ordin repo root`, `targets`, `sign` and `apply` (ORD-311): a repository
//! in a local directory, as `ordin-repo` makes it, publishes to it, changes
//! its grants and keys, collects its garbage, copies it to a registry, and
//! checks it as a host would.

use std::fs::{DirBuilder, File};
use std::io::ErrorKind;
use std::num::NonZeroU64;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use jiff::Timestamp;
use ordin_fetch::{
    ClientCertificate, ClientKey, Credentials, Login, LoginError, Options, Remote, Token, Url,
};
use ordin_repo::grants::{Grants, MAX_GRANTS};
use ordin_repo::{
    Applied, Checked, Collected, Contents, Depth, Draft, Freshness, GrantKeys, GrantsSet,
    GrantsTarget, InitKeys, Initialized, Lifetimes, LocalDir, MAX_DRAFT, OfflineKeys, OnlineKeys,
    PassedOver, Published, Pushed, Retention, RoleKey, RootChange, RootPin, Snapshot, Stale,
    Target,
};
use ordin_sign::{MAX_KEY_FILE_SIZE, PublicKey, RolePublicKey, RolePublicKeyFile, TrustedRoot};

use crate::cli::{
    LoginArgs, OnlineKeyArgs, RegistryArgs, RepoApplyArgs, RepoGcArgs, RepoGrantsArgs,
    RepoInitArgs, RepoPublishArgs, RepoPushArgs, RepoRootArgs, RepoSignArgs, RepoTargetsArgs,
    RepoVerifyArgs, UpdatesRepoArgs,
};
use crate::token::{Tokens, uri_of};
use crate::{files, keys, output, passphrase, sign, verify};

/// What `ordin repo init` made.
#[derive(Debug)]
pub struct Made {
    /// The repository's directory.
    pub dir: PathBuf,
    /// Its first snapshot.
    pub init: Initialized,
    /// How many namespaces its grants have.
    pub namespaces: usize,
    /// Each role, and the public key of each of its keys.
    pub keys: Vec<(&'static str, RolePublicKey)>,
    /// How many keys of `root` and of `targets` must sign.
    pub thresholds: [NonZeroU64; 2],
}

/// A draft `ordin repo root` or `ordin repo targets` wrote.
#[derive(Debug)]
pub struct Drafted {
    /// The repository's directory.
    pub dir: PathBuf,
    /// The draft file.
    pub out: PathBuf,
    /// The draft.
    pub draft: Draft,
}

/// What `ordin repo sign` signed.
#[derive(Debug)]
pub struct SignedDraft {
    /// The draft file.
    pub path: PathBuf,
    /// The draft, signed.
    pub draft: Draft,
    /// The key it was signed with.
    pub key: RolePublicKey,
    /// The grants a `targets` draft lists.
    pub grants: Option<Grants>,
}

/// What `ordin repo apply` did.
#[derive(Debug)]
pub struct AppliedDrafts {
    /// The repository's directory.
    pub dir: PathBuf,
    /// What was signed and written.
    pub applied: Applied,
}

/// What `ordin repo publish` did.
#[derive(Debug)]
pub struct Done {
    /// The repository's directory.
    pub dir: PathBuf,
    /// What was published.
    pub published: Published,
    /// What was pushed to a registry, if one was given.
    pub copied: Option<Copied>,
}

/// What `ordin repo push` did.
#[derive(Debug)]
pub struct Copied {
    /// The repository's directory.
    pub dir: PathBuf,
    /// The registry.
    pub registry: Url,
    /// What was pushed.
    pub pushed: Pushed,
}

/// What `ordin repo grants` did.
#[derive(Debug)]
pub struct Granted {
    /// The repository's directory.
    pub dir: PathBuf,
    /// The change.
    pub set: GrantsSet,
    /// How many namespaces the new grants have.
    pub namespaces: usize,
}

/// What `ordin repo gc` did.
#[derive(Debug)]
pub struct Cleaned {
    /// The repository's directory.
    pub dir: PathBuf,
    /// What was kept and removed.
    pub collected: Collected,
    /// Whether it was a dry run, which removed nothing.
    pub dry_run: bool,
}

/// What `ordin repo verify` checked.
#[derive(Debug)]
pub struct Verified {
    /// The repository, as it was given.
    pub repository: PathBuf,
    /// The root trusted.
    pub root: RootPin,
    /// Where the metadata that verified is kept, if anywhere.
    pub state: Option<PathBuf>,
    /// What was checked.
    pub checked: Checked,
    /// The updates repository checked with it (ORD-341), if one was given.
    pub updates: Option<UpdatesVerified>,
}

/// What `ordin repo verify --updates-repo` checked of the updates
/// repository.
#[derive(Debug)]
pub struct UpdatesVerified {
    /// Its URL.
    pub url: Url,
    /// The root trusted.
    pub root: RootPin,
    /// Where the metadata that verified is kept, if anywhere.
    pub state: Option<PathBuf>,
    /// What was checked.
    pub checked: Checked,
}

impl Verified {
    /// A warning for each mirror passed over, then for each role whose
    /// metadata had expired, accepted only because `--allow-stale` was
    /// given; then the same for the updates repository.
    #[must_use]
    pub fn warnings(&self) -> Vec<String> {
        let mut all = warnings(&self.checked.passed_over, &self.checked.stale);
        if let Some(u) = &self.updates {
            all.extend(
                warnings(&u.checked.passed_over, &u.checked.stale)
                    .into_iter()
                    .map(|w| format!("the updates repository: {w}")),
            );
        }
        all
    }
}

/// A warning for each mirror `passed_over`, then for each role whose
/// metadata is `stale`.
pub(crate) fn warnings(passed_over: &[PassedOver], stale: &[Stale]) -> Vec<String> {
    let passed_over = passed_over
        .iter()
        .map(|m| format!("the mirror {} was passed over: {}", m.mirror, m.why));
    let stale = stale.iter().map(|s| {
        format!(
            "the {} metadata expired at {}; it was accepted only because --allow-stale was given",
            s.role, s.expired
        )
    });
    passed_over.chain(stale).collect()
}

/// Whether metadata that has expired is accepted.
pub(crate) fn freshness(allow_stale: bool) -> Freshness {
    if allow_stale {
        Freshness::AllowStale
    } else {
        Freshness::Enforce
    }
}

/// Where the trusted state is.
pub(crate) struct State {
    path: PathBuf,
    /// The directory it is in, if it lasts only as long as this.
    _temporary: Option<tempfile::TempDir>,
}

impl State {
    /// The state kept in `dir`, or one that is kept nowhere.
    ///
    /// # Errors
    ///
    /// No temporary directory could be made.
    pub(crate) fn at(dir: Option<&Path>) -> Result<Self> {
        if let Some(dir) = dir {
            return Ok(Self {
                path: dir.to_owned(),
                _temporary: None,
            });
        }
        let temporary = tempfile::tempdir().context("no temporary directory")?;
        Ok(Self {
            path: temporary.path().join("state"),
            _temporary: Some(temporary),
        })
    }

    /// Its directory.
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }
}

/// The repository at `url` and at each of `mirrors`, read as `args` say.
///
/// # Errors
///
/// A URL isn't one a repository can be at, or a credential isn't for such
/// a URL or its file couldn't be read.
pub(crate) fn remote(url: &Url, mirrors: &[Url], args: &LoginArgs) -> Result<Remote> {
    let login = login(url, args)?;
    let urls: Vec<Url> = std::iter::once(url).chain(mirrors).cloned().collect();
    Ok(match login {
        Some(login) => Remote::entitled(&urls, login, Options::default())?,
        None => Remote::new(&urls, Options::default())?,
    })
}

/// The repository of updates that `--updates-repo` names (ORD-341), read
/// without credentials, with its files downloaded to a temporary
/// directory.
pub(crate) struct UpdatesRepo {
    url: Url,
    pin: RootPin,
    remote: Remote,
    state: State,
}

impl UpdatesRepo {
    /// The updates repository `args` name, if any. `state` is the other
    /// repository's `--state`, which `--updates-state` must not be.
    ///
    /// # Errors
    ///
    /// The two states are one directory, a URL isn't one a repository can
    /// be at, or no temporary directory could be made.
    pub(crate) fn from_args(args: &UpdatesRepoArgs, state: Option<&Path>) -> Result<Option<Self>> {
        let (Some(url), Some(pin)) = (&args.updates_repo, &args.updates_pin) else {
            return Ok(None);
        };
        if let (Some(a), Some(b)) = (state, args.updates_state.as_deref())
            && std::path::absolute(a)? == std::path::absolute(b)?
        {
            bail!(
                "--updates-state must be another directory than --state's: each holds one repository's metadata"
            );
        }
        let urls: Vec<Url> = std::iter::once(url)
            .chain(&args.updates_mirrors)
            .cloned()
            .collect();
        Ok(Some(Self {
            url: url.clone(),
            pin: *pin,
            remote: Remote::new(&urls, Options::default())?,
            state: State::at(args.updates_state.as_deref())?,
        }))
    }

    /// Its URL.
    pub(crate) fn url(&self) -> &Url {
        &self.url
    }

    /// Opens its current snapshot.
    ///
    /// # Errors
    ///
    /// As [`Snapshot::open`].
    pub(crate) fn open<'a>(
        &'a self,
        freshness: Freshness,
        sigstore: &'a TrustedRoot,
    ) -> Result<Snapshot<'a>> {
        Ok(Snapshot::open(
            &self.remote,
            None,
            self.state.path(),
            &self.pin,
            freshness,
            sigstore,
        )?)
    }
}

/// Whether `args` name any credential.
pub(crate) fn has_login(args: &LoginArgs) -> bool {
    args.token_file.is_some() || args.client_cert.is_some() || args.registry.registry_user.is_some()
}

/// Reads the grants file `path`, written by people as TOML.
fn grants(path: &Path) -> Result<Grants> {
    let bytes = files::read_small(path, MAX_GRANTS, "a grants file")?;
    let text = String::from_utf8(bytes)
        .map_err(|_| anyhow::anyhow!("{}: isn't UTF-8 text", path.display()))?;
    Grants::from_toml(&text).map_err(|e| anyhow::anyhow!("{}: {}", path.display(), e.0))
}

/// Loads an online role's secret key, asking for its passphrase if it is
/// encrypted and no passphrase file is given. An online key is a file:
/// every publish signs with it, with nobody there to give a PIN.
fn role(path: &Path, passphrase: Option<&Path>) -> Result<(PublicKey, RoleKey)> {
    if uri_of(path)?.is_some() {
        bail!(
            "{}: an online role's key is a secret key file; pkcs11: URIs are for root and targets keys",
            path.display()
        );
    }
    let key = keys::load(path, passphrase)?;
    Ok((key.public_key(), RoleKey::new(key)))
}

/// Loads an offline role's key: from the token if `spec` is a `pkcs11:`
/// URI, or as [`role`] does.
fn offline_role(
    spec: &Path,
    passphrase: Option<&Path>,
    tokens: &Tokens,
) -> Result<(RolePublicKey, RoleKey)> {
    if let Some(uri) = uri_of(spec)? {
        let key = tokens.role_key(&uri)?;
        return Ok((key.public_key(), key));
    }
    let key = keys::load(spec, passphrase)?;
    Ok((key.public_key().into(), RoleKey::new(key)))
}

/// The online roles' keys, with their public keys.
fn online(args: &OnlineKeyArgs) -> Result<(OnlineKeys, [PublicKey; 3])> {
    let p = args.passphrase_file.as_deref();
    let (index_public, index) = role(&args.index_key, p)?;
    let (snapshot_public, snapshot) = role(&args.snapshot_key, p)?;
    let (timestamp_public, timestamp) = role(&args.timestamp_key, p)?;
    Ok((
        OnlineKeys {
            index,
            snapshot,
            timestamp,
        },
        [index_public, snapshot_public, timestamp_public],
    ))
}

/// The offline keys `specs`, with their public keys.
fn roles(
    specs: &[PathBuf],
    passphrase: Option<&Path>,
    tokens: &Tokens,
) -> Result<Vec<(RolePublicKey, RoleKey)>> {
    specs
        .iter()
        .map(|spec| offline_role(spec, passphrase, tokens))
        .collect()
}

/// Runs `ordin repo init`: the grants are read and every key is loaded
/// first, then the directory is made if it isn't there, and the
/// repository is made in it.
///
/// # Errors
///
/// The grants file breaks its format, a key couldn't be loaded, two roles
/// were given the same key, a threshold is above its keys, the directory
/// isn't empty or isn't safe, or a file couldn't be written.
pub fn init(args: &RepoInitArgs) -> Result<Made> {
    let grants = grants(&args.grants)?;
    let p = args.online.passphrase_file.as_deref();
    let tokens = Tokens::new(
        &args.token,
        args.root_key
            .iter()
            .chain(&args.targets_key)
            .map(PathBuf::as_path),
    )?;
    let root = roles(&args.root_key, p, &tokens)?;
    let targets = roles(&args.targets_key, p, &tokens)?;
    let (online, [index_public, snapshot_public, timestamp_public]) = online(&args.online)?;
    let mut made_keys: Vec<(&'static str, RolePublicKey)> = Vec::new();
    for (name, list) in [("root", &root), ("targets", &targets)] {
        made_keys.extend(list.iter().map(|(public, _)| (name, *public)));
    }
    made_keys.extend([
        ("index", index_public.into()),
        ("snapshot", snapshot_public.into()),
        ("timestamp", timestamp_public.into()),
    ]);
    let offline = |list: Vec<(RolePublicKey, RoleKey)>, threshold| OfflineKeys {
        keys: list.into_iter().map(|(_, key)| key).collect(),
        threshold,
    };
    match DirBuilder::new().mode(0o755).create(&args.dir) {
        Ok(()) => {}
        Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e).with_context(|| args.dir.display().to_string()),
    }
    let mut out = LocalDir::create(&args.dir)?;
    let keys = InitKeys {
        root: offline(root, args.root_threshold),
        targets: offline(targets, args.targets_threshold),
        index: online.index,
        snapshot: online.snapshot,
        timestamp: online.timestamp,
    };
    let init = ordin_repo::init(
        &mut out,
        &keys,
        &grants,
        Timestamp::now(),
        &Lifetimes::default(),
    )?;
    Ok(Made {
        dir: args.dir.clone(),
        init,
        namespaces: grants.namespaces().len(),
        keys: made_keys,
        thresholds: [args.root_threshold, args.targets_threshold],
    })
}

/// What `read` makes of the open file `path`, which holds `what`.
fn credential<T>(
    path: &Path,
    what: &str,
    read: impl FnOnce(&File) -> Result<T, LoginError>,
) -> Result<T> {
    let file = files::open_regular(path, &format!("{what} must be a regular file"))?;
    read(&file).map_err(|e| {
        let at = path.display();
        match e {
            LoginError::Mode { .. } => anyhow::anyhow!("{at}: {e}; run chmod 600 {at}"),
            e => anyhow::anyhow!("{at}: {e}"),
        }
    })
}

/// Who `args` say logs in to a registry, if anyone.
fn registry_login(args: &RegistryArgs) -> Result<Option<Credentials>> {
    let (Some(user), Some(path)) = (&args.registry_user, &args.registry_password_file) else {
        return Ok(None);
    };
    credential(path, "a password file", |file| {
        Credentials::read(user.clone(), file)
    })
    .map(Some)
}

/// Who `args` say reads the repository at `url`, if anyone. What can't be
/// for such a URL is refused before any file is read.
fn login(url: &Url, args: &LoginArgs) -> Result<Option<Login>> {
    let web = args.token_file.is_some() || args.client_cert.is_some();
    let registry = args.registry.registry_user.is_some();
    if url.scheme() == "oci" {
        if web {
            bail!(
                "--token-file, --client-cert and --client-key are for a web server, at an https:// URL"
            );
        }
        return Ok(registry_login(&args.registry)?.map(Login::Registry));
    }
    if registry {
        bail!("--registry-user and --registry-password-file are for a registry, at an oci:// URL");
    }
    if !web {
        return Ok(None);
    }
    let token = args
        .token_file
        .as_deref()
        .map(|path| credential(path, "a token file", Token::read))
        .transpose()?;
    let certificate = match (&args.client_cert, &args.client_key) {
        (Some(certificate), Some(key)) => {
            let key = credential(key, "a private key file", ClientKey::read)?;
            Some(credential(certificate, "a certificate file", |file| {
                ClientCertificate::read(file, &key)
            })?)
        }
        _ => None,
    };
    Ok(Some(Login::Web { token, certificate }))
}

/// The registry at `url`, to be written as `args` say.
fn target(url: &Url, args: &RegistryArgs) -> Result<Target> {
    Ok(Target::new(url, registry_login(args)?, Options::default())?)
}

/// Runs `ordin repo push`.
///
/// # Errors
///
/// The URL isn't a registry's, the password file couldn't be read or
/// others have access to it, or the push failed: see [`ordin_repo::push`].
pub fn push(args: &RepoPushArgs) -> Result<Copied> {
    let target = target(&args.registry, &args.credentials)?;
    let mut out = LocalDir::open(&args.dir)?;
    copy(&args.dir, &mut out, &target)
}

/// Pushes the repository `out`, in `dir`, to `target`.
fn copy(dir: &Path, out: &mut LocalDir, target: &Target) -> Result<Copied> {
    Ok(Copied {
        dir: dir.to_owned(),
        registry: target.url().clone(),
        pushed: ordin_repo::push(out, target, Timestamp::now())?,
    })
}

/// Runs `ordin repo publish`.
///
/// # Errors
///
/// The `--trusted-root` file isn't a trusted root, a key couldn't be
/// loaded, or the publish failed: see [`ordin_repo::publish`]. With
/// `--oci`, also as [`push`]: the registry is checked before anything is
/// published, and if the push fails after that, the error says so.
pub fn publish(args: &RepoPublishArgs) -> Result<Done> {
    let sigstore = verify::trusted_root(args.trusted_root.as_deref())?;
    if args.oci.is_none() && args.credentials.registry_user.is_some() {
        bail!("--registry-user is for the registry that --oci gives");
    }
    let target = match &args.oci {
        Some(url) => Some(target(url, &args.credentials)?),
        None => None,
    };
    let (keys, _) = online(&args.online)?;
    // The bases' repository is read from its pinned root into a state of
    // its own, kept nowhere.
    let bases_state = State::at(None)?;
    let bases = match (&args.bases_in, &args.bases_pin) {
        (Some(dir), Some(pin)) => Some(
            Snapshot::open_local(dir, bases_state.path(), pin, Freshness::Enforce, &sigstore)
                .with_context(|| format!("the bases' repository, {}", dir.display()))?,
        ),
        _ => None,
    };
    let mut out = LocalDir::open(&args.dir)?;
    if let Some(target) = &target {
        ordin_repo::check_target(&mut out, target)?;
    }
    let published = ordin_repo::publish_with_bases(
        &mut out,
        &args.files,
        &keys,
        &sigstore,
        Timestamp::now(),
        &Lifetimes::default(),
        bases.as_ref(),
    )?;
    let copied = match &target {
        Some(target) => Some(copy(&args.dir, &mut out, target).with_context(|| {
            format!(
                "snapshot {} was published to {}, but not pushed; finish with ordin repo push",
                published.snapshot,
                args.dir.display()
            )
        })?),
        None => None,
    };
    Ok(Done {
        dir: args.dir.clone(),
        published,
        copied,
    })
}

/// Runs `ordin repo grants`: the grants are read and every key is loaded
/// first, then the repository is locked and its grants changed.
///
/// # Errors
///
/// The grants file breaks its format, a key couldn't be loaded, or the
/// change failed: see [`ordin_repo::set_grants`].
pub fn set_grants(args: &RepoGrantsArgs) -> Result<Granted> {
    let grants = grants(&args.grants)?;
    let tokens = Tokens::new(&args.token, args.targets_key.iter().map(PathBuf::as_path))?;
    let targets = roles(
        &args.targets_key,
        args.online.passphrase_file.as_deref(),
        &tokens,
    )?;
    let (online, _) = online(&args.online)?;
    let keys = GrantKeys {
        targets: targets.into_iter().map(|(_, key)| key).collect(),
        index: online.index,
        snapshot: online.snapshot,
        timestamp: online.timestamp,
    };
    let mut out = LocalDir::open(&args.dir)?;
    let set = ordin_repo::set_grants(
        &mut out,
        &grants,
        &keys,
        Timestamp::now(),
        &Lifetimes::default(),
    )?;
    Ok(Granted {
        dir: args.dir.clone(),
        set,
        namespaces: grants.namespaces().len(),
    })
}

/// The URL `repository` is, or `None` if it is a directory's path. A
/// directory whose name looks like a URL is given as `./NAME`.
fn url(repository: &Path) -> Result<Option<Url>> {
    let Some(text) = repository.to_str() else {
        return Ok(None);
    };
    let is_url = text.split_once("://").is_some_and(|(scheme, _)| {
        scheme.starts_with(|c: char| c.is_ascii_alphabetic())
            && scheme
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"+-.".contains(&b))
    });
    if !is_url {
        return Ok(None);
    }
    // The URL isn't shown: it could hold a password.
    let url = text
        .parse()
        .map_err(|e| anyhow::anyhow!("the repository's URL: {e}"))?;
    Ok(Some(url))
}

/// Runs `ordin repo verify`.
///
/// # Errors
///
/// A URL isn't one a repository can be at, `--mirror` or `--download-dir`
/// or a credential is given for a directory, a credential isn't for such a
/// URL or its file couldn't be read, the `--trusted-root` file isn't a trusted root, no temporary directory
/// could be made, or the repository doesn't verify.
pub fn verify(args: &RepoVerifyArgs) -> Result<Verified> {
    let sigstore = verify::trusted_root(args.trusted_root.as_deref())?;
    let freshness = freshness(args.allow_stale);
    let state = State::at(args.state.as_deref())?;
    let depth = if args.deep {
        Depth::Contents
    } else {
        Depth::Packages
    };
    if let Some(updates) = UpdatesRepo::from_args(&args.updates, args.state.as_deref())? {
        return verify_with_updates(args, &updates, &state, freshness, &sigstore, depth);
    }
    let checked = if let Some(url) = url(&args.repository)? {
        ordin_repo::verify_remote(
            &remote(&url, &args.mirrors, &args.login)?,
            args.download_dir.as_deref(),
            state.path(),
            &args.root,
            freshness,
            &sigstore,
            depth,
        )?
    } else {
        refuse_url_options(args)?;
        ordin_repo::verify(
            &args.repository,
            state.path(),
            &args.root,
            freshness,
            &sigstore,
            depth,
        )?
    };
    Ok(Verified {
        repository: args.repository.clone(),
        root: args.root,
        state: args.state.clone(),
        checked,
        updates: None,
    })
}

/// Runs `ordin repo verify --updates-repo`: checks the repository, then
/// the updates repository, whose updates may be on the repository's bases
/// (ORD-341).
fn verify_with_updates(
    args: &RepoVerifyArgs,
    updates: &UpdatesRepo,
    state: &State,
    freshness: Freshness,
    sigstore: &TrustedRoot,
    depth: Depth,
) -> Result<Verified> {
    let remote = match url(&args.repository)? {
        Some(url) => Some(remote(&url, &args.mirrors, &args.login)?),
        None => {
            refuse_url_options(args)?;
            None
        }
    };
    let bases = match &remote {
        Some(remote) => Snapshot::open(
            remote,
            args.download_dir.as_deref(),
            state.path(),
            &args.root,
            freshness,
            sigstore,
        )?,
        None => Snapshot::open_local(
            &args.repository,
            state.path(),
            &args.root,
            freshness,
            sigstore,
        )?,
    };
    let checked = bases.check(None, depth)?;
    let elsewhere = updates.open(freshness, sigstore)?;
    let updates_checked = elsewhere
        .check(Some(&bases), depth)
        .context("the updates repository")?;
    Ok(Verified {
        repository: args.repository.clone(),
        root: args.root,
        state: args.state.clone(),
        checked,
        updates: Some(UpdatesVerified {
            url: updates.url.clone(),
            root: updates.pin,
            state: args.updates.updates_state.clone(),
            checked: updates_checked,
        }),
    })
}

/// Refuses the options only a repository at a URL takes, for one given
/// as a directory's path.
fn refuse_url_options(args: &RepoVerifyArgs) -> Result<()> {
    if !args.mirrors.is_empty() || args.download_dir.is_some() {
        bail!(
            "{}: is a directory's path; --mirror and --download-dir are for a repository at a URL",
            args.repository.display()
        );
    }
    if has_login(&args.login) {
        bail!(
            "{}: is a directory's path; credentials are for a repository at a URL",
            args.repository.display()
        );
    }
    Ok(())
}

/// Runs `ordin repo gc`. A dry run takes the repository's lock but leaves
/// every file as it is, even the temporary files an interrupted publish
/// left.
///
/// # Errors
///
/// The repository couldn't be opened, or garbage collection failed: see
/// [`ordin_repo::collect`].
pub fn gc(args: &RepoGcArgs) -> Result<Cleaned> {
    let mut out = if args.dry_run {
        LocalDir::inspect(&args.dir)?
    } else {
        LocalDir::open(&args.dir)?
    };
    let collected = ordin_repo::collect(
        &mut out,
        &Retention::days(args.window, args.grace),
        Timestamp::now(),
        args.dry_run,
    )?;
    Ok(Cleaned {
        dir: args.dir.clone(),
        collected,
        dry_run: args.dry_run,
    })
}

/// The role public keys in the files `paths`, Ed25519 or P-256, or
/// `None` if there are none.
fn public_keys(paths: &[PathBuf]) -> Result<Option<Vec<RolePublicKey>>> {
    if paths.is_empty() {
        return Ok(None);
    }
    paths
        .iter()
        .map(|path| {
            let bytes = files::read_small(path, MAX_KEY_FILE_SIZE as u64, "a public key file")?;
            Ok(RolePublicKeyFile::from_bytes(&bytes)
                .with_context(|| path.display().to_string())?
                .key)
        })
        .collect::<Result<_>>()
        .map(Some)
}

/// The public key in the file `path`, if one is given.
fn public_key(path: Option<&Path>) -> Result<Option<PublicKey>> {
    path.map(verify::trusted_key).transpose()
}

/// Reads the draft file `path`.
fn read_draft(path: &Path) -> Result<Draft> {
    let bytes = files::read_small(path, MAX_DRAFT, "a draft")?;
    Draft::from_bytes(&bytes).with_context(|| path.display().to_string())
}

/// Writes `draft` as the new file `out`.
fn write_draft(out: &Path, draft: &Draft) -> Result<()> {
    files::write_new(out, &draft.to_bytes()?, 0o644)
}

/// Runs `ordin repo root`: every key is read first, then the repository
/// is locked, and the draft made and written. The repository is left as
/// it is.
///
/// # Errors
///
/// A public key file couldn't be read, the repository couldn't be opened
/// or doesn't verify, the new root would break the format's rules, or the
/// draft file exists or couldn't be written.
pub fn draft_root(args: &RepoRootArgs) -> Result<Drafted> {
    let change = RootChange {
        root: public_keys(&args.root_key)?,
        root_threshold: args.root_threshold,
        targets: public_keys(&args.targets_key)?,
        targets_threshold: args.targets_threshold,
        snapshot: public_key(args.snapshot_key.as_deref())?,
        timestamp: public_key(args.timestamp_key.as_deref())?,
    };
    let mut out = LocalDir::inspect(&args.dir)?;
    let draft = ordin_repo::draft_root(&mut out, &change, Timestamp::now(), &Lifetimes::default())?;
    write_draft(&args.out, &draft)?;
    Ok(Drafted {
        dir: args.dir.clone(),
        out: args.out.clone(),
        draft,
    })
}

/// Runs `ordin repo targets`: the grants and key are read first, then
/// the repository is locked, the new grants file written into it, and the
/// draft made and written.
///
/// # Errors
///
/// The grants file breaks its format, the public key file couldn't be
/// read, the repository couldn't be opened or doesn't verify, the draft
/// would break the format's rules, or a file exists or couldn't be
/// written.
pub fn draft_targets(args: &RepoTargetsArgs) -> Result<Drafted> {
    let grants = args.grants.as_deref().map(grants).transpose()?;
    let index = public_key(args.index_key.as_deref())?;
    let mut out = LocalDir::open(&args.dir)?;
    let draft = ordin_repo::draft_targets(
        &mut out,
        grants.as_ref(),
        index.as_ref(),
        Timestamp::now(),
        &Lifetimes::default(),
    )?;
    write_draft(&args.out, &draft)?;
    Ok(Drafted {
        dir: args.dir.clone(),
        out: args.out.clone(),
        draft,
    })
}

/// The grants a `targets` draft lists, read from `path`, which must be
/// exactly them; none for a root draft.
fn draft_grants(draft: &Draft, path: Option<&Path>) -> Result<Option<Grants>> {
    match (draft.contents(), path) {
        (Contents::Targets(layout), Some(path)) => {
            let grants = grants(path)?;
            if GrantsTarget::of(&grants.to_bytes()) != layout.grants {
                bail!(
                    "{}: aren't the grants the draft lists, {}",
                    path.display(),
                    layout.grants.file_name()
                );
            }
            Ok(Some(grants))
        }
        (Contents::Targets(_), None) => {
            bail!("a targets draft is signed only with --grants, the grants it lists, to show them")
        }
        (Contents::Root(_), Some(_)) => {
            bail!("a root draft lists no grants; --grants is for a targets draft")
        }
        (Contents::Root(_), None) => Ok(None),
    }
}

/// Runs `ordin repo sign`: the draft, its grants and the key are read,
/// what the draft says is shown and the signer asked, unless `--yes`, and
/// the draft file is replaced with the draft signed.
///
/// # Errors
///
/// The draft or grants file couldn't be read or breaks its format, the
/// grants aren't the draft's, the key couldn't be loaded, the signer said
/// no or couldn't be asked, the draft has expired or is signed with the
/// key already, or the file couldn't be written.
pub fn sign(args: &RepoSignArgs) -> Result<SignedDraft> {
    sign_asking(args, passphrase::confirm)
}

/// [`sign`], asking with `ask`, which shows its first argument and asks
/// its second.
fn sign_asking(
    args: &RepoSignArgs,
    ask: impl FnOnce(&str, &str) -> Result<bool>,
) -> Result<SignedDraft> {
    let mut draft = read_draft(&args.draft)?;
    let grants = draft_grants(&draft, args.grants.as_deref())?;
    let tokens = Tokens::new(&args.token, [args.key.as_path()])?;
    let key = match uri_of(&args.key)? {
        Some(_) if args.passphrase_file.is_some() => {
            bail!("a key in a token takes its PIN, not a --passphrase-file")
        }
        Some(uri) => tokens.role_key(&uri)?,
        None => RoleKey::new(keys::load(&args.key, args.passphrase_file.as_deref())?),
    };
    let public = key.public_key();
    if !args.yes {
        let shown = output::repo::draft_review(&draft, grants.as_ref());
        let question = format!("Sign this draft with {public}? [y/N] ");
        if !ask(&shown, &question)? {
            bail!("{}: not signed", args.draft.display());
        }
    }
    draft.sign(&key, Timestamp::now())?;
    let bytes = draft.to_bytes()?;
    sign::replace(&args.draft, |w| Ok(w.write_all(&bytes)?))?;
    Ok(SignedDraft {
        path: args.draft.clone(),
        draft,
        key: public,
        grants,
    })
}

/// Runs `ordin repo apply`: the drafts are read and the online keys
/// loaded first, then the repository is locked and the drafts applied.
///
/// # Errors
///
/// A draft couldn't be read or breaks its format, a key couldn't be
/// loaded, or applying failed: see [`ordin_repo::apply`].
pub fn apply(args: &RepoApplyArgs) -> Result<AppliedDrafts> {
    let drafts = args
        .drafts
        .iter()
        .map(|path| read_draft(path))
        .collect::<Result<Vec<_>>>()?;
    let (online, _) = online(&args.online)?;
    let mut out = LocalDir::open(&args.dir)?;
    let applied = ordin_repo::apply(
        &mut out,
        &drafts,
        &online,
        Timestamp::now(),
        &Lifetimes::default(),
    )?;
    Ok(AppliedDrafts {
        dir: args.dir.clone(),
        applied,
    })
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    use ordin_repo::grants::Namespace;
    use ordin_sign::{SecretKey, SecretKeyFile};

    use super::*;
    use crate::cli::TokenArgs;

    /// A repository in `d`, its root key in the file `d/root`, and a draft
    /// of its next root in `d/root.draft`, with the draft and the root's
    /// public key.
    fn drafted(d: &Path) -> (Draft, PublicKey) {
        let root = SecretKey::generate().unwrap();
        let sealed = SecretKeyFile::seal(&root, None).unwrap().to_bytes();
        files::write_new(&d.join("root"), &sealed, 0o600).unwrap();
        let public = root.public_key();
        let role = || RoleKey::new(SecretKey::generate().unwrap());
        let keys = InitKeys {
            root: OfflineKeys::one(RoleKey::new(root)),
            targets: OfflineKeys::one(role()),
            index: role(),
            snapshot: role(),
            timestamp: role(),
        };
        let grants = Grants::new(vec![Namespace {
            name: "all".to_owned(),
            provides: vec!["*".to_owned()],
            keys: vec![SecretKey::generate().unwrap().public_key()],
            identities: Vec::new(),
        }])
        .unwrap();
        let repo = d.join("repo");
        fs::create_dir(&repo).unwrap();
        let mut out = LocalDir::create(&repo).unwrap();
        ordin_repo::init(
            &mut out,
            &keys,
            &grants,
            Timestamp::now(),
            &Lifetimes::default(),
        )
        .unwrap();
        drop(out);
        let draft = ordin_repo::draft_root(
            &mut LocalDir::inspect(&repo).unwrap(),
            &RootChange::default(),
            Timestamp::now(),
            &Lifetimes::default(),
        )
        .unwrap();
        write_draft(&d.join("root.draft"), &draft).unwrap();
        (draft, public)
    }

    #[test]
    fn a_draft_is_signed_only_once_the_signer_says_yes() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        let (draft, public) = drafted(d);
        let path = d.join("root.draft");
        let mut args = RepoSignArgs {
            draft: path.clone(),
            key: d.join("root"),
            grants: None,
            yes: false,
            passphrase_file: None,
            token: TokenArgs {
                pkcs11_module: None,
                pin_file: None,
            },
            json: false,
        };
        let public = RolePublicKey::from(public);
        let asked = RefCell::new(Vec::new());
        let e = sign_asking(&args, |shown, question| {
            asked
                .borrow_mut()
                .push((shown.to_owned(), question.to_owned()));
            Ok(false)
        })
        .unwrap_err();
        assert_eq!(e.to_string(), format!("{}: not signed", path.display()));
        assert_eq!(fs::read(&path).unwrap(), draft.to_bytes().unwrap());
        let asked = asked.into_inner();
        assert_eq!(asked.len(), 1);
        let (shown, question) = &asked[0];
        assert!(shown.starts_with("root version 2, expires "), "{shown}");
        assert!(shown.ends_with("\n0 signatures\n"), "{shown}");
        assert_eq!(*question, format!("Sign this draft with {public}? [y/N] "));
        // A question that can't be asked signs nothing either.
        let e = sign_asking(&args, |_, _| bail!("no terminal")).unwrap_err();
        assert_eq!(e.to_string(), "no terminal");
        assert_eq!(fs::read(&path).unwrap(), draft.to_bytes().unwrap());
        // Yes signs it, in place, readable by all.
        let signed = sign_asking(&args, |_, _| Ok(true)).unwrap();
        assert!(signed.draft.signed_by(&public).unwrap());
        assert_eq!(signed.key, public);
        assert_eq!(read_draft(&path).unwrap().signature_count(), 1);
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o644);
        // With --yes, nothing is asked.
        args.yes = true;
        let e = sign_asking(&args, |_, _| bail!("asked")).unwrap_err();
        assert!(e.to_string().contains("already"), "{e}");
    }
}
