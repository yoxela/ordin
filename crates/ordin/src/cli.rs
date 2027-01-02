// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! The command line.

use std::num::NonZeroU64;
use std::path::PathBuf;

use clap::{ArgGroup, Args, Parser, Subcommand};
use ordin_core::{Arch, Facet, PackageName};
use ordin_depexpr::Expr;
use ordin_fetch::Url;
use ordin_image::Size;
use ordin_pack::OwnerOverride;
use ordin_tree::TreePath;

/// Ordin, the package manager for Linux servers.
#[derive(Debug, Parser)]
#[command(name = "ordin", version)]
pub struct Cli {
    /// What to do.
    #[command(subcommand)]
    pub command: Command,
}

/// The commands.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Make a package from an install root.
    Pack(Box<PackArgs>),
    /// Show what a package holds: a package file, without installing or
    /// unpacking it, or an installed package.
    Show(ShowArgs),
    /// Sign a package with a key, or sign it again.
    Sign(SignArgs),
    /// Check that a package is intact and signed by a key you trust, or
    /// check a system's store.
    Verify(VerifyArgs),
    /// Warn about likely mistakes in a package, before it is published.
    Lint(LintArgs),
    /// Write a package's files to a new directory, without root.
    Unpack(UnpackArgs),
    /// Remove old generations, and the objects nothing kept refers to:
    /// ordind does it, as a job, unless --root names another system.
    Gc(GcArgs),
    /// List, follow or cancel the daemon's jobs.
    #[command(subcommand)]
    Job(JobCommand),
    /// Work out what a change would do, from the repository this system
    /// is set up to use, and change nothing: ordind makes the plan, checks
    /// it, and keeps it for an hour.
    #[command(subcommand)]
    Plan(PlanCommand),
    /// Stage the generation a plan makes, by the plan's digest, as `ordin
    /// plan` said it: ordind fetches and checks what the store lacks, as a
    /// job, and the running system stays as it is.
    Apply(ApplyArgs),
    /// Work out what a request installs, from a directory of packages.
    Resolve(Box<ResolveArgs>),
    /// Install a first generation into an empty root, from a directory of
    /// packages.
    Install(Box<InstallArgs>),
    /// Make a disk image: an EFI system partition, and a root file system
    /// holding a first generation, ready for boot entries. Needs root.
    Image(Box<ImageArgs>),
    /// Show a system's refs and generations.
    Status(StatusArgs),
    /// List the packages a generation installs.
    List(ListArgs),
    /// Name the installed packages that paths are from.
    Owns(OwnsArgs),
    /// Manage signing keys.
    #[command(subcommand)]
    Key(KeyCommand),
    /// Make a repository, publish packages to one, change its grants or
    /// keys, collect its garbage, or check it as a host would.
    #[command(subcommand)]
    Repo(RepoCommand),
}

/// `ordin repo`.
#[derive(Debug, Subcommand)]
pub enum RepoCommand {
    /// Make a repository, with an empty first snapshot, signed with a key
    /// for each TUF role.
    Init(RepoInitArgs),
    /// Publish packages to a repository as a new snapshot, signed with the
    /// online roles' keys.
    Publish(Box<RepoPublishArgs>),
    /// Make an OCI registry a copy of a repository: upload what it lacks of
    /// the current snapshot, and then move it to that snapshot. A push
    /// that was interrupted is finished by running it again.
    Push(RepoPushArgs),
    /// Change who may publish what to a repository: its grants, signed
    /// with the `targets` keys and the online roles' keys, on one machine.
    Grants(RepoGrantsArgs),
    /// Draft the next root of a repository, to be signed offline one key
    /// at a time with `ordin repo sign`: new keys or thresholds for its
    /// roles, or the same ones renewed.
    Root(RepoRootArgs),
    /// Draft the next `targets` metadata of a repository, to be signed
    /// offline one key at a time with `ordin repo sign`: new grants, a new
    /// `index` key, or the same ones renewed.
    Targets(RepoTargetsArgs),
    /// Sign a draft with one key, after showing what it says. The draft
    /// file is replaced with the draft signed.
    Sign(RepoSignArgs),
    /// Apply drafts signed by their thresholds, a root, a `targets` or
    /// both, and sign the online roles anew with their keys.
    Apply(RepoApplyArgs),
    /// Remove what no kept snapshot reaches: every snapshot that is
    /// neither current nor current within the window, and every object and
    /// chunk nothing kept refers to, once it is older than the grace.
    Gc(RepoGcArgs),
    /// Check a repository as a host would: its TUF metadata from a pinned
    /// root, then every package of its current snapshot, against the
    /// snapshot's grants.
    Verify(Box<RepoVerifyArgs>),
}

/// The online roles' keys, which every publish signs with.
#[derive(Debug, Args)]
pub struct OnlineKeyArgs {
    /// The secret key file of the `index` role, which lists each
    /// snapshot.
    #[arg(long, value_name = "NAME")]
    pub index_key: PathBuf,
    /// The secret key file of the `snapshot` role.
    #[arg(long, value_name = "NAME")]
    pub snapshot_key: PathBuf,
    /// The secret key file of the `timestamp` role.
    #[arg(long, value_name = "NAME")]
    pub timestamp_key: PathBuf,
    /// Read the passphrase of every key from this file instead of asking
    /// for it. Every key given must then be encrypted.
    #[arg(long, value_name = "FILE")]
    pub passphrase_file: Option<PathBuf>,
}

/// A hardware token or HSM that holds keys given as `pkcs11:` URIs
/// (ORD-313), such as `pkcs11:token=ordin;object=root-1`.
#[derive(Debug, Args)]
pub struct TokenArgs {
    /// The token's PKCS#11 module: an absolute path to a file that only
    /// root and you could have put there. Needed when a key is a
    /// `pkcs11:` URI, and refused when none is.
    #[arg(long, value_name = "PATH")]
    pub pkcs11_module: Option<PathBuf>,
    /// Read the token's user PIN from this file instead of asking for it.
    /// It must belong to root or to you, and be readable by its owner
    /// only.
    #[arg(long, value_name = "FILE", requires = "pkcs11_module")]
    pub pin_file: Option<PathBuf>,
}

/// `ordin repo init`.
#[derive(Debug, Args)]
pub struct RepoInitArgs {
    /// The directory to make the repository in: empty, or not there yet.
    pub dir: PathBuf,
    /// The repository's grants, a TOML file: which keys and sigstore
    /// identities may publish which names.
    #[arg(long, value_name = "FILE")]
    pub grants: PathBuf,
    /// A secret key file of the `root` role, or a `pkcs11:` URI of a key
    /// in a hardware token; give it once for each root key. Keep them
    /// offline.
    #[arg(long, value_name = "NAME", required = true)]
    pub root_key: Vec<PathBuf>,
    /// How many of the root keys must sign each new root.
    #[arg(long, value_name = "N", default_value = "1")]
    pub root_threshold: NonZeroU64,
    /// A secret key file of the `targets` role, or a `pkcs11:` URI of a
    /// key in a hardware token; give it once for each `targets` key. Keep
    /// them offline.
    #[arg(long, value_name = "NAME", required = true)]
    pub targets_key: Vec<PathBuf>,
    /// How many of the `targets` keys must sign each new `targets`.
    #[arg(long, value_name = "N", default_value = "1")]
    pub targets_threshold: NonZeroU64,
    /// The online roles' keys.
    #[command(flatten)]
    pub online: OnlineKeyArgs,
    /// The token that holds the keys given as `pkcs11:` URIs.
    #[command(flatten)]
    pub token: TokenArgs,
    /// Print the result as JSON.
    #[arg(long)]
    pub json: bool,
}

/// Who reads or writes a registry.
#[derive(Debug, Args)]
pub struct RegistryArgs {
    /// The user name to log in to the registry with.
    #[arg(long, value_name = "NAME", requires = "registry_password_file")]
    pub registry_user: Option<String>,
    /// Read that user's password, or access token, from this file. It must
    /// belong to you or root, and nobody else may have any access to it.
    #[arg(long, value_name = "FILE", requires = "registry_user")]
    pub registry_password_file: Option<PathBuf>,
}

/// Who reads a repository that isn't public. Only the repository's own
/// URL is told, never a `--mirror`.
#[derive(Debug, Args)]
pub struct LoginArgs {
    /// Send the bearer token in this file to the repository's web server.
    /// The file must belong to you or root, and nobody else may have any
    /// access to it. No --mirror is sent it.
    #[arg(long, value_name = "FILE")]
    pub token_file: Option<PathBuf>,
    /// Show the repository's web server the client certificate in this PEM
    /// file, with any others that lead from it to a CA after it. No
    /// --mirror is shown it.
    #[arg(long, value_name = "FILE", requires = "client_key")]
    pub client_cert: Option<PathBuf>,
    /// The certificate's private key, a PEM file, not encrypted. It must
    /// belong to you or root, and nobody else may have any access to it.
    #[arg(long, value_name = "FILE", requires = "client_cert")]
    pub client_key: Option<PathBuf>,
    /// Who reads a registry. No `--mirror` is told.
    #[command(flatten)]
    pub registry: RegistryArgs,
}

/// `ordin repo push`.
#[derive(Debug, Args)]
pub struct RepoPushArgs {
    /// The repository's directory.
    pub dir: PathBuf,
    /// The registry to make a copy of it: oci://HOST/NAME.
    pub registry: Url,
    /// Who writes to it.
    #[command(flatten)]
    pub credentials: RegistryArgs,
    /// Print the result as JSON.
    #[arg(long)]
    pub json: bool,
}

/// `ordin repo publish`.
#[derive(Debug, Args)]
pub struct RepoPublishArgs {
    /// The repository's directory.
    pub dir: PathBuf,
    /// The package files to publish. With none, the current snapshot is
    /// published again under a new name, which renews its metadata.
    pub files: Vec<PathBuf>,
    /// The online roles' keys.
    #[command(flatten)]
    pub online: OnlineKeyArgs,
    /// Then push the repository to this registry, oci://HOST/NAME, as
    /// `ordin repo push` does. The registry is asked first whether it can
    /// take it, so one that can't leaves the repository as it was.
    #[arg(long, value_name = "URL")]
    pub oci: Option<Url>,
    /// The directory of the repository that holds the bases of updates
    /// published here, if they aren't in this one: a vendor's entitled
    /// repository, when this one is public. An update is then taken if its
    /// base is there, and one of its signers is granted its name by both
    /// repositories' grants.
    #[arg(long, value_name = "DIR", requires = "bases_pin")]
    pub bases_in: Option<PathBuf>,
    /// The root to trust for --bases-in, as `sha256:` and the SHA-256
    /// digest of one of its root files. Nothing is trusted on first use.
    #[arg(long, value_name = "PIN", requires = "bases_in")]
    pub bases_pin: Option<ordin_repo::RootPin>,
    /// Who writes to the registry.
    #[command(flatten)]
    pub credentials: RegistryArgs,
    /// Check sigstore signatures against this trusted root
    /// (trusted_root.json) instead of Sigstore's public-good instance.
    #[arg(long, value_name = "FILE")]
    pub trusted_root: Option<PathBuf>,
    /// Print the result as JSON.
    #[arg(long)]
    pub json: bool,
}

/// `ordin repo grants`.
#[derive(Debug, Args)]
pub struct RepoGrantsArgs {
    /// The repository's directory.
    pub dir: PathBuf,
    /// The new grants, a TOML file, as `ordin repo init --grants` takes.
    /// The same grants again renew the `targets` metadata.
    pub grants: PathBuf,
    /// A secret key file of the `targets` role, or a `pkcs11:` URI of a
    /// key in a hardware token; give it once for each key that signs, as
    /// many as the threshold.
    #[arg(long, value_name = "NAME", required = true)]
    pub targets_key: Vec<PathBuf>,
    /// The online roles' keys.
    #[command(flatten)]
    pub online: OnlineKeyArgs,
    /// The token that holds the keys given as `pkcs11:` URIs.
    #[command(flatten)]
    pub token: TokenArgs,
    /// Print the result as JSON.
    #[arg(long)]
    pub json: bool,
}

/// `ordin repo root`.
#[derive(Debug, Args)]
pub struct RepoRootArgs {
    /// The repository's directory.
    pub dir: PathBuf,
    /// Write the draft to this file, which mustn't exist yet.
    #[arg(long, value_name = "FILE")]
    pub out: PathBuf,
    /// A public key file of the `root` role, for the new root: Ed25519, or
    /// ECDSA P-256 for a key in a hardware token. Give it once for each
    /// key, the whole new set. Without it, the root keys stay as they
    /// are.
    #[arg(long, value_name = "FILE")]
    pub root_key: Vec<PathBuf>,
    /// How many of the root keys must sign each new root.
    #[arg(long, value_name = "N")]
    pub root_threshold: Option<NonZeroU64>,
    /// A public key file of the `targets` role, for the new root: Ed25519,
    /// or ECDSA P-256 for a key in a hardware token. Give it once for
    /// each key, the whole new set. A `targets` draft signed with the new
    /// keys must be applied with the root.
    #[arg(long, value_name = "FILE")]
    pub targets_key: Vec<PathBuf>,
    /// How many of the `targets` keys must sign each new `targets`.
    #[arg(long, value_name = "N")]
    pub targets_threshold: Option<NonZeroU64>,
    /// The public key file of a new `snapshot` key.
    #[arg(long, value_name = "FILE")]
    pub snapshot_key: Option<PathBuf>,
    /// The public key file of a new `timestamp` key.
    #[arg(long, value_name = "FILE")]
    pub timestamp_key: Option<PathBuf>,
    /// Print the result as JSON.
    #[arg(long)]
    pub json: bool,
}

/// `ordin repo targets`.
#[derive(Debug, Args)]
pub struct RepoTargetsArgs {
    /// The repository's directory.
    pub dir: PathBuf,
    /// Write the draft to this file, which mustn't exist yet.
    #[arg(long, value_name = "FILE")]
    pub out: PathBuf,
    /// The new grants, a TOML file, as `ordin repo init --grants` takes.
    /// It is written into the repository, where nothing uses it until
    /// the draft is applied. Without it, the grants stay as they are.
    #[arg(long, value_name = "FILE")]
    pub grants: Option<PathBuf>,
    /// The public key file of a new `index` key.
    #[arg(long, value_name = "FILE")]
    pub index_key: Option<PathBuf>,
    /// Print the result as JSON.
    #[arg(long)]
    pub json: bool,
}

/// `ordin repo sign`.
#[derive(Debug, Args)]
pub struct RepoSignArgs {
    /// The draft file, which is replaced with the draft signed.
    pub draft: PathBuf,
    /// The secret key file to sign with, or a `pkcs11:` URI of a key in a
    /// hardware token: a root key for a root draft, or a `targets` key for
    /// a `targets` draft. A new root is signed by the root keys before it
    /// and by its own.
    #[arg(long, value_name = "NAME")]
    pub key: PathBuf,
    /// The grants a `targets` draft lists, a TOML file, to be shown before
    /// signing. Needed for a `targets` draft: its grants are signed, not
    /// only named.
    #[arg(long, value_name = "FILE")]
    pub grants: Option<PathBuf>,
    /// Sign without showing the draft and asking first.
    #[arg(long)]
    pub yes: bool,
    /// Read the key's passphrase from this file instead of asking for it.
    #[arg(long, value_name = "FILE")]
    pub passphrase_file: Option<PathBuf>,
    /// The token that holds the key, if it is a `pkcs11:` URI.
    #[command(flatten)]
    pub token: TokenArgs,
    /// Print the result as JSON.
    #[arg(long)]
    pub json: bool,
}

/// `ordin repo apply`.
#[derive(Debug, Args)]
pub struct RepoApplyArgs {
    /// The repository's directory.
    pub dir: PathBuf,
    /// The signed drafts: a root, a `targets`, or one of each. Running
    /// an interrupted apply again finishes it.
    #[arg(required = true)]
    pub drafts: Vec<PathBuf>,
    /// The online roles' keys, as the root in effect after trusts them.
    #[command(flatten)]
    pub online: OnlineKeyArgs,
    /// Print the result as JSON.
    #[arg(long)]
    pub json: bool,
}

/// `ordin repo gc`.
#[derive(Debug, Args)]
pub struct RepoGcArgs {
    /// The repository's directory.
    pub dir: PathBuf,
    /// Keep every snapshot that was current within this many days.
    #[arg(long, value_name = "DAYS", default_value_t = ordin_repo::DEFAULT_WINDOW_DAYS)]
    pub window: u32,
    /// Leave a file that no kept snapshot reaches until it is this many
    /// days old.
    #[arg(long, value_name = "DAYS", default_value_t = ordin_repo::DEFAULT_GRACE_DAYS)]
    pub grace: u32,
    /// Say what would be removed, and remove nothing.
    #[arg(long)]
    pub dry_run: bool,
    /// Print the result as JSON.
    #[arg(long)]
    pub json: bool,
}

/// `ordin repo verify`.
#[derive(Debug, Args)]
pub struct RepoVerifyArgs {
    /// The repository: its directory, or the URL it is served at:
    /// https://… for a web server, and oci://HOST/NAME for a registry.
    pub repository: PathBuf,
    /// Another URL the repository is served at. The fastest is asked
    /// first, and another if it fails. Repeat for each. Nothing a mirror
    /// serves is trusted before it is checked.
    #[arg(long = "mirror", value_name = "URL")]
    pub mirrors: Vec<Url>,
    /// Who reads it, if its own URL isn't public.
    #[command(flatten)]
    pub login: LoginArgs,
    /// Download the repository's files to this directory and leave them
    /// there, so that a check that was interrupted continues when it is
    /// run again. It is made, owner-only, if it isn't there. Without it,
    /// files are downloaded to a temporary directory.
    #[arg(long, value_name = "DIR")]
    pub download_dir: Option<PathBuf>,
    /// The root to trust, as `sha256:` and the SHA-256 digest of one of
    /// the repository's root files (`metadata/N.root.json`). Nothing is
    /// trusted on first use: without the right pin, nothing verifies.
    #[arg(long, value_name = "PIN")]
    pub root: ordin_repo::RootPin,
    /// Keep the metadata that verified in this directory, so that a later
    /// check starts from it and can't be rolled back. It is made,
    /// owner-only, if it isn't there. Without it, nothing is kept.
    #[arg(long, value_name = "DIR")]
    pub state: Option<PathBuf>,
    /// Accept metadata that has expired, and say so. Every signature and
    /// version is still checked; only a person should ever allow this.
    #[arg(long)]
    pub allow_stale: bool,
    /// Also read everything a host would fetch to install each package:
    /// its chunk index, license texts and trees, and each of its files,
    /// put together from its chunks and checked against its tree. This
    /// reads every chunk, so it takes a while on a large repository.
    #[arg(long)]
    pub deep: bool,
    /// Check sigstore signatures against this trusted root
    /// (trusted_root.json) instead of Sigstore's public-good instance.
    #[arg(long, value_name = "FILE")]
    pub trusted_root: Option<PathBuf>,
    /// Also check a repository of updates of this one's packages: every
    /// update there must be on a base in one of the two, and one of its
    /// signers granted its name by both repositories' grants.
    #[command(flatten)]
    pub updates: UpdatesRepoArgs,
    /// Print the result as JSON.
    #[arg(long)]
    pub json: bool,
}

/// Where `--version-from` makes the version from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum VersionFrom {
    /// The git checkout at the working directory.
    Git,
}

/// `ordin key`.
#[derive(Debug, Subcommand)]
pub enum KeyCommand {
    /// Make a new Ed25519 key pair: NAME, the secret key, and NAME.pub.
    /// With --pkcs11, make the key pair in a hardware token instead,
    /// where its secret can never be let out.
    Generate(KeyGenerateArgs),
    /// Write the public key file of a key in a hardware token, for
    /// `ordin repo root` and `ordin repo targets` to name it by.
    Public(KeyPublicArgs),
}

/// The kinds of key a hardware token may make.
#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum KeyType {
    /// Ed25519, as every Ordin key is.
    Ed25519,
    /// ECDSA P-256, for a token that can't hold Ed25519.
    P256,
}

/// `ordin key generate`.
#[derive(Debug, Args)]
pub struct KeyGenerateArgs {
    /// The secret key file to write; the public key goes in NAME.pub.
    /// With --pkcs11, the public key file to write.
    pub name: PathBuf,
    /// Who or what the key is for, written in the public key file.
    #[arg(long)]
    pub comment: Option<String>,
    /// Read the passphrase from this file instead of asking for it.
    #[arg(long, value_name = "FILE", conflicts_with_all = ["no_passphrase", "pkcs11"])]
    pub passphrase_file: Option<PathBuf>,
    /// Store the secret key in the clear, protected only by its file's
    /// permissions.
    #[arg(long, conflicts_with = "pkcs11")]
    pub no_passphrase: bool,
    /// Make the key pair in a hardware token, labelled and identified as
    /// this `pkcs11:` URI says, such as `pkcs11:token=ordin;object=root-1`.
    #[arg(long, value_name = "URI", requires = "pkcs11_module")]
    pub pkcs11: Option<String>,
    /// The kind of key to make in the token.
    #[arg(long = "type", value_name = "TYPE", requires = "pkcs11")]
    pub key_type: Option<KeyType>,
    /// The token.
    #[command(flatten)]
    pub token: TokenArgs,
    /// Print the result as JSON.
    #[arg(long)]
    pub json: bool,
}

/// `ordin key public`.
#[derive(Debug, Args)]
pub struct KeyPublicArgs {
    /// The key, a `pkcs11:` URI such as `pkcs11:token=ordin;object=root-1`.
    pub key: String,
    /// The public key file to write, which mustn't exist yet.
    #[arg(long, value_name = "FILE")]
    pub out: PathBuf,
    /// Who or what the key is for, written in the public key file.
    #[arg(long)]
    pub comment: Option<String>,
    /// The token.
    #[command(flatten)]
    pub token: TokenArgs,
    /// Print the result as JSON.
    #[arg(long)]
    pub json: bool,
}

/// `ordin sign`.
#[derive(Debug, Args)]
pub struct SignArgs {
    /// The package file.
    pub file: PathBuf,
    /// The secret key file to sign with.
    #[arg(
        long,
        value_name = "NAME",
        required_unless_present = "sigstore",
        conflicts_with = "sigstore"
    )]
    pub key: Option<PathBuf>,
    /// Read the key's passphrase from this file instead of asking for it.
    #[arg(long, value_name = "FILE", conflicts_with = "sigstore")]
    pub passphrase_file: Option<PathBuf>,
    /// Sign keylessly with sigstore: with the CI job's OIDC identity,
    /// recorded in the public transparency log.
    #[arg(long)]
    pub sigstore: bool,
    /// Read the OIDC identity token from this file instead of the CI
    /// environment. It must be readable by its owner only.
    // Without --key, --sigstore is required (see `key`), so conflicting
    // with --key is what needs --sigstore: clap's `requires` takes a flag's
    // default for its presence.
    #[arg(long, value_name = "FILE", conflicts_with = "key")]
    pub identity_token_file: Option<PathBuf>,
    /// Sign even with a token that names an email address, which the
    /// transparency log publishes permanently.
    #[arg(long, conflicts_with = "key")]
    pub publish_email: bool,
    /// The file to write; the package itself if not given.
    #[arg(long, short)]
    pub out: Option<PathBuf>,
    /// Print the result as JSON.
    #[arg(long)]
    pub json: bool,
}

/// `ordin unpack`.
#[derive(Debug, Args)]
pub struct UnpackArgs {
    /// The package file.
    pub file: PathBuf,
    /// The directory to write, which must not exist yet. Owners, special
    /// mode bits, attributes and capabilities go in DIR.ordin-meta.json.
    #[arg(long, value_name = "DIR")]
    pub to: PathBuf,
    /// Unpack only this facet. Give it once for each; without it, every
    /// facet is unpacked.
    #[arg(long, value_name = "NAME")]
    pub facet: Vec<Facet>,
    /// Print the result as JSON.
    #[arg(long)]
    pub json: bool,
}

/// `ordin gc`.
#[derive(Debug, Args)]
pub struct GcArgs {
    /// Collect in the store of another system's root, DIR/var/lib/ordin,
    /// such as one an installer is making, without the daemon. Without
    /// it, ordind collects in this system's store; the running system's
    /// own root and store are refused here.
    #[arg(long, value_name = "DIR", conflicts_with_all = ["socket", "no_ask_password"])]
    pub root: Option<PathBuf>,
    /// How many of the newest generations to keep, besides every one a
    /// ref (current, staged, committed, booted) names [default: 3].
    #[arg(long, value_name = "N")]
    pub keep: Option<u32>,
    /// Say what would be removed, and remove nothing.
    #[arg(long)]
    pub dry_run: bool,
    /// Never ask for a password, even at a terminal.
    #[arg(long)]
    pub no_ask_password: bool,
    /// The daemon's socket.
    #[command(flatten)]
    pub daemon: DaemonArgs,
    /// Print the result as JSON.
    #[arg(long)]
    pub json: bool,
}

/// Where the daemon is.
#[derive(Debug, Args)]
pub struct DaemonArgs {
    /// The daemon's socket.
    #[arg(long, value_name = "PATH", default_value = ordin_api::SOCKET)]
    pub socket: PathBuf,
}

/// `ordin job`.
#[derive(Debug, Subcommand)]
pub enum JobCommand {
    /// List the daemon's jobs that you may see: yours, or every one for
    /// root, oldest first.
    List(JobListArgs),
    /// Follow a job to its end, and say how it ended.
    Watch(JobArgs),
    /// Ask a job to stop, if it hasn't changed anything yet. It may still
    /// be running when this returns: `ordin job watch` says how it ends.
    Cancel(JobArgs),
}

/// `ordin plan`.
#[derive(Debug, Subcommand)]
pub enum PlanCommand {
    /// Install what dependency expressions require, beside what is
    /// installed.
    Install(PlanInstallArgs),
    /// Remove installed packages. Refused, naming them, if what stays
    /// installed still needs any.
    Remove(PlanRemoveArgs),
    /// Take the newest versions the repository offers of installed
    /// packages, or of every installed package if none is named.
    Update(PlanUpdateArgs),
}

/// `ordin plan install`.
#[derive(Debug, Args)]
pub struct PlanInstallArgs {
    /// What to install: dependency expressions, such as `nginx` or
    /// `'openssh-server >= 9'`.
    #[arg(value_name = "EXPR", required = true)]
    pub requires: Vec<String>,
    /// Where the daemon is, and how to say the plan.
    #[command(flatten)]
    pub out: PlanOut,
}

/// `ordin plan remove`.
#[derive(Debug, Args)]
pub struct PlanRemoveArgs {
    /// The packages to remove.
    #[arg(value_name = "NAME", required = true)]
    pub names: Vec<PackageName>,
    /// Where the daemon is, and how to say the plan.
    #[command(flatten)]
    pub out: PlanOut,
}

/// `ordin plan update`.
#[derive(Debug, Args)]
pub struct PlanUpdateArgs {
    /// The packages to update; none updates every installed package.
    #[arg(value_name = "NAME")]
    pub names: Vec<PackageName>,
    /// Where the daemon is, and how to say the plan.
    #[command(flatten)]
    pub out: PlanOut,
}

/// What every `ordin plan` takes.
#[derive(Debug, Args)]
pub struct PlanOut {
    /// The daemon's socket.
    #[command(flatten)]
    pub daemon: DaemonArgs,
    /// Print the plan as JSON, as the daemon gave it.
    #[arg(long)]
    pub json: bool,
}

/// `ordin apply`.
#[derive(Debug, Args)]
pub struct ApplyArgs {
    /// The plan's digest, `blake3:` and 64 hex digits, as `ordin plan`
    /// said it.
    #[arg(value_name = "DIGEST", value_parser = plan_digest)]
    pub plan: ordin_core::Digest,
    /// Never ask for a password, even at a terminal.
    #[arg(long)]
    pub no_ask_password: bool,
    /// The daemon's socket.
    #[command(flatten)]
    pub daemon: DaemonArgs,
    /// Print the result as JSON.
    #[arg(long)]
    pub json: bool,
}

/// A plan's digest: BLAKE3, as every plan's is.
fn plan_digest(text: &str) -> Result<ordin_core::Digest, String> {
    let digest: ordin_core::Digest = text.parse().map_err(|e| format!("{e}"))?;
    if digest.algorithm() != ordin_core::Algorithm::Blake3 {
        return Err(format!(
            "a plan's digest starts with 'blake3:', not {:?}",
            text.split_once(':').map_or(text, |(a, _)| a)
        ));
    }
    Ok(digest)
}

/// `ordin job list`.
#[derive(Debug, Args)]
pub struct JobListArgs {
    /// The daemon's socket.
    #[command(flatten)]
    pub daemon: DaemonArgs,
    /// Print the result as JSON.
    #[arg(long)]
    pub json: bool,
}

/// `ordin job watch` and `ordin job cancel`.
#[derive(Debug, Args)]
pub struct JobArgs {
    /// The job's ID, as `ordin job list` shows it.
    #[arg(value_name = "ID")]
    pub job: ordin_api::JobId,
    /// The daemon's socket.
    #[command(flatten)]
    pub daemon: DaemonArgs,
    /// Print the result as JSON.
    #[arg(long)]
    pub json: bool,
}

/// What to install and where packages come from: what `ordin resolve`,
/// `ordin install` and `ordin image` share.
#[derive(Debug, Args)]
pub struct RequestArgs {
    /// What must be installed: one requirement each, such as `nginx` or
    /// `openssl >= 3`.
    #[arg(required = true, value_name = "REQ")]
    pub requires: Vec<Expr>,
    /// The directory of .ordin files to take packages from. Only the files
    /// directly in it are read, and no symbolic link is followed. Say whom
    /// you trust with --trust, --identity or --unchecked.
    #[arg(
        long,
        value_name = "DIR",
        required_unless_present = "repo",
        conflicts_with_all = ["updates_repo", "updates_pin", "updates_mirrors", "updates_state"]
    )]
    pub from: Option<PathBuf>,
    /// The repository to take packages from, instead of a directory.
    #[command(flatten)]
    pub repository: RepositoryArgs,
    /// The machine to resolve for: x86_64 or aarch64. This machine's if
    /// it isn't given.
    #[arg(long, value_name = "ARCH")]
    pub arch: Option<Arch>,
    /// A public key file of a signer you trust. Give it once for each
    /// key; packages no trusted signer signed are left out.
    #[arg(
        long,
        value_name = "KEY.pub",
        required_unless_present_any = ["identity", "unchecked", "repo"],
        conflicts_with = "repo"
    )]
    pub trust: Vec<PathBuf>,
    /// The identity a sigstore signature you trust comes from, matched
    /// exactly.
    #[arg(
        long,
        value_name = "IDENTITY",
        requires = "issuer",
        conflicts_with = "repo"
    )]
    pub identity: Option<String>,
    /// The OIDC issuer that identity comes from, matched exactly.
    #[arg(
        long,
        value_name = "URL",
        requires = "identity",
        conflicts_with = "repo"
    )]
    pub issuer: Option<String>,
    /// Check sigstore signatures against this trusted root
    /// (trusted_root.json) instead of Sigstore's public-good instance.
    #[arg(long, value_name = "FILE")]
    pub trusted_root: Option<PathBuf>,
    /// Take every intact package, whoever signed it, or nobody. Only for
    /// packages from somewhere trusted already, such as your own builds.
    #[arg(
        long,
        conflicts_with_all = ["trust", "identity", "issuer", "trusted_root", "repo"]
    )]
    pub unchecked: bool,
    /// Install only what is required: not what packages recommend, nor
    /// the packages that supplement them.
    #[arg(long)]
    pub no_recommends: bool,
}

/// A remote repository to take packages from, and how to read it.
///
/// Each option names `--from` as a conflict itself: clap doesn't ask for
/// an option that is required (`--repo`) if it conflicts with one given.
#[derive(Debug, Args)]
pub struct RepositoryArgs {
    /// The URL of the repository to take packages from: https://… for a
    /// web server, and oci://HOST/NAME for a registry. Its grants say who
    /// may publish which package; nobody else's are taken.
    #[arg(
        long,
        value_name = "URL",
        requires = "repo_pin",
        conflicts_with = "from"
    )]
    pub repo: Option<Url>,
    /// The repository's root to trust, as `sha256:` and the SHA-256 digest
    /// of one of its root files (`metadata/N.root.json`). Nothing is
    /// trusted on first use.
    #[arg(long, value_name = "PIN", requires = "repo", conflicts_with = "from")]
    pub repo_pin: Option<ordin_repo::RootPin>,
    /// Another URL the repository is served at. The fastest is asked
    /// first, and another if it fails. Repeat for each. Nothing a mirror
    /// serves is trusted before it is checked.
    #[arg(
        long = "mirror",
        value_name = "URL",
        requires = "repo",
        conflicts_with = "from"
    )]
    pub mirrors: Vec<Url>,
    /// Who reads it, if its own URL isn't public.
    #[command(flatten)]
    pub login: LoginArgs,
    /// Download the repository's files to this directory and leave them
    /// there, so that a run that was interrupted continues when it is run
    /// again. It is made, owner-only, if it isn't there. Without it, files
    /// are downloaded to a temporary directory.
    #[arg(long, value_name = "DIR", requires = "repo", conflicts_with = "from")]
    pub download_dir: Option<PathBuf>,
    /// Keep the repository's metadata that verified in this directory, so
    /// that a later run starts from it and can't be rolled back. It is
    /// made, owner-only, if it isn't there. Without it, nothing is kept.
    #[arg(long, value_name = "DIR", requires = "repo", conflicts_with = "from")]
    pub state: Option<PathBuf>,
    /// Accept repository metadata that has expired, and say so. Every
    /// signature and version is still checked; only a person should ever
    /// allow this.
    #[arg(long, requires = "repo", conflicts_with = "from")]
    pub allow_stale: bool,
    /// A repository of updates of the packages taken from this one.
    #[command(flatten)]
    pub updates: UpdatesRepoArgs,
}

/// A second repository, holding updates of bases kept in the first
/// (ORD-341): a vendor may keep its base packages in an entitled
/// repository and publish their updates in a public one.
#[derive(Debug, Args)]
pub struct UpdatesRepoArgs {
    /// The URL of a repository holding updates of the packages taken from
    /// the repository: https://… or oci://HOST/NAME. It is read without
    /// credentials, and its files are downloaded to a temporary directory.
    /// An update there is taken only if one of its signers is granted its
    /// name by both repositories' grants. Nothing else in it is used.
    #[arg(long, value_name = "URL", requires = "updates_pin")]
    pub updates_repo: Option<Url>,
    /// The updates repository's root to trust, as `sha256:` and the
    /// SHA-256 digest of one of its root files. Nothing is trusted on
    /// first use.
    #[arg(long, value_name = "PIN", requires = "updates_repo")]
    pub updates_pin: Option<ordin_repo::RootPin>,
    /// Another URL the updates repository is served at. Repeat for each.
    #[arg(long = "updates-mirror", value_name = "URL", requires = "updates_repo")]
    pub updates_mirrors: Vec<Url>,
    /// Keep the updates repository's metadata that verified in this
    /// directory, as --state does for the repository. It must be another
    /// directory than --state's.
    #[arg(long, value_name = "DIR", requires = "updates_repo")]
    pub updates_state: Option<PathBuf>,
}

/// `ordin resolve`.
#[derive(Debug, Args)]
pub struct ResolveArgs {
    /// What to resolve, and from where.
    #[command(flatten)]
    pub request: RequestArgs,
    /// Print the result as JSON.
    #[arg(long)]
    pub json: bool,
}

/// `ordin image`.
#[derive(Debug, Args)]
pub struct ImageArgs {
    /// The disk image file to make. It must not exist yet.
    #[arg(long, value_name = "FILE")]
    pub out: PathBuf,
    /// The disk's size, as a whole number of M, G or T. The file is
    /// sparse, so only what is written takes room.
    #[arg(long, value_name = "SIZE", default_value = "4G")]
    pub size: Size,
    /// The EFI system partition's size, at least 64M. The root partition
    /// takes the rest.
    #[arg(long, value_name = "SIZE", default_value = "1G")]
    pub esp_size: Size,
    /// What to install, and from where. --arch also chooses the root
    /// partition's type.
    #[command(flatten)]
    pub request: RequestArgs,
    /// Print the result as JSON.
    #[arg(long)]
    pub json: bool,
}

/// Whether every file object, and the image, must have fs-verity.
#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum VerityMode {
    /// Every one, or the install fails: what a root whose /usr is to be
    /// mounted needs.
    Require,
    /// Where the file system supports it; others are checked by reading
    /// them. For test roots, such as on tmpfs.
    WhereSupported,
}

/// `ordin status`.
#[derive(Debug, Args)]
pub struct StatusArgs {
    /// The system's root; its store is DIR/var/lib/ordin.
    #[arg(long, value_name = "DIR", default_value = "/")]
    pub root: PathBuf,
    /// Print the result as JSON.
    #[arg(long)]
    pub json: bool,
}

/// `ordin list`.
#[derive(Debug, Args)]
pub struct ListArgs {
    /// The system's root; its store is DIR/var/lib/ordin.
    #[arg(long, value_name = "DIR", default_value = "/")]
    pub root: PathBuf,
    /// The generation to read; the current one if it isn't given.
    #[arg(long, value_name = "N")]
    pub generation: Option<u64>,
    /// Print the result as JSON.
    #[arg(long)]
    pub json: bool,
}

/// `ordin owns`.
#[derive(Debug, Args)]
pub struct OwnsArgs {
    /// The paths, each as the system has it: absolute, below its root. No
    /// file is read, and no symbolic link followed.
    #[arg(required = true, value_name = "PATH", value_parser = system_path)]
    pub paths: Vec<TreePath>,
    /// The system's root; its store is DIR/var/lib/ordin.
    #[arg(long, value_name = "DIR", default_value = "/")]
    pub root: PathBuf,
    /// The generation to read; the current one if it isn't given.
    #[arg(long, value_name = "N")]
    pub generation: Option<u64>,
    /// Print the result as JSON.
    #[arg(long)]
    pub json: bool,
}

/// A path on the system, as `ordin owns` takes it: absolute, with
/// trailing slashes left off.
fn system_path(text: &str) -> Result<TreePath, String> {
    let trimmed = text.trim_end_matches('/');
    if trimmed.is_empty() {
        return Err("give a path below /".to_owned());
    }
    trimmed.parse()
}

/// `ordin install`.
#[derive(Debug, Args)]
pub struct InstallArgs {
    /// The root to install into. It must belong to you or root, have no
    /// store (DIR/var/lib/ordin), and no etc or an empty one.
    #[arg(long, value_name = "DIR")]
    pub root: PathBuf,
    /// What to install, and from where.
    #[command(flatten)]
    pub request: RequestArgs,
    /// Whether fs-verity is required.
    #[arg(long, value_name = "MODE", value_enum, default_value_t = VerityMode::Require)]
    pub verity: VerityMode,
    /// Print the result as JSON.
    #[arg(long)]
    pub json: bool,
}

/// `ordin verify`.
#[derive(Debug, Args)]
pub struct VerifyArgs {
    /// The package file.
    #[arg(required_unless_present_any = ["store", "root"])]
    pub file: Option<PathBuf>,
    /// Check the store instead: every generation and everything it
    /// refers to, and what nothing refers to.
    #[arg(
        long,
        conflicts_with_all = ["file", "trust", "identity", "issuer", "trusted_root"]
    )]
    pub store: bool,
    /// Check this system's store, as --store does; its store is
    /// DIR/var/lib/ordin. With --store alone, `/`.
    #[arg(
        long,
        value_name = "DIR",
        conflicts_with_all = ["file", "trust", "identity", "issuer", "trusted_root"]
    )]
    pub root: Option<PathBuf>,
    /// A public key file of a signer you trust. Give it once for each
    /// key; without it, no signature is trusted.
    #[arg(long, value_name = "KEY.pub")]
    pub trust: Vec<PathBuf>,
    /// The identity a sigstore signature you trust comes from, matched
    /// exactly: for a GitHub Actions workflow,
    /// https://github.com/ORG/REPO/.github/workflows/FILE@REF.
    #[arg(long, value_name = "IDENTITY", requires = "issuer")]
    pub identity: Option<String>,
    /// The OIDC issuer that identity comes from, matched exactly: for
    /// GitHub Actions, https://token.actions.githubusercontent.com.
    #[arg(long, value_name = "URL", requires = "identity")]
    pub issuer: Option<String>,
    /// Check sigstore signatures against this trusted root
    /// (trusted_root.json) instead of Sigstore's public-good instance.
    #[arg(long, value_name = "FILE")]
    pub trusted_root: Option<PathBuf>,
    /// Print the result as JSON.
    #[arg(long)]
    pub json: bool,
}

/// `ordin lint`.
#[derive(Debug, Args)]
pub struct LintArgs {
    /// The package file.
    pub file: PathBuf,
    /// The recipe whose [[lint.allow]] entries accept warnings;
    /// ./ordin.toml if there is one and this isn't given.
    #[arg(long, value_name = "FILE", conflicts_with = "no_manifest")]
    pub manifest: Option<PathBuf>,
    /// Don't read ./ordin.toml.
    #[arg(long)]
    pub no_manifest: bool,
    /// Print the result as JSON.
    #[arg(long)]
    pub json: bool,
}

/// `ordin show`.
#[derive(Debug, Args)]
#[command(group(ArgGroup::new("installed_package").args(["installed", "root"]).multiple(true)))]
pub struct ShowArgs {
    /// The package file; with --installed, an installed package's name.
    #[arg(value_name = "FILE|NAME")]
    pub file: PathBuf,
    /// Show the installed package NAME instead of a package file.
    #[arg(long)]
    pub installed: bool,
    /// The system the package is installed on; its store is
    /// DIR/var/lib/ordin. `/` if it isn't given. Implies --installed.
    #[arg(long, value_name = "DIR")]
    pub root: Option<PathBuf>,
    /// The generation to read; the current one if it isn't given.
    #[arg(long, value_name = "N", requires = "installed_package")]
    pub generation: Option<u64>,
    /// Also list each facet's files.
    #[arg(long)]
    pub facets: bool,
    /// Print the result as JSON.
    #[arg(long)]
    pub json: bool,
}

/// `ordin pack`.
#[derive(Debug, Args)]
pub struct PackArgs {
    /// The install root: what `make install DESTDIR=…` filled.
    pub dir: PathBuf,
    /// The recipe to read; ./ordin.toml if there is one and this isn't
    /// given. Flags win over what it says.
    #[arg(long, value_name = "FILE", conflicts_with = "no_manifest")]
    pub manifest: Option<PathBuf>,
    /// Don't read ./ordin.toml.
    #[arg(long)]
    pub no_manifest: bool,
    /// The package's name; needed unless the recipe gives it.
    #[arg(long)]
    pub name: Option<PackageName>,
    /// The upstream version, with an optional epoch: `2.12`, `1:2.0`;
    /// needed unless --version-from or the recipe gives it.
    #[arg(
        long = "version",
        value_name = "VERSION",
        conflicts_with = "version_from"
    )]
    pub version: Option<String>,
    /// Make the version from somewhere else: `git` makes a snapshot
    /// version from the working directory's checkout, such as
    /// `1.4.2^20261112.37.g3fa9c1e`, and records its commit.
    #[arg(long, value_name = "SOURCE")]
    pub version_from: Option<VersionFrom>,
    /// The release number; 1 unless the recipe gives another.
    #[arg(long)]
    pub release: Option<String>,
    /// The SPDX license expression; NOASSERTION if not given.
    #[arg(long)]
    pub license: Option<String>,
    /// The text of one license ID in --license. Repeat for each.
    #[arg(long = "license-file", value_name = "ID=PATH", value_parser = license_file)]
    pub license_files: Vec<(String, PathBuf)>,
    /// One line about the package; its name if not given.
    #[arg(long)]
    pub summary: Option<String>,
    /// x86_64, aarch64 or noarch; found from the package's programs and
    /// libraries if not given, and noarch if it has none.
    #[arg(long)]
    pub arch: Option<Arch>,
    /// The file to write; NAME-VERSION.ARCH.ordin here if not given.
    #[arg(long, short)]
    pub out: Option<PathBuf>,
    /// The owner of a path in DIR and everything below it. Repeatable.
    #[arg(long = "owner", value_name = "PATH=USER:GROUP", value_parser = owner)]
    pub owners: Vec<OwnerOverride>,
    /// A file in DIR that is setuid or setgid on purpose. Repeatable.
    #[arg(long = "setuid", value_name = "PATH", value_parser = path)]
    pub setuid: Vec<TreePath>,
    /// A prefix the software was installed with, such as opt/foo; its
    /// contents move to /usr. Repeatable.
    #[arg(long = "prefix", value_name = "PATH", value_parser = path)]
    pub prefixes: Vec<TreePath>,
    /// Sign the package with this secret key file.
    #[arg(long, value_name = "NAME")]
    pub sign_key: Option<PathBuf>,
    /// Read the key's passphrase from this file instead of asking for it.
    #[arg(long, value_name = "FILE", requires = "sign_key")]
    pub passphrase_file: Option<PathBuf>,
    /// Make an update package on this base package: DIR holds the whole
    /// package as it is after the update, and only what is new or changed
    /// since the base is packed; what the base has and DIR hasn't is
    /// listed as removed. The name, version and architecture are the
    /// base's, and a recipe's must be the same.
    #[arg(
        long,
        value_name = "FILE",
        requires = "update_level",
        conflicts_with_all = ["version", "version_from", "release"]
    )]
    pub update_of: Option<PathBuf>,
    /// The update's level, 1 or more: the package's version is the base's
    /// with +uN.
    #[arg(long, value_name = "N", requires = "update_of")]
    pub update_level: Option<u32>,
    /// Print the result as JSON.
    #[arg(long)]
    pub json: bool,
}

/// A path in the install root, with or without its leading `/`.
fn path(text: &str) -> Result<TreePath, String> {
    let absolute = if text.starts_with('/') {
        text.to_owned()
    } else {
        format!("/{text}")
    };
    absolute.parse()
}

/// `PATH=USER:GROUP`, the path with or without its leading `/`.
fn owner(text: &str) -> Result<OwnerOverride, String> {
    if text.starts_with('/') {
        text.parse()
    } else {
        format!("/{text}").parse()
    }
}

/// `ID=PATH`.
fn license_file(text: &str) -> Result<(String, PathBuf), String> {
    match text.split_once('=') {
        Some((id, path)) if !id.is_empty() && !path.is_empty() => {
            Ok((id.to_owned(), PathBuf::from(path)))
        }
        _ => Err(format!("a license file is ID=PATH: {text:?}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_may_leave_out_the_leading_slash() {
        assert_eq!(path("usr/bin/x").unwrap().as_str(), "/usr/bin/x");
        assert_eq!(path("/usr/bin/x").unwrap().as_str(), "/usr/bin/x");
        assert!(path("usr//x").is_err());
        assert_eq!(
            owner("var/lib/x=www:www").unwrap(),
            owner("/var/lib/x=www:www").unwrap()
        );
        assert!(owner("var/lib/x").is_err());
    }

    #[test]
    fn a_plan_is_named_by_its_blake3_digest() {
        let hex = "ab".repeat(32);
        let digest = plan_digest(&format!("blake3:{hex}")).unwrap();
        assert_eq!(digest.to_string(), format!("blake3:{hex}"));
        assert_eq!(
            plan_digest(&format!("sha256:{hex}")).unwrap_err(),
            "a plan's digest starts with 'blake3:', not \"sha256\""
        );
        for bad in [
            "",
            "blake3:",
            "plan.json",
            &format!("blake3:{}", "AB".repeat(32)),
        ] {
            assert!(plan_digest(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn license_files_name_an_id_and_a_path() {
        assert_eq!(
            license_file("MIT=COPYING").unwrap(),
            ("MIT".to_owned(), PathBuf::from("COPYING"))
        );
        assert_eq!(
            license_file("MIT=a=b").unwrap(),
            ("MIT".to_owned(), PathBuf::from("a=b"))
        );
        for bad in ["MIT", "=COPYING", "MIT="] {
            assert_eq!(
                license_file(bad).unwrap_err(),
                format!("a license file is ID=PATH: {bad:?}")
            );
        }
    }
}
