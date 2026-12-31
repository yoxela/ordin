# ordin

The ordin command-line interface. Layer 3 (program), licensed GPL-3.0-or-later.

## `ordin pack`

```
ordin pack DIR [--name NAME] [--version VERSION | --version-from git] [options]
```

Makes a package from an install root: what `make install DESTDIR=DIR` filled. Only a name and a version are needed, from the flags or from a recipe (rung 1, below); without them it exits with 2.

| Option | Default | Meaning |
| --- | --- | --- |
| `--manifest FILE` | `./ordin.toml`, if there is one | The recipe to read |
| `--no-manifest` | | Read no recipe, not even `./ordin.toml` |
| `--name NAME` | the recipe's | The package's name |
| `--version VERSION` | the recipe's | The upstream version, with an optional epoch: `2.12`, `1:2.0` |
| `--version-from git` | | Make the version from the git checkout at the working directory, and record its commit; see below. Instead of `--version`. |
| `--release N` | the recipe's, or `1` | The release number |
| `--license EXPR` | the recipe's, or `NOASSERTION` with a warning | An SPDX license expression |
| `--license-file ID=PATH` | | The text of one license ID in the license. Repeat it for each ID. Every ID needs one, from here or from the recipe, except for `NOASSERTION` and `NONE`. It replaces the recipe's text for that ID. A text is at most 1 MiB. |
| `--summary TEXT` | the recipe's, or the name with a warning | One line about the package |
| `--arch ARCH` | the recipe's, or found from the package's programs and libraries, and `noarch` if it has none | `x86_64`, `aarch64` or `noarch`. It must match the programs and libraries. |
| `-o`, `--out FILE` | `NAME-VERSION.ARCH.ordin` here | The file to write. An epoch's `:` becomes `_`. An existing file is replaced. |
| `--owner PATH=USER:GROUP` | `root:root` | The owner of a path in `DIR` and everything below it. Repeatable. |
| `--setuid PATH` | | A file in `DIR` that is setuid or setgid on purpose. Repeatable. |
| `--prefix PATH` | | A prefix the software was installed with, such as `opt/foo`. Its contents move to `/usr`. Repeatable. |
| `--sign-key NAME` | | Sign the package with this secret key file (see `ordin key generate`) |
| `--passphrase-file FILE` | asked for on the terminal | The secret key's passphrase, for scripts and CI. Only with `--sign-key`. |
| `--json` | | Print the result as JSON |

Paths in `--owner`, `--setuid` and `--prefix` are paths in `DIR`, with or without the leading `/`.

**What it prints.** It prints the file written, the package's identity and the facets with their sizes, then the recipe read, if any, and the commit with `--version-from git`.
- Warnings go to standard error, for example for a default that was used, or a setuid file nobody declared.
- With `--json`, it prints one canonical JSON object instead. Its fields are `arch`, `commit` (the git commit recorded, or `null`), `facets` (each with `size` and `tree`), `file`, `image`, `license`, `name`, `package`, `provides`, `recipe` (the recipe read, or `null`), `requires`, `signatures` (the keys it was signed with), `size`, `version` and `warnings`.

**A recipe** (rung 1, `crates/ordin-recipe/FORMAT.md`) gives what can't be inferred, in about ten lines of TOML: the name, version, summary and license with its texts and presentation, extra requirements, provides and conflicts, users, groups, units, settings, state, and paths moved to another facet.
- It is `./ordin.toml` in the working directory, the project's own file beside its checkout, or the file `--manifest` names. Its license paths are relative to its own directory, and are read without leaving it or going through a symlink.
- A flag wins over the recipe's value for the same field. Requirements and provides are added to the inferred ones, and declared state wins over inferred state at the same path.
- A unit must be shipped by the package (in `/usr/lib/systemd/system/` or `/usr/lib/systemd/user/`, or its template for an instance), and a seed's source must be a file in the package.
- A mistake in it is an error naming the file, line and column: `ordin.toml:3:8: expected a package name: …`.

**Versions from git.** `--version-from git` versions a snapshot build from its checkout, so nightly packages sort correctly:
- After the nearest tag that looks like a version (`v1.4.2` or `1.4.2`): the tag's version, `^`, HEAD's commit date in UTC, the number of commits since the tag and the first 7 hex digits of the commit: `1.4.2^20261112.37.g3fa9c1e`. That sorts after 1.4.2 and before 1.4.3. With no such tag, it starts from `0^`. At the tagged commit itself, it is the tag's version: `1.4.2`.
- The full commit is recorded in the manifest's `provenance.commit`, and printed.
- A checkout whose tracked files differ from HEAD is refused, since the version would describe something else; untracked files, such as the install root, don't count. A shallow clone is refused, since it can't count the commits: fetch the whole history (`fetch-depth: 0` in GitHub Actions).
- The `git` program is run with read-only commands only, without the file-system monitor, replace refs, a pager or a prompt.

**Requirements are inferred.** Shared-library requirements and provides come from the ELF files, with symbol versions, and interpreters from `#!` lines. `ordin-pack`'s README has the rules. What can't be inferred safely is a warning, never a guess. The recipe's `[[infer.skip]]` leaves out paths that only look like programs, such as test files built for other machines; the manifest records them with their reasons.
- With `--json`, an error is printed as `{"error": "..."}`, and nothing goes to standard error.

## `ordin show`

```
ordin show FILE [--facets] [--json]
```

Shows what a package holds, without installing or unpacking it. It needs no root.

- **What it prints.** The name, version, architecture and kind; the summary and description; the license and the texts it carries; the package and image digests; and who signed it ("signed by" each key, then each sigstore identity and issuer), or "not signed". Every signature has been checked to verify and to sign this package; whether its key is trusted is `ordin verify`'s question (ORD-133). A keyless signature has been checked to be a bundle over this package, but `show` uses no trust root, so it says "not yet verified": `ordin verify` checks it.
- **Then each section that has anything in it.** The facets with their sizes, the relations to other packages (requires, provides, conflicts, recommends, supplements, obsoletes, replaces, removes), the declarations (users, groups, units, config, alternatives, triggers, setuid files, boot files), state, settings, the programs it runs, tests, security policy, a delegated payload, fixes and notices, and the paths inference didn't read ("not inferred from"), each with its reason.
- **`--facets`** also reads each facet's tree and lists its entries as `ls -l` would: type and mode, owner, size and path, with a symlink's target (`->`), a hard link's file (`=>`), and any capabilities or extended attributes.
- **Every string is made safe for a terminal.** Control characters and the bidirectional formatting characters are printed as `\u{…}`, so a package can't send escape sequences or reorder what you read.

**What it reads.** Opening the file checks its archive, its OCI files and its manifest. `--facets` also reads each tree, checked against the digest the manifest records. The chunks are never read; `ordin verify` checks those. A FIFO, a device or a directory is refused before it is opened.

**With `--json`,** it prints one canonical JSON object:

| Field | Meaning |
| --- | --- |
| `file` | The file shown, as given |
| `files` | With `--facets`: each facet's tree entries, exactly as the tree records them (`ordin-tree`'s `FORMAT.md`) |
| `image` | The OCI image manifest's digest |
| `manifest` | The manifest, exactly as signed (`ordin-manifest`'s `SCHEMA.md`) |
| `package` | The package's identity: the BLAKE3 digest of the manifest |
| `signatures` | Each signature's `key`, sorted by key, then each keyless signature's `identity` and `issuer`, sorted; empty if the package isn't signed |

An error is printed as `{"error": "..."}`, and nothing goes to standard error.

## `ordin key generate`

```
ordin key generate NAME [--comment TEXT] [--passphrase-file FILE | --no-passphrase] [--json]
```

Makes a new Ed25519 key pair for signing packages: `NAME`, the secret key, and `NAME.pub`, the public key to give to whoever checks your packages. `ordin-sign`'s `FORMAT.md` describes both files.

- **The secret key is encrypted** with a passphrase, asked for twice on the terminal with echo off, or read from `--passphrase-file` (its content, without one line break at the end). `--no-passphrase` stores it in the clear, with a warning: then only the file's permissions protect it.
- **Files.** The secret key is written with mode 0600 and the public key with 0644. Neither is ever replaced: an existing file is an error.
- **The comment** goes in the public key file, to say who or what the key is for. There is none unless given, so a key never carries a user or host name by accident.
- **No terminal, no prompt.** A passphrase is only asked for when standard input is a terminal; a script must give `--passphrase-file` or `--no-passphrase`.
- **It prints** the files written and the key. With `--json`: `encrypted`, `key`, `public` and `secret`.

## `ordin sign`

```
ordin sign FILE --key NAME [--passphrase-file FILE] [-o OUT] [--json]
ordin sign FILE --sigstore [--identity-token-file FILE] [--publish-email] [-o OUT] [--json]
```

Signs a package with the secret key `NAME`, adding its signature, or replacing that key's own. Nothing else changes: the manifest, and so the package's identity, stays the same, and every other part is copied byte for byte. Signing a package afterwards gives exactly the file that `ordin pack --sign-key` would have given.

**Keyless, with `--sigstore`.** No long-lived key exists. The CI job's OIDC identity gets a certificate from Fulcio, Sigstore's public-good certificate authority, for a key that lives only in memory. That key signs the package, and Rekor, Sigstore's public transparency log, records the signature. The resulting bundle is added to the package, replacing that identity's own (`ordin-sign`'s `FORMAT.md`).
- **The identity token** comes from the CI environment: GitHub Actions with `permissions: id-token: write`, GitLab CI, Buildkite and others. Or it is read from `--identity-token-file`, which must be readable by its owner only. There is no interactive login.
- **What is published.** Every keyless signature adds a public, permanent entry to Rekor that names the identity. For a CI job that is the workflow and its ref; for a person, it would be their email address. So a token naming an email address is refused unless `--publish-email` is given.
- It needs the network, unlike every other `ordin` command so far.

- **Where it writes.** The package is replaced in place, through a temporary file and a rename, unless `-o` names another file.
- **The key** must be readable and writable by its owner only, as `ssh` requires; otherwise it is refused, with the `chmod` to run. Its passphrase is asked for on the terminal, or read from `--passphrase-file`.
- **It prints** the file, who signed (the key, or the sigstore identity and issuer), the package and how many signatures it now carries. With `--json`: `bundles` (every sigstore `identity` and `issuer`, sorted), `file`, `identity` (the `identity` and `issuer` that signed, or `null` for a key), `image`, `key` (the key that signed, or `null` for `--sigstore`), `package`, `replaced` (whether it replaced that signer's earlier signature) and `signatures` (every key, sorted).

## `ordin verify`

```
ordin verify FILE [--trust KEY.pub]... [--identity IDENTITY --issuer URL] [--trusted-root FILE] [--json]
```

Checks that a package is intact, every byte of it, and that a key or sigstore identity you trust signed it.

- **Every byte.** Each blob is checked against both digests its descriptor records, each part against its format, and each file is put together from its chunks and checked against the size, BLAKE3 and fs-verity digests its tree records. Each file is also cut again with the chunking the chunk index records, which must give exactly the chunks the index lists, so a package can't claim one chunking and carry another. Anything else the writer wouldn't write is refused too: a chunk no file uses, chunks out of order, an index entry nothing needs. A single changed byte anywhere fails, and the error names the part it is in.
- **Trust.** `--trust` names the public key file (`ordin key generate`'s `NAME.pub`) of a signer you trust; give it once for each key. Only a signature by one of those keys makes the package trusted. Without `--trust`, no key is: an intact, signed package then exits 5, so 0 always means "signed by a key you chose".
- **Keyless signatures.** `--identity` and `--issuer`, given together, pin the sigstore identity you trust, matched exactly. For a GitHub Actions workflow that is `https://github.com/ORG/REPO/.github/workflows/FILE@REF` and `https://token.actions.githubusercontent.com`. Each keyless signature is checked against Sigstore's public-good trusted root, or the `trusted_root.json` that `--trusted-root` names, offline. The check covers its certificate chain at the logged time, its timestamp, the transparency log's proof and the signature. A bundle is trusted only if it verifies and names exactly the pinned identity and issuer. One that doesn't verify is listed with the reason, and is never trusted.
- **It prints** that the file is intact, the package and image digests, each facet's files, chunks and size, and each signer, trusted or not. When the package isn't trusted, standard error says why. With `--json`: `facets` (each with `chunks`, `facet`, `files` and `size`), `file`, `image`, `licenses`, `package`, `result` (`trusted`, `unsigned` or `untrusted`) and `signatures`. The signatures are each key's `key` and `trusted`, sorted by key, then each keyless one's `error` (why it doesn't verify, or `null`), `identity`, `issuer` and `trusted`. A corrupt package prints `{"error": "...", "result": "corrupt"}`.
- **Exit codes**, worst first: 3 if the package is corrupt, 4 if it is intact but not signed, 5 if it is signed only by keys not given with `--trust`, and 0 if a trusted key signed it. 1 means it couldn't be checked: the file can't be read, or a `--trust` file isn't a public key file.

## `ordin lint`

```
ordin lint FILE [--manifest FILE | --no-manifest] [--json]
```

Warns about likely mistakes in a package, before it is published. It reads the package without installing it, and infers requirements again from its files, read through the archive, which checks each one it reads against its digest (`ordin verify` checks every byte, and the signatures). An ELF file is copied to an unlinked temporary file while it is read; every other file only has its first 256 bytes kept.

- **The checks** (`crates/ordin-recipe/FORMAT.md` lists them by ID):
  - a license of `NOASSERTION`
  - undeclared setuid and setgid files
  - files, directories and declared state anyone can write to
  - `so:` requirements that look unusual: private symbol versions, names an atom can't hold, libraries with no version after `.so`, and declared ones nothing in the package needs
  - ELF files that can't be read
  - `#!` lines Ordin won't guess about, and interpreters that are neither in the package nor known ones
  - facets with no files, and files in `runtime` that look like another facet's
- **Accepting a warning.** The recipe's `[[lint.allow]]` entries accept warnings on purpose, each with a reason and optionally the paths it covers. The recipe is `./ordin.toml` if there is one, or `--manifest FILE`; `--no-manifest` reads none. An allow that accepts nothing is itself a warning.
- **It prints** each warning as `warning[ID] PATH: what is wrong`, with a hint where there is something to do, then each accepted one with its reason and the recipe line, then a count. Every line is made safe for a terminal. With `--json`: `allowed` (each with `hint`, `id`, `line`, `message`, `path` and `reason`), `file`, `recipe` (the recipe read, or `null`) and `warnings` (each with `hint`, `id`, `message` and `path`, `null` when there is none). A corrupt package prints `{"error": "...", "result": "corrupt"}`.
- **Exit codes:** 0 if no warning is left, 4 if any is, 3 if the package is corrupt, 1 if it couldn't be linted (the file or the recipe can't be read, or the recipe is wrong).

## `ordin unpack`

```
ordin unpack FILE --to DIR [--facet NAME]... [--json]
```

Writes a package's files to a new directory, without root, to see exactly what is inside. Every facet is unpacked into one tree, as a host would see it; `--facet` unpacks only the facets named. A directory can be in several facets if it is the same in each; any other path two facets both have is refused.

- **Nothing is replaced, and a failure leaves nothing.** `DIR` and its sidecar must not exist. Everything is written into a new private directory beside `DIR` and renamed into place only when all of it is there.
- **Nothing lands outside.** Each directory is opened a name at a time without following symlinks, and each file is created new, so no symlink or name in the package can make a write leave `DIR`.
- **Every file is checked** as it is written: each chunk against its digest, then the whole file against its tree. Signatures aren't checked; `ordin verify` does that.
- **Only permission bits are applied.** Owners, the setuid, setgid and sticky bits, extended attributes and capabilities need root, or would make the copy grant what the package grants, so they are left out. `DIR` itself is private (0700).
- **The sidecar,** `DIR.ordin-meta.json` beside `DIR`, records them all: each unpacked facet's tree exactly, in `ordin-tree`'s format, as canonical JSON: `{"facets": {NAME: TREE, ...}, "ordin-unpack": 1, "package": "blake3:..."}`. `ordin-unpack` is the sidecar's format version.
- **It prints** what it wrote: the facets, and how many directories, files (with their size), symlinks and hard links. With `--json`: `dirs`, `facets`, `file`, `files`, `hard_links`, `meta` (the sidecar), `package`, `size`, `symlinks` and `to`.

## `ordin gc` and `ordin job`

`ordin gc` asks `ordind` to collect garbage in the system's store, as a job, and follows the job to its end; `--keep N` and `--dry-run` are passed on. Nothing on the running system is changed by the CLI itself: the daemon does it, after polkit has said yes (`ordin-api`'s `API.md`). A job doesn't need its client, so stopping `ordin` doesn't stop the job. The job's ID is said first on standard error, with each stage it reaches, and `ordin job watch ID` follows it again.

- **Passwords.** At a terminal, the daemon may have polkit ask for an administrator's password. For someone other than root, `ordin` starts polkit's text agent, `pkttyagent`, for the time it asks, as `systemctl` does. It is looked for only in `/usr/sbin`, `/usr/bin`, `/sbin` and `/bin`, never on `PATH`, and taken only if nobody but root or the caller could have changed it. Without a terminal, or with `--no-ask-password`, nobody is asked, and what needs a password is refused.
- **Another root.** `ordin gc --root DIR` collects in `DIR/var/lib/ordin` itself, without the daemon, for a system that isn't running, such as one an installer is making. The running system's root and store are refused, even through a symbolic link or a bind mount.
- **`--socket PATH`** names the daemon's socket, `/run/ordin/ordind.sock` by default.

`ordin job list` lists the jobs the caller may see (all of them, for root), `ordin job watch ID` follows one to its end and says how it ended, and `ordin job cancel ID` asks one to stop if it hasn't changed anything yet. With `--json`, each prints the job, or the jobs, as the API describes them.

## `ordin plan`

`ordin plan install EXPR…`, `ordin plan remove NAME…` and `ordin plan update [NAME…]` ask `ordind` what a change would do, and change nothing. The daemon takes the packages from the repository in `/etc/ordin/repository.toml` (`ordin-config`'s `REPOSITORY.md`), never one the caller names. Its helpers check the repository and solve the request, and it keeps the plan for an hour, to be applied by its digest with `ordin apply`. Anyone may ask; no password is needed.

- **What is said.** The plan's digest, the generation it starts from and when it expires, the repository's snapshot, then each package that would change: `+` added, `-` removed, `~` changed, with its version, machine and facets. Updates the repository offers that no plan takes yet, and mirrors passed over, follow. `ordin` checks that the digest is that of the plan's canonical JSON before saying anything, so the digest shown is the plan shown.
- **Install** adds what the expressions require to what is installed. **Remove** is refused, naming the packages, if what stays installed still needs one, and so are names that aren't installed. **Update** with no names takes the newest of every installed package.
- **Exit codes.** 6 if the request can't be met, with the solver's reason on standard error; 1 if the daemon refused otherwise, as when the repository's configuration is unsafe or its metadata went back to an earlier version.
- **`--json`** prints the plan as the daemon gave it, in canonical JSON, as `ordin-api`'s `API.md` describes `v1.plan`'s answer. **`--socket PATH`** names the daemon's socket.

## `ordin apply`

`ordin apply DIGEST` asks `ordind` to stage the generation the plan `DIGEST` makes, as `ordin plan` said it, and follows the job to its end as `ordin gc` does: the job's ID first on standard error, then each stage it reaches. The daemon applies only a plan it made and still keeps, and only once; the running system stays as it is, and nothing switches to the new generation yet.

- **What it checks first.** Before anyone is asked for a password, the plan must be one the daemon keeps and not expired, its repository and the generation it starts from must still be the system's, and nothing may be staged already.
- **Passwords.** Root may apply. Anyone else needs an administrator's password every time, through polkit's action `com.ordinpm.apply`, asked for as `ordin gc` asks: at a terminal, through `pkttyagent`, and never with `--no-ask-password`.
- **What the daemon does.** It fetches and checks only what the store lacks, from the plan's own snapshot: each package's manifest, trees, license texts and signatures must be the plan's, and each file's fs-verity digest the one its tree names, before it goes into the store. A package with `check` or `pre-apply` hooks is refused, naming them, until a later version runs them. Then it composes `/usr` and stages the new generation. The job can be cancelled until it starts to stage, and leaves nothing staged if it is.
- **What is said.** The generation staged and the plan it came from, and how many packages it took from the repository, and how many file objects and bytes it added.
- **Exit codes.** 12 if the plan is gone or no longer holds, so plan again; 13 if a generation is staged already; 8 if polkit didn't allow it; 9 if another change is running; 11 if the job was cancelled; 1 if it failed, with the daemon's reason.
- **`--json`** prints what was staged: `bytes`, `files`, `generation`, `packages`, `plan` and `record`, the digest of the new generation's record. **`--socket PATH`** names the daemon's socket.

## Exit codes

Every command uses these, and each keeps its meaning once released. Scripts that need more than an exit code should use the API rather than the CLI's output.

| Code | Meaning |
| --- | --- |
| 0 | The command did what it was asked |
| 1 | It couldn't; the error says why. For a job, it failed |
| 2 | The command line is wrong |
| 3 | `ordin verify` and `ordin lint`: the package is corrupt. `ordin verify --root`: the store is damaged |
| 4 | `ordin verify`: the package is intact but not signed. `ordin lint`: warnings are left after the recipe's allows |
| 5 | `ordin verify`: the package is signed, but by no key given with `--trust` |
| 6 | `ordin resolve`, `ordin install`, `ordin image` and `ordin plan`: the request can't be met |
| 7 | `ordin owns`: a path is from no package |
| 8 | The daemon refused: polkit, or the daemon itself, didn't allow it |
| 9 | The daemon is busy with another change |
| 10 | The daemon can't be reached, or is stopping or has too many connections |
| 11 | The job was cancelled before it changed anything |
| 12 | `ordin apply`: the plan is gone or no longer holds; make it again |
| 13 | `ordin apply`: a generation is staged already; commit or reject it first |
