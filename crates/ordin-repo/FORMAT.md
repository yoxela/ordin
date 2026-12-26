<!-- SPDX-License-Identifier: CC-BY-4.0 -->
<!-- SPDX-FileCopyrightText: 2026 The Ordin Authors -->

# The repository, format 1

A repository is a tree of static files. Any web server, object store or CDN can serve one, with no code running on the server. Its `ordin repo` commands are its only writers. An OCI registry can serve a copy of it (see OCI registries).

This document is the reference for the tree and for the files Ordin defines in it. The parts it stores have their own references:
- the manifest: `ordin-manifest`'s `SCHEMA.md`
- signatures: `ordin-sign`'s `FORMAT.md`
- trees: `ordin-tree`'s `FORMAT.md`
- the chunk index: `ordin-tree`'s `CHUNK-INDEX.md`
- the `.ordin` file a package is published from: `ordin-archive`'s `FORMAT.md`
- the TUF metadata: [The Update Framework specification](https://theupdateframework.github.io/specification/latest/), version 1.0

It also defines who may publish what: the repository's **grants** (ORD-301).

## Identity

**Publishing never changes a package.** A package's identity is the BLAKE3 digest of its manifest, as everywhere else. The repository stores the manifest, its signatures and every part it refers to byte for byte as the `.ordin` file holds them, so a package fetched from a repository and the same package read from its file are the same.

**Compression stays out of every identity.** A chunk is named by the BLAKE3 digest of its uncompressed bytes, as in the chunk index. Only index shards are named by the digest of their compressed bytes, because they are the repository's own files, not part of any package, and a client checks them before it decompresses them.

## The tree

```
repo/
  metadata/
    1.root.json, 2.root.json, …    TUF root, every version
    1.targets.json, …              TUF targets: signed offline; lists the grants and delegates the index files to "index"
    1.index.json, 2.index.json, …  the delegated role "index": names each snapshot's index file
    1.snapshot.json, …             TUF snapshot: the current versions of targets and index
    timestamp.json                 TUF timestamp: the current snapshot metadata; short-lived
  snapshots/
    <sha256>.<name>.index.json     each snapshot's index: its shards
    <sha256>.grants.json           who may publish which names; one per targets.json version that changed them
  objects/blake3/ab/<digest>       manifests, signatures, license texts, trees, chunk indexes
                                   and index shards, each named by the BLAKE3 digest of its bytes
  chunks/blake3/ab/cd/<digest>     one zstd frame per chunk, named by the BLAKE3 digest
                                   of the chunk's uncompressed bytes
  .ordin-repo.lock                 the publisher's lock, which gc takes too; never served
```

`<digest>` is 64 lowercase hex digits. `ab` and `cd` are its first two and next two digits.

**Every file but one is written once and never changed.** Only `timestamp.json` is replaced, by each publish. So a mirror or a cache can keep everything else for as long as it likes, and a client that fetched any file under its name once never needs to fetch it again.

**Nothing else is in the tree.** Levels, channels and advisories (`levels/`, `channels/`, `advisories/` in the spec) are later formats; a format 1 repository has none.

## TUF metadata

The metadata follows TUF 1.0 exactly, so any TUF client can check a repository's chain, and the TUF conformance vectors apply (ORD-310). It is TUF's canonical JSON, not RFC 8785, because TUF defines it; every file Ordin defines below is RFC 8785.

**Consistent snapshots** are on (`"consistent_snapshot": true`). Every metadata file but `timestamp.json` carries its version in its name, and the index file carries its SHA-256 digest, as TUF requires. That is what lets every file but one stay unchanged once written.

**Roles and keys.**

| Role | Signs | Key | Default expiry |
| --- | --- | --- | --- |
| `root` | The keys of every other role | Offline | 1 year |
| `targets` | The grants, as its one target, and the delegation of the index files to `index`. Nothing else in format 1 | Offline | 1 year |
| `index` (delegated by `targets`) | Each snapshot's index file, as a target | Online | 30 days |
| `snapshot` | The versions of `targets.json` and `index.json` | Online | 30 days |
| `timestamp` | The version and hashes of the current `snapshot.json` | Online | 7 days |

- **Keys.** Every key ID is the SHA-256 digest of the key's TUF canonical JSON.
  - **Online keys** (`index`, `snapshot`, `timestamp`) are Ed25519, as TUF's `ed25519` key type and scheme.
  - **Offline keys** (`root`, `targets`) are Ed25519, or ECDSA P-256 held in a hardware token (ORD-313). A P-256 key is recorded as keytype `ecdsa`, scheme `ecdsa-sha2-nistp256`, and `keyval.public` the key's SubjectPublicKeyInfo in PEM: `-----BEGIN PUBLIC KEY-----`, a line break, the base64 of the 91-byte DER with its uncompressed point, a line break, and `-----END PUBLIC KEY-----`. Its signature is the hex of an ASN.1 DER ECDSA signature over the SHA-256 digest of the canonical `signed` object. A reader refuses any other form of an ECDSA key: the older keytype `ecdsa-sha2-nistp256`, a key in hex, another curve, PEM with other line breaks, or a field TUF doesn't define. Any other key type is refused too.
- **Thresholds for the offline roles** (ORD-311). `root` and `targets` each have 1 to 16 keys, and a threshold of at most that many: that many of them must sign each new version. The default is 1 of 1. Each online role, and the `index` delegation, has exactly one key and a threshold of 1.
- **Role keys are dedicated.** A key that signs packages must not sign a role, and no key signs two roles, nor is listed twice for one. Ordin can't always tell the first, so it is a rule for publishers; every root Ordin writes or applies is refused if it breaks the second.
- **Publishing needs only the online keys.** `targets.json` delegates the path pattern `*.index.json` to `index`, so a publish signs a new `index.json`, `snapshot.json` and `timestamp.json`, and never touches `root.json` or `targets.json`. The offline keys are needed only by `ordin repo init`, `ordin repo grants`, and `ordin repo sign` (see Offline changes).
- **What TUF protects, and what it doesn't.** TUF makes sure a client sees a current, consistent snapshot: no rollback, no freeze, no mix of two snapshots. Whether a package is genuine is its own signature's business, checked against the grants (ORD-301, ORD-310). An `index` key that leaks can list a package nobody published, but that package still needs a signature from a key or identity the grants allow for every name it is listed under, and only the offline `targets` key can change the grants.

**The index target.** Each `index.json` version lists exactly one target, the current snapshot's index file:
- its name is `<name>.index.json`, and the targets' base is `snapshots/`, so consistent snapshots store it at `snapshots/<sha256>.<name>.index.json`
- target names have no `/`: TUF clients differ on where the hash goes in a name with directories (python-tuf before the last part, `tough` before the whole name), and agree on a name without
- its `length` and `hashes` (`sha256`) are TUF's
- its `custom` object holds `{"blake3": "blake3:…", "snapshot": "<name>"}`: the index file's BLAKE3 digest, which a client checks as it checks the SHA-256 one, and the snapshot's name

## Grants

A repository grants each publisher the names it may publish. The grants are signed by the offline `targets` key, so the online keys that publish can't widen them, and `snapshot.json` fixes the `targets.json` version, so a client always checks a snapshot against the grants it was published under.

**The target.** `targets.json` lists exactly one target of its own, `grants.json`, stored as `snapshots/<sha256>.grants.json` (the targets' base is `snapshots/`, as for the index files). Its `length` and `hashes` (`sha256`) are TUF's, and its `custom` object holds `{"blake3": "blake3:…"}`, which a client checks too. A `targets.json` with no `grants.json`, or with any other target of its own, is refused.

**The file** is RFC 8785 canonical JSON, at most 1 MiB:

```json
{"namespaces":[{"identities":[],"keys":["ed25519:…"],"name":"yoxela","provides":["*"]},{"identities":[{"identity":"https://github.com/vendorx/agent/.github/workflows/release.yml@refs/heads/main","issuer":"https://token.actions.githubusercontent.com"}],"keys":[],"name":"vendorx","provides":["cap:vendorx-*","file:/usr/bin/vendorx-*","vendorx-*"]}],"ordin-repo-grants":1}
```

| Field | Type | Meaning |
| --- | --- | --- |
| `ordin-repo-grants` | integer | The format version: `1`. |
| `namespaces` | array | 1 to 1,024 namespaces, in order of name, each name once. |
| `namespaces[].name` | string | 1 to 64 bytes of lowercase letters, digits and `-`, starting with a letter or digit. A label for people and errors; matching never uses it. |
| `namespaces[].provides` | array | 1 to 1,024 patterns, in order, each once: what the namespace's signers may publish. |
| `namespaces[].keys` | array | 0 to 64 keys, `ed25519:` and 64 hex digits, in order, each once. |
| `namespaces[].identities` | array | 0 to 64 sigstore identities, `{"identity", "issuer"}`, in order of identity, then issuer, each once; each string is 1 to 1,024 bytes. A namespace has at least one key or identity. |

**Patterns.** A pattern without `*` matches the key that is exactly it. A pattern ending in `*` matches every key that starts with the rest of it, the rest itself included: `vendorx-*` matches `vendorx-` and `vendorx-agent`, and `*` alone matches every key. `*` may appear only once, at the end. A pattern is 1 to 4,101 bytes, as a key is (see Index shards).

**Who may publish a package.** Its signers are each plain signature's key, every one of which verifies when the package is read, and each sigstore bundle's identity and issuer, if the bundle verifies against the sigstore trusted root with that identity and issuer pinned. A signer is *granted* a key if some namespace lists the signer and has a pattern that matches the key. A package may be published, and a client may install it, only if **one** of its signers is granted **every** key it is listed under: its name and each atom it provides, `cap:`, `so:` and `file:` atoms alike, and each key it is listed under as supplementing (see Index shards), `*` included. A package can draw itself into an install beside another, so it may do so only beside what its signer may publish: a signer granted `vendorx-*` can't publish a package that supplements `openssh-server`, and only one granted `*` can publish one that supplements with nothing installed. A signer may be listed in several namespaces and is granted what all of them grant. Namespaces may overlap.

**Changing them.** `ordin repo grants` writes a new grants file, signs a new `targets.json` version listing it with the `targets` key, and then signs a new `index.json` version, listing the same index file, and new `snapshot.json` and `timestamp.json` versions with the online keys, in the order and with the safety a publish has (see Publishing). `index.json` is signed again so that every role `snapshot.json` lists is written fresh: `snapshot.json` records the hash of each role's bytes. The snapshot doesn't change: packages already in it aren't checked again, and a client checks every package it installs against the grants of the snapshot it resolved from.

**Written by people as TOML,** read by `ordin repo init --grants` and `ordin repo grants`, and stored as the JSON above:

```toml
[namespace.yoxela]
provides = ["*"]
keys = ["ed25519:…"]

[namespace.vendorx]
provides = ["vendorx-*", "cap:vendorx-*", "file:/usr/bin/vendorx-*"]
identities = [
  { identity = "https://github.com/vendorx/agent/.github/workflows/release.yml@refs/heads/main", issuer = "https://token.actions.githubusercontent.com" },
]
```

The TOML is checked by the same rules, and its lists may be in any order but hold nothing twice; unknown keys are refused.

## Snapshots

A snapshot is the whole set of packages a client can resolve against at one moment. A host records the snapshot each generation was resolved from, so a system can be rebuilt as it was.

**Names.** A snapshot is named by the UTC time it was published, to the second, in ISO 8601's basic format: `20261206T164012Z`. A name has no `:`, so it is safe in a URL path, a target name and an OCI tag. Each name is later than every name before it. A publish whose clock gives a name that isn't later than the current snapshot's is refused, never adjusted.

**Contents.** A new snapshot holds every package of the snapshot before it, and the packages being published. In format 1 nothing is ever removed from a snapshot. Retention (ORD-302) removes whole snapshots, never packages from one.

## The index file

`snapshots/<sha256>.<name>.index.json` is RFC 8785 canonical JSON, at most 1 MiB:

```json
{"ordin-repo-index":1,"packages":2,"previous":"20261206T163802Z","shards":[{"digest":"blake3:…","length":181,"size":402}, … 256 entries …],"snapshot":"20261206T164012Z"}
```

| Field | Type | Meaning |
| --- | --- | --- |
| `ordin-repo-index` | integer | The format version: `1`. |
| `snapshot` | string | This snapshot's name. It must equal the name in its target's name and `custom`. |
| `previous` | string or null | The snapshot before it, or null for the first. |
| `packages` | integer | How many packages the snapshot holds. |
| `shards` | array | Exactly 256 shards, the first for keys whose shard number is `00`, the last for `ff`. |
| `shards[].digest` | *digest* | `blake3:` and the digest of the shard's compressed bytes: its name under `objects/`. |
| `shards[].length` | integer | The compressed length in bytes, 1 to 64 MiB. |
| `shards[].size` | integer | The uncompressed length in bytes, 1 to 64 MiB. |

## Index shards

A client fetches only the shards it needs, not the whole index.

**Keys.** Everything a request or a requirement can name is a key: a package's own name, and each atom it provides (`so:libc.so.6`, `cap:go`). A provided atom with a version (`cap:go = 1.23`) is keyed by its atom alone.

**Supplementing keys** (ORD-324). A package whose manifest has `supplements` is also listed, in a shard's `supplements`, under each atom that can make one of them hold once something providing it is installed: each atom an expression names, except under `not` or in the condition of an `if`, where installing it can only make the expression fail (those positions count the other way round, so `not (not aa)` names `aa`). Versions and facets are left out, as for provides. An expression that holds with nothing installed (`not apache`, `nginx if apache`) is also listed under the key `*`, which no atom can be. Then, if a package's `supplements` hold for what is installed, either something installed provides one of the atoms it is listed under, or it is listed under `*`. A client finds every package that may supplement what it installs by looking each of those packages' names and provides up in `supplements`, and `*` once, in the shards it fetches for them anyway. The key `*` is in shard `shard_of("*")`, as any key is.

**Which shard.** A key's shard number is the first byte of the BLAKE3 digest of the key's UTF-8 bytes, as two lowercase hex digits. Hashing spreads keys evenly: a split by name prefix would put most of a distribution in a few shards (in Debian, a "li" shard would hold about 15,000 packages).

**A shard** is RFC 8785 canonical JSON, compressed as a single zstd frame as a chunk is: with its content size recorded, no checksum or dictionary ID, and a window of at most 16 MiB:

```json
{"keys":{"so:libc.so.6":[entry, …], "zlib":[entry]},"ordin-repo-shard":1,"shard":"3f","supplements":{"zlib":[entry]}}
```

| Field | Type | Meaning |
| --- | --- | --- |
| `ordin-repo-shard` | integer | The format version: `1`. |
| `shard` | string | Its shard number, two lowercase hex digits. Every key in it must hash to this number. |
| `keys` | object | For each key in the shard, every package in the snapshot that provides it, by manifest digest. An empty shard has no keys. |
| `supplements` | object | For each supplementing key in the shard, every package in the snapshot listed under it as supplementing, by manifest digest. Left out when there are none; present but empty is refused. |

**An entry** holds what a client needs to resolve without fetching manifests, and to fetch a package once chosen:

| Field | Type | Meaning |
| --- | --- | --- |
| `manifest` | *digest* | The package's identity. Its manifest is `objects/blake3/…/<digest>`. |
| `manifest-size` | integer | The manifest's length in bytes. |
| `fields` | object | The manifest's `name`, `version`, `kind`, `arch`, `facets`, `provides`, `requires`, `requires-at`, `conflicts`, `recommends`, `supplements`, `obsoletes` and `updates`, exactly as the manifest has them, each present only if the manifest has it. |
| `chunk-index` | *digest* | The package's chunk index, and its length as `chunk-index-size`. |
| `signatures` | array | Each plain signature the package carries: `{"digest", "key", "size"}`, by key. |
| `keyless` | array | Each sigstore bundle it carries: `{"digest", "identity", "issuer", "size"}`, by identity, then issuer. |

Entries under a key are sorted by manifest digest, in either map. A package with ten provides has eleven entries in its snapshot's shards, all the same, and one more for each supplementing key.

**Updates** (ORD-340) are listed as any package is, under their name and what they provide, with `kind` `update` in their `fields`. As an update has its base's name, every update of a base is in the shard of the base's name.

**An entry is a copy; the manifest wins.** The index is signed by an online key, the manifest by its publisher. A client resolves from entries, and once it fetches a chosen package's manifest it checks that the manifest's digest is the entry's, and that the manifest's fields are exactly the entry's `fields`. Anything else is refused.

**A list of entries** (ORD-430) is how one of a host's helpers hands another the packages a request reaches: the verify helper, which reads the shards, writes it, and the solve helper reads it. It is never published, and nothing in it is trusted further than a shard: each entry is checked as a shard's is, and a package chosen from it is fetched and checked as any is. It is RFC 8785 canonical JSON, not compressed:

```json
{"entries":[entry, …],"ordin-repo-entries":1}
```

| Field | Type | Meaning |
| --- | --- | --- |
| `ordin-repo-entries` | integer | The format version: `1`. |
| `entries` | array | Entries as a shard holds them, sorted by manifest digest, one per package. |

## Objects

`objects/blake3/ab/<digest>` holds each of these by the BLAKE3 digest of its exact bytes:
- manifests, as canonical JSON
- plain signatures and sigstore bundles, as the `.ordin` file carries them
- license texts
- trees, one per facet
- chunk indexes
- index shards, compressed

Every part a package's manifest names (its trees and license texts), and its chunk index and signatures, are in `objects/` before its manifest is. A client checks every object it fetches against its name, and then against the rules of the object's own format.

## Chunks

`chunks/blake3/ab/cd/<digest>` is a chunk as a single zstd frame, copied byte for byte from the package's chunk pack:
- the frame records its uncompressed size and has no checksum or dictionary ID
- it decompresses, with a window of at most 16 MiB, to exactly the chunk's length, and its BLAKE3 digest must be the name
- a file under its chunk index's whole-file threshold is one chunk, named by the file's own BLAKE3 digest; a larger file's chunks are the ones its chunk index lists

A chunk two packages share is stored once.

## Publishing

`ordin repo publish` writes a new snapshot in this order, so that a client never sees part of one, and a publish interrupted at any point leaves the current snapshot exactly as it was:
1. **Lock.** It takes `.ordin-repo.lock` exclusive, so two publishes never run at once.
2. **Read.** It loads the current snapshot and its grants through its TUF chain, as a client would, checks that the online keys given are the ones the repository trusts (ORD-303), and reads every `.ordin` file to publish, verifying each in full (`ordin verify`'s checks). A package without a signature is refused, and so is one that no single signer of it is granted entirely (see Grants). A package with the same name, version and architecture as one already in the snapshot, but another manifest, is refused; the same manifest again is skipped. An update package (kind `update`, ORD-340) is refused unless its base is in the current snapshot or in the same publish, in either order: the package of the same name and architecture, at the update's version without its update level, that isn't itself an update. A publisher may name another repository that holds the bases (ORD-341, `--bases-in DIR --bases-pin PIN`), read through its TUF chain from the pinned root, as a client would: an update whose base is neither here nor in the publish is then taken if that repository's current snapshot holds its base, and one of its signers, the same one, is granted every key it is listed under by both repositories' grants. See Split visibility.
3. **Chunks,** then **objects:** for each package, its license texts, trees, chunk index and signatures, then its manifest. Any of these that already exists is checked against its name before it is reused, and a file that doesn't match is reported, never overwritten.
4. **Shards** that changed, into `objects/`.
5. **The index file.** No index file for a snapshot of that name may exist yet.
6. **The metadata:** the new `index.json` version, then the new `snapshot.json` version.
7. **The timestamp,** last. Until `timestamp.json` is replaced, every client still sees the previous snapshot.

**Every file is written safely.** It is written under a temporary name (`.tmp-` and random letters) in its own directory, flushed to disk, and renamed into place, and then the directory is flushed too. A file that is never changed is renamed only if its name is free; `timestamp.json` is renamed over the old one.

**What an interruption leaves.** Before step 7, only files nobody refers to yet: chunks, objects, and an index file and metadata versions that no timestamp names. They are harmless, a retry reuses the chunks and objects, and repository garbage collection (ORD-302) removes the rest. Temporary files a crash leaves are removed by the next publish.

## Offline changes

A new root or `targets` version is made as a **draft**, signed offline **one key at a time**, and then **applied** with the online keys (ORD-311). No offline key ever needs to be on the machine that holds the repository, and no two offline keys need to be on one machine.

**What can change.**
- **A new root** (`ordin repo root`): new keys or a new threshold for `root` or `targets`, a new `snapshot` or `timestamp` key, or nothing but a new expiry. Its version is the current one plus one. Every change of an online key is a change of the root.
- **A new `targets`** (`ordin repo targets`): new grants, a new `index` key, or nothing but a new expiry. Its version is the first above the current one that no file has yet. The new grants file is written into `snapshots/` when the draft is made; nothing refers to it until the draft is applied.

**The draft file** is the role's TUF signed metadata, `{"signatures": [...], "signed": {...}}`, written as JSON with its object keys sorted, two spaces of indent and a line break at the end, at most 1 MiB. Its signatures are over the TUF canonical JSON of `signed`, as in the repository, and are kept in order of key ID. A reader refuses a draft that isn't byte for byte as Ordin writes it, that holds a field TUF doesn't define, that lists one key's signature twice, or that breaks the rules above for its role: so a draft file can't say one thing to a person and sign another. Signing refuses a draft that has expired, or that the key has signed already.

**Who signs.**
- **A new root** needs a threshold of the current root's `root` keys **and** a threshold of its own, as TUF requires. A key in both sets signs once and counts for both.
- **A new `targets`** needs a threshold of the `targets` keys of the root in effect after the apply: the new root's, if one is applied with it. A change of `targets` keys therefore needs a `targets` draft signed by the new keys, applied with the root.
- `ordin repo sign` shows what the draft says before it asks: its version and expiry, each role's keys and threshold for a root, and for a `targets` draft its grants in full, which the signer gives with `--grants` and which must be exactly the file the draft lists. A signer signs what was shown, not only a digest.

**Applying.** `ordin repo apply` takes a root draft, a `targets` draft, or one of each. It loads the repository through its chain as a client would, whatever has expired, then checks:
- the root is the next version, signed by both thresholds, and keeps the format's rules for keys;
- the `targets` is above the current version, signed by its threshold, lists one grants file that is in the repository and is what its name says, and delegates the index files as above;
- the online keys given are the ones the root in effect trusts, and the `index` key the one `targets` delegates to.

It then signs the current index file again under `index`, and new `snapshot` and `timestamp` versions, and writes, in this order: the new root, the new `targets`, `index.json`, `snapshot.json`, and `timestamp.json` last. Before it returns, it loads the result as a client would, with expiry enforced.

**What an interruption leaves.** Until `timestamp.json` is replaced, a client sees the snapshot before. If the new root was written and it changes an online key, the metadata before doesn't verify under it, and clients can't refresh until the apply is finished. Running the same apply again finishes it: a root or `targets` file already in place with exactly the draft's bytes is kept, and if the repository doesn't load with that root, it is loaded as if that root weren't there yet. Metadata versions an interrupted apply left are skipped, as for a publish.

**On one machine.** `ordin repo init` takes every offline key, each `--root-key` and `--targets-key` given once per key, with `--root-threshold` and `--targets-threshold`, and signs the first root and `targets` with all of them. `ordin repo grants` signs a new `targets` with the `targets` keys given, each once, which must meet the threshold.

**Hardware keys** (ORD-313). An offline key may be held in a hardware token or HSM, reached through PKCS#11, and is then never exported. Wherever a command takes an offline key file (`ordin repo init`'s `--root-key` and `--targets-key`, `ordin repo grants`' `--targets-key`, `ordin repo sign`'s `--key`), it takes a `pkcs11:` URI instead, with `--pkcs11-module PATH`, the token's PKCS#11 library. Either kind of key may be in a token, and P-256 keys only there.
- **The URI** is RFC 7512's, restricted: it names the token with `token`, `manufacturer`, `serial` or `model`, and the key with `object` (its label), `id`, or both. It has no query and no fragment, so it never carries a PIN or a module's path; any other attribute, or one given twice, is refused. Exactly one token and one private key must match.
- **The key** must be a private key that can sign, is sensitive and can't be extracted, with a `CKA_ID` and a public key of the same ID. Anything else is refused, with no way to override it. Every signature the token returns is checked in software against that public key before it is used.
- **The module** is loaded only from an absolute path whose file and every directory above it belong to root or to the user who runs Ordin, and can't be written by anyone else.
- **The PIN** is asked for on the terminal, or read from `--pin-file FILE`: a regular file, belonging to root or to the user who runs Ordin, readable by its owner only, holding one line of at most 256 bytes. A token with its own PIN pad is never asked. `--pkcs11-module` and `--pin-file` are refused when no key given is in a token, and `ordin repo sign` refuses `--passphrase-file` with a key in one.
- `ordin key generate FILE --pkcs11 URI --pkcs11-module PATH [--type ed25519|p256]` makes a key in the token, refusing a label or ID already there, and writes its public key file to FILE; `ordin key public URI --pkcs11-module PATH --out FILE` writes the public key file of a key already there. Neither ever replaces a file. A P-256 key's public key file is `ordin-sign`'s, with the line prefix `ordin-ecdsa-p256`.

**Keys first.** Every command that takes keys (`init`, `publish`, `grants`, `targets`, `apply`) checks each of them against the repository's rules and the keys it trusts before it writes anything (ORD-303). A run refused for its keys leaves the repository as it was, so a retry with the right keys succeeds at once.

## Retention and garbage collection

`ordin repo gc` removes what no kept snapshot reaches. It holds `.ordin-repo.lock` throughout, so it never runs during a publish or a change of grants, and it signs nothing, so it needs no keys.

**Which snapshots are kept:**
- the current one, as `timestamp.json` names it through the TUF chain; only `root` must be unexpired, as for a change of grants
- every snapshot that was current at some moment within the window (90 days by default): a snapshot stops being current when the next is published, so it is kept while the name of the snapshot after it is no earlier than the window's start
- snapshots that levels and channels refer to, whatever their age (ORD-800); format 1 has none

Kept snapshots are found from the current one back, through each index file's `previous`. A kept snapshot's index file is the one file in `snapshots/` whose name ends in `.<name>.index.json`; its SHA-256 digest must be the one its name gives, and its `snapshot` must be that name.

**What they reach:** each kept snapshot's index file and its shards; for each entry in them, its manifest, signatures, sigstore bundles and chunk index; each tree and license text its manifest names; and every chunk of the files in its trees. Every one of these files that is read (index files, shards, manifests, chunk indexes and trees) is checked against its name and read by the rules of its format. If any is missing or wrong, nothing is removed.

**What is removed:** every index file in `snapshots/`, object in `objects/` and chunk in `chunks/` that no kept snapshot reaches and that was written longer ago than the grace (7 days by default), by the time its file was last written. The grace lets a publish that was interrupted be retried, reusing what it wrote. Index files are removed first, then objects, then chunks.

**What is never removed:**
- anything in `metadata/`: every root version is needed, and removing any other version would let a later publish write another file under its name, while every name but `timestamp.json` must always mean the same bytes
- the grants files, which every `targets.json` version names
- a name that isn't one the repository writes there, and anything that isn't a regular file

**What it frees.** In format 1 a snapshot holds every package of the one before it, so a snapshot that leaves the window frees only its index file and the shards no kept snapshot shares. Objects and chunks are freed when a publish was interrupted, and, once a later format removes packages, when no kept snapshot holds a package any more.

## OCI registries

A repository can also be served from any registry that implements the [OCI distribution specification](https://github.com/opencontainers/distribution-spec/blob/v1.1.1/spec.md) (ORD-321). `ordin repo push DIR oci://HOST/NAME` makes the registry's repository `NAME` a copy of the directory as it is now, and `ordin repo publish --oci URL` does so after it publishes.

**The directory is the repository, and the registry a copy of it.** A registry has no lock, and no way to move a tag only if nobody else did. So nothing is ever published to a registry alone, and a push reads from the registry only to learn what it lacks and to refuse one it must not write to.

**The tags.** Each file or package is one image, an OCI 1.1 artifact written as `ordin-archive`'s `FORMAT.md` says under The image manifest: canonical JSON, the empty config, and both digests in each descriptor.

| Tag | Artifact type | Layers |
| --- | --- | --- |
| `blake3-<digest>`, the digest of a package's manifest | `application/vnd.ordin.package.v1` | The package's, as in its `.ordin` file |
| `<sha256>.<name>.index.json`, a snapshot's index file | `application/vnd.ordin.snapshot.v1` | The index file, `application/vnd.ordin.snapshot-index.v1+json`; then its 256 shards in order of number, each `application/vnd.ordin.snapshot-shard.v1+zstd` |
| `<sha256>.grants.json`, and the name of each file of `metadata/` | `application/vnd.ordin.repository-file.v1` | The file, `application/vnd.ordin.repository-file.v1+json` |

- **Only `timestamp.json` moves.** Every other file's tag always means the same image. A package's tag always means the same package, and is written again only if the image there isn't complete.
- **A package's chunks are in its chunk packs.** A client finds a chunk in the pack table of one of the package's facets and fetches its frame with a range request. So a chunk that two packages share, which the directory stores once, is stored for each of them in a registry.
- **The packs are put together from `chunks/`.** The directory doesn't record the level its chunks were compressed at, so each pack table gives zstd level 19, Ordin's default. For a package written at another level, or whose chunks were already there from another package, the image's own digest isn't the one its `.ordin` file has. The package's identity is the same, because compression stays out of it.

**What a push does.** It holds `.ordin-repo.lock`, and needs no repository key:
1. **Read.** It loads the current snapshot and its grants through the TUF chain, as a publish does.
2. **Check the registry.** It must be empty, or hold this repository: the same `1.root.json`, and either the same `timestamp.json` or one with a lower version. Anything else is refused, so a push never replaces another repository or a newer copy of this one. `ordin repo publish --oci` checks this before it publishes, too.
3. **The packages** of the current snapshot: for each one the registry lacks, its blobs, then its tag. An image that is there is complete if it names every part its index entry and its manifest list, and as many packs as there are facets. Every object and chunk is checked against its name as it is read.
4. **The snapshot,** then the grants file.
5. **The metadata:** the current `targets.json`, `index.json` and `snapshot.json` versions, then every version of `root.json` in order. A tag of steps 4 and 5 that already has another image is an error, and is never replaced.
6. **The timestamp,** last, after step 2's check again. If the registry's `timestamp.json` changed since, another push is running and this one stops.

**What an interruption leaves.** Until step 6, every client sees the repository as it was. Running the push again sends only what is still missing. Two pushes at the same time can't be ruled out, because a registry can't compare and replace: step 6 makes the gap small, and the directory's lock rules out two from one directory.

**Nothing is removed from a registry.** Deleting is optional in the specification, and registries do it differently. A registry's own retention rules must not remove a tag the current snapshot needs: its packages, its own, and the metadata's.

**Who may ask.** Everything goes over `https://`, with the rules under Mirrors below for certificates and proxies.
- **Reading** is anonymous unless the host has credentials (see Credentials, under Clients): if the registry asks for a token, its token service is asked for one without any.
- **Pushing** takes a user name and a password or access token, `--registry-user NAME --registry-password-file FILE`, in a file kept as Credentials says. They are sent only to the registry, and to the token service it names, which must be at an `https://` URL.
- **A token** is asked for this repository alone, to pull, or to pull and push, whatever the registry suggests. It is sent only to the registry: never to where a redirect or an upload's location leads, if that is another host.
- Neither is ever in an error, a log or `--json`.

**Redirects.** Many registries answer for a blob with the URL of a storage service. At most 3 redirects are followed, each to an `https://` URL, and only for a blob that is read: an image manifest must come from the registry itself. What comes back is checked as any other file is.

## Clients

A host reads a repository as TUF's client workflow says (ORD-310), and checks every package it takes against the grants of the snapshot it resolved from. `ordin repo verify` does both for every package of a repository's current snapshot, in a local directory, or served over HTTPS or from an OCI registry, and with `--deep` also reads everything a host would fetch to install them (ORD-312).

**No trust on first use.** A host trusts a repository from a root it pinned before fetching anything: `sha256:` and the 64 lowercase hex digits of the SHA-256 digest of one root version's exact bytes, any `metadata/N.root.json`. The first refresh fetches `1.root.json`, `2.root.json` and on until one has the pinned digest (at most 1,024), or takes the root file it is given, as an image that ships its repository's root does. Every later root must follow from it, each signed by a threshold of the keys of the one before and of its own. A pin that matches no root trusts nothing.

**The trusted state.** A host keeps what it trusts in a directory of its own, owner-only; a directory others may write to is refused, since whoever can change it can roll the host back:

| File | Holds |
| --- | --- |
| `pin` | The root pin the state was made for, and a newline. Written last when the state is made, so a state without it is incomplete. A refresh with another pin is refused; to trust another root, the directory is removed. |
| `root.json` | The newest root that verified. |
| `timestamp.json`, `snapshot.json`, `targets.json` | The newest of each that verified. |
| `<version>.index.json` | The `index` metadata the trusted snapshot lists, which is the newest that verified. Older versions are removed. |
| `latest-known-time` | The latest time the state was used at, as an RFC 3339 time in a JSON string. A clock more than 5 minutes earlier than it is refused, so a clock set back can't make expired metadata look current; the 5 minutes allow for a clock that NTP steps back. It never goes back itself: a refresh keeps the later of it and the clock. |

Each refresh starts from the newest root the state holds, checks every new version against the state's (a version may never go down), and keeps what verified even when a later step fails, as TUF requires. Each file is replaced atomically. A file that doesn't parse is refused, never skipped: a host that silently lost its last timestamp would accept a rollback. When the timestamp or snapshot keys change, the state's timestamp and snapshot are removed, as TUF requires, so a repository can recover from a fast-forward attack.

**Snapshots never go back.** TUF stops a mirror rolling a host back, but not whoever holds the online keys: they can sign new versions of the `index`, snapshot and timestamp metadata that list an older snapshot's index file. Snapshot names are publish times, each later than the one before (see Snapshots), so a refresh also refuses metadata whose `index` role lists:
- a name that isn't a snapshot name, written exactly as Snapshots says
- a snapshot named earlier than the one in the `index` metadata the state holds
- the snapshot the state holds, but another index file for it
- a snapshot named more than 5 minutes later than the host's clock. Otherwise a forged name from the future would hold off every later snapshot until the state is removed. With this rule, the next snapshot published after the keys are rotated passes it.
- no index file at all, from a repository whose `index` role the state holds

When one of these refuses metadata, nothing fetched in that refresh is kept, not even the latest known time. A host without a trusted state can't tell an older snapshot from the current one, so it takes whichever the metadata lists.

**Freshness.** Expired metadata of any role is refused, so nobody can freeze a host on an old snapshot. A person may allow it explicitly (`--allow-stale`): every signature and version is still checked, and each role that had expired is reported.

**Each package**, before a host takes it:
- it is listed under exactly its keys: its name and each atom it provides, and in `supplements` under exactly its supplementing keys
- its manifest, from `objects/`, is its entry's `manifest` and `manifest-size`, and has exactly its entry's `fields`
- each signature and bundle its entry lists, from `objects/`, is the size and digest listed, verifies for this package, and is by the key, or the identity and issuer, listed
- it has at least one, and one of its signers is granted every key it is listed under (see Grants); bundles verify against the host's sigstore trusted root
- if it is an update, its base is in the snapshot too, as Publishing says (ORD-340), or in the bases' repository it is checked with (ORD-341), and then one of its signers is granted its keys by both repositories' grants; `ordin repo verify` checks this for every update, and counts them, and those on the other repository's bases

**What a host installs.** A host fetches a package's chunk index, license texts and trees from `objects/`, and its files' chunks from `chunks/`. Each is checked on the way in:
- the chunk index is the size and digest its entry gives
- each license text is the object its name says, at most 1 MiB
- each tree is the object its name says, and parses
- each chunk is a frame as Chunks says, and decompresses to the length the chunk index gives, with the digest that names it
- each file, put together from the chunks its chunk index lists, has the size, BLAKE3 digest and fs-verity digest its tree records
- cut again with the chunk index's chunking, the file gives exactly the chunks listed

A package's manifest doesn't record its chunk index (see `ordin-archive`'s `FORMAT.md`). In a repository the index entry names it, so it is signed only with the online keys. Even so, a changed chunk index can't make a host install other content: each file is checked against its tree, which the manifest records.

`ordin repo verify --deep` reads all of this for every package of the current snapshot. A file already put together with the same chunk index isn't put together again. Without `--deep`, it reads only what a host reads to resolve against the snapshot.

**Installing** (ORD-323). A host resolves a request against the current snapshot, fetching only what it needs, and checks every package chosen before it writes anything:
- The index shards of the request's atoms are fetched together, then those of what each entry found `requires`, `requires-at`, `recommends` (unless only what is required is wanted) and the positive parts of `conflicts` (an atom under `not` is one that must be kept out, and a condition of an `if` is read the other way), until no shard is missing. Entries for another machine are offered to the solver but not followed.
- Unless only what is required is wanted, each entry found is also looked up by its name and each atom it provides in `supplements`, and `*` once, so every package that may supplement what is installed is found, and followed in turn (ORD-324). A package listed there under a key its `supplements` don't reach is refused, as one listed under a name it doesn't provide is.
- An entry's `fields` are what is resolved from: read as the manifest's fields are, but passing over nested fields a later format adds. The index is trusted only for resolving; each package chosen is then checked as Each package says, except that it is listed under all its keys. An online-key thief who leaves a package out from under one of its keys gets no more than leaving it out of the index, which they can always do.
- What it installs is checked as What a host installs says. Every file is checked against its tree before the package is used, and the root is written only once every package chosen has passed. A chunk or object the host already holds isn't fetched.
- The lock records the snapshot's name and the SHA-256 digest of its index file (`ordin-plan`'s `LOCK.md`).
- Update packages are never offered to the solver, from a repository or a directory, so an update is never installed as if it were a whole package (ORD-340). Until a host applies updates on their bases (ORD-432), the updates of each package chosen are reported, highest level first: they are found in the shard of its name, under which every update of it is listed.
- With an updates repository (ORD-341), the updates of each package chosen are also looked for there, in the shard of its name, and each one found is read and checked as Each package says, with one of its signers granted its keys by both repositories' grants. Nothing else in it is used, and nothing in it is offered to the solver. An update both repositories hold is reported once, as the first's. The lock records only the bases' snapshot, since no update is installed yet; ORD-432 must record the updates repository's snapshot too.

**Split visibility** (ORD-341). A vendor may keep its base packages in an entitled repository, which only its customers can read (see Credentials), and publish their updates in a public one, which any mirror or cache may carry: an update applies only on its base, so on its own it is no use. The public repository is an ordinary repository whose updates' bases are elsewhere:
- **Publishing** names the entitled repository's directory and the root to trust it from (see Publishing).
- **A host** reads the entitled repository as its repository, and the public one as its updates repository (`--updates-repo URL --updates-pin PIN`, with `--updates-mirror` and `--updates-state`). The updates repository is read without credentials, and its files are downloaded to a temporary directory.
- **Both grants decide.** An update on a base in the other repository is taken only if one of its signers is granted its name and everything it provides by its own repository's grants and by the bases' repository's. Only a signer the base's repository trusts with the name can update it, so the operator of the public repository can't ship updates for someone else's bases; and a vendor that rotates its key grants the new one in both.
- **`ordin repo verify`** checks the repository, then the updates repository against it (`--updates-repo`): every update there must be on a base in one of the two.

**Mirrors.** A repository served over HTTPS is its directory, at the same paths below the repository's URL, from one or more mirrors (ORD-320). A registry is a mirror too, with a URL of `oci://HOST/NAME` (see OCI registries), and one repository can have mirrors of both kinds. No mirror is trusted, so a bad one can only fail or be slow, up to a limit:
- Only `https://` and `oci://` URLs are taken, without a user, password, `?` or `#` part, and both are asked over HTTPS. The server's certificate must be signed by one of the system's CAs. Redirects aren't followed, except for a registry's blobs, and proxies named in the environment aren't used.
- With several mirrors, each is timed on `timestamp.json`, all at once, and the fastest is asked first. One that fails is asked after the others from then on.
- Each refresh takes all of its metadata, the index file and the grants from one mirror. If any of it is refused, the next mirror is asked, so a mirror that is stale, behind what the host trusts, or broken is passed over as a whole, and reported. Expired metadata, if a person allows it, is used only when no mirror has any that hasn't expired.
- Every other file comes from any mirror that gives the right one, checked as above before it is used or kept.
- A download that stops is continued with a range request, from the same mirror or the next. If a file put together from several responses isn't the right one, it is fetched again whole from one mirror, so one mirror's wrong bytes can't spoil another's.
- A server may answer 403, 404 or 410 for a file it doesn't have; a registry answers 404. A 403 for metadata counts as that only for a root after the first, since every repository has the rest: it is reported as the server refusing. An answer with a `Content-Encoding` is refused: a file is served as the bytes it is.

A mirror needs nothing but a web server for static files, or a registry. It should support range requests, and must not keep `timestamp.json` in a cache for long.

**Credentials.** A repository's own server may give some or all of its files only to whom it knows (ORD-322). A host shows it who asks with:
- a web server, at an `https://` URL: a bearer token, sent with every request (`--token-file FILE`); a client certificate, shown in the TLS handshake (`--client-cert FILE --client-key FILE`); or both
- a registry, at an `oci://` URL: a user name and a password or access token (`--registry-user NAME --registry-password-file FILE`), as OCI registries says

Credentials for the other kind of server are refused before anything is sent.
- **Only the repository's own URL** is told, the one given first. A mirror is always asked anonymously, over another connection if there is a certificate, and one that wants to know who asks is passed over. So a repository can be public in part: its metadata on open mirrors, and its chunks only on its own server.
- **A secret's file** must be a regular file of at most 64 KiB that belongs to root or to the user who reads it, with no access for anyone else. A token or password is its one line; a token is visible ASCII characters, without spaces. The private key is PEM, the only one in its file, and not encrypted, since nothing on a host can ask for a passphrase.
- **The certificate's file** is PEM, the client's certificate first and then any others that lead from it to a CA. It isn't a secret. The certificate and its key may be in one file, which is then kept as a secret.
- **No credential** is ever in an error, a log or `--json`, and a redirect never takes one elsewhere. They give access and no trust: what comes back is checked as any other file is.

**Conformance.** `ordin-tuf-conformance` is the client CI runs the TUF conformance suite against. Its known deviations, each `tough`'s and each failing closed, are listed with their reasons in that crate's `expected-failures`.

## Caches

A site cache, `ordin-repo cache serve` (ORD-330), serves repositories it fetches from, and hosts list it as a mirror (see Mirrors, under Clients). It holds no key, and no host trusts it: what it gives is checked as anything from a mirror is.

**Where a file is.** A cache serves 1 to 64 repositories, each at a public `https://` URL, which it reads anonymously as a host reads a mirror. Each is served under a name of 1 to 64 lowercase letters, digits and `-`, not starting with `-`: the file at `PATH` in the repository served as `NAME` is at `https://HOST:PORT/NAME/PATH`, so a host lists `https://HOST:PORT/NAME/` as a mirror.

**What it serves.** Only `GET` and `HEAD` of the paths a repository holds, spelled exactly as a publisher writes them:
- `metadata/timestamp.json`, and `metadata/N.ROLE.json` for `root`, `targets`, `index` and `snapshot`, with `N` from 1 and no leading zero
- `snapshots/<sha256>.<snapshot>.index.json` and `snapshots/<sha256>.grants.json`, with a snapshot name as Snapshots says
- `objects/blake3/ab/<digest>` and `chunks/blake3/ab/cd/<digest>`, in lowercase hex

Any other path, or one with a query, is 404; a request with a body is 400, and any other method 405.

**What it checks and keeps.**
- **A file named by a digest** is checked before it is given or kept: an index file or a grants file against its SHA-256 digest, at most 1 MiB; an object against its BLAKE3 digest, at most 64 MiB; a chunk must be one zstd frame that records its size, at most a chunk's, and decompress to the chunk its name says.
- **Metadata** other than the timestamp is kept as fetched, at most 64 MiB: only keys can check it, and a host does. A version of a role, once published, never changes.
- **`timestamp.json`** is kept in memory only, for 60 seconds (at most 300), so a new snapshot reaches the hosts within that.
- **A file the repository doesn't have** (403, 404 or 410) is a 404, and isn't remembered: it is asked for again next time. A repository that fails otherwise gives a 502, and what the cache keeps is still served.
- **Many requests** for a file it lacks wait for one fetch, which finishes even if they go away. A download of an object or a chunk that stops is continued with a range request.
- **With `--max-size`** (at least 64 MiB, the largest file), the files used longest ago are removed when it is over.

**Its directory.** It, and every directory above it, must belong to root or to the cache's user, and be closed to others' writing; the cache makes its own directories with mode 0700. A file named by a digest is kept once for every repository, in `shared/` at its path above. Metadata is kept for each repository, in `repos/<key>/`, where the key is the first 16 bytes of the SHA-256 digest of the repository's URL, in hex. Each file is written in `.tmp/`, synced, and renamed into place; `.tmp/` is emptied when the cache starts. What it finds there when it starts it serves again, the files changed last counted as used last.

**What it answers.** `Content-Type: application/octet-stream` and `Accept-Ranges: bytes`, with `Cache-Control: public, max-age=31536000, immutable` for every file but the timestamp, which gets `no-store`. One range of bytes is honoured, with a 206, or a 416 for bytes the file doesn't have. Several ranges, another unit, or a range with `If-Range` get the whole file.

**Who may ask.** Anyone who can reach it: it gives only what the repositories give anyone.
- TLS 1.3 only, with HTTP/2 or HTTP/1.1.
- At most 1,024 connections at once (others wait to be accepted), 10 seconds for the TLS handshake and for a request's head, a head of at most 16 KiB, 32 requests at once on an HTTP/2 connection, and an hour for a connection.
- It never runs as root. Its certificate's key file must be its user's and readable by nobody else (mode 0600), or root's and readable by root's group at most (mode 0640).

**What it logs.** A line on standard error for each file fetched from a repository, missing there or failing, and for one it couldn't keep; none for a file served.

## Limits

| Limit | Value |
| --- | --- |
| An index file | 1 MiB |
| A grants file | 1 MiB |
| Namespaces in it | 1,024 |
| Patterns in a namespace | 1,024 |
| Keys, and identities, in a namespace | 64 each |
| A shard, compressed or not | 64 MiB |
| A list of entries | 64 MiB, and at most 4,194,304 entries |
| Keys in a shard | 1,048,576 |
| Entries under one key | 65,536 |
| Packages in a snapshot | 4,194,304 |
| A key | 1 to 4,101 bytes: the longest atom a manifest allows, `file:` and a 4,096-byte path |
| A draft | 1 MiB |
| Keys of `root`, and of `targets` | 1 to 16 each |
| Mirrors | 1 to 64 |
| A metadata file, an index file or a grants file fetched from a mirror | 64 MiB |
| A registry's host and repository name together, with the `/` | 255 characters |
| An image manifest in a registry | 4 MiB |
| Repositories a cache serves | 1 to 64 |
| A repository's name at a cache | 1 to 64 characters |
| How long a cache keeps the timestamp | 300 seconds |
| A request's head, at a cache | 16 KiB |
| A pack table in a registry | 96,731,186 bytes |

A reader refuses anything over a limit before reading on.
