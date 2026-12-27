<!-- SPDX-License-Identifier: CC-BY-4.0 -->
<!-- SPDX-FileCopyrightText: 2026 The Ordin Authors -->

# Where a host takes its packages from, `/etc/ordin/repository.toml`

`ordind` reads this file when it makes a plan (ORD-430). It names the repository the host takes its packages from, the root that repository is trusted from, its mirrors, and what it is read with. It may also name a repository of updates (ORD-341). It holds the same settings as `ordin resolve`'s `--repo`, `--repo-pin`, `--mirror`, credential and `--updates-*` options, and reads them the same way.

```toml
url = "https://packages.example.org/yoxela/"
pin = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
mirrors = ["https://cache.site.example:9443/yoxela/"]
token-file = "/etc/ordin/auth/token"

[updates]
url = "oci://registry.example.org/yoxela-updates"
pin = "sha256:fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
```

The file is TOML, at most 64 KiB. Every key below is the only one of its name; any other key is refused, as is a value of the wrong type. The reader names the line and column of the first problem.

## The repository

| Key | Required | Value |
|---|---|---|
| `url` | yes | The repository's URL, `https://` or `oci://`. |
| `pin` | yes | The root it is trusted from: `sha256:` and the 64 lowercase hex digits of the SHA-256 digest of one of the repository's root files (`metadata/N.root.json`), as `--repo-pin` takes it. Nothing is trusted on first use. |
| `mirrors` | no | A list of URLs, `https://` or `oci://`, each serving the same repository, tried after `url`. Not empty if given; no URL twice, and not `url` itself. With `url`, at most 64 URLs. A mirror is never told what the repository is read with. |

A URL is printable ASCII with no spaces, names a host, and has no user or password, query or fragment in it. A port, if it names one, is a number from 1 to 65535; without one it is 443, since both kinds of URL are read over HTTPS. The fetch helper that reads the repository may reach those ports only. A mirror may have another scheme than `url`, so a site cache over HTTPS can stand in front of a registry. Nothing in the file is trusted because of where it comes from: every file read is checked against the pinned root, through TUF.

## What the repository is read with

These keys are only for a repository that wants to know who reads it. Each value is the path of a file, and only the repository's own `url` is told what it holds; no mirror and no repository of updates is.

| Key | For a URL | Value |
|---|---|---|
| `token-file` | `https://` | A file holding a bearer token. |
| `client-cert` | `https://` | A file holding a client certificate, in PEM, for mutual TLS. Given with `client-key`. |
| `client-key` | `https://` | A file holding the certificate's private key, in PEM. Given with `client-cert`. |
| `registry-user` | `oci://` | The registry's user name: not a path, 1 to 256 bytes, with no `:` and nothing unprintable. Given with `registry-password-file`. |
| `registry-password-file` | `oci://` | A file holding the registry's password. Given with `registry-user`. |

A token and a certificate may be given together. A key for the other kind of URL is refused.

Every file path is beneath `/etc/ordin/auth/`, written as it is: no `.` or `..` part, no doubled or trailing `/`, and at most 4096 bytes. `ordind` opens each file itself, refuses it unless it belongs to root and no one else may read or change it, and hands its contents only to the helper that reads from the repository. No secret is ever written in this file.

## The repository of updates, `[updates]`

A repository that holds updates to the bases in the one above, published with `ordin repo publish --bases-in` (ORD-341). An update on a base is taken only if one signer is granted its names by both repositories' grants.

| Key | Required | Value |
|---|---|---|
| `url` | yes | Its URL, as above. Not the repository's own `url`. |
| `pin` | yes | The root it is trusted from, as above. |
| `mirrors` | no | Its mirrors, as above. |

It is read without credentials, so `[updates]` takes none of the keys that say what a repository is read with.

## The file itself

The file belongs to root, and no one else may change it, nor the directories above it. `ordind` checks this before reading it, and refuses the file otherwise. What `ordind` makes of the file (the root it starts from, the repositories it asks for a plan) is recorded in each plan, so a plan says which repository it was checked against.
