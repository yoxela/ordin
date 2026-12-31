<!-- SPDX-License-Identifier: CC-BY-4.0 -->
<!-- SPDX-FileCopyrightText: 2026 The Ordin Authors -->

# Plans, format 1

A plan is what a change would do to a host, computed before anything changes: what was asked for, the generation it starts from, the lock it would install, how that lock's packages differ from those installed now, the repository state it was checked against, and when it expires. `ordind` makes a plan for `v1.plan` and returns it with its identity, the BLAKE3 digest of its canonical bytes. `v1.apply` takes only that digest, so what was reviewed is exactly what runs.

This document is the reference for every field. `ordin-plan` implements it, and a plan that doesn't follow it is refused.

## Encoding rules

The lock's rules (`LOCK.md`) hold: canonical JSON (RFC 8785), the bytes already canonical, no duplicate keys, integers only, defaults left out, sets sorted without duplicates, and text in canonical form. There are two differences:

- **Size.** A plan is at most 32 MiB, since it holds a whole lock.
- **One time.** `expires` is the only time in a plan, and nothing else varies between runs. Two plans made from the same state for the same request differ only in their expiry, and so in their identity.

## Versions and evolution

`"plan": 1` is the format's major version. A reader refuses any other value, and any field it doesn't know. Later stories add what a change does besides packages: files, users, units, state, settings, licenses to accept, the switch method and any reboot. A reader that predates a field refuses a plan that has it, rather than misreading it.

## Fields

| Field | Type | Required | Meaning |
| --- | --- | --- | --- |
| `plan` | integer | yes | The format: `1` |
| `request` | object | yes | What was asked for; see Request |
| `scope` | string | yes | Where the change applies: `system`, the whole host. Other scopes come later |
| `from` | object | yes | The generation the plan was made from; see From |
| `lock` | object | yes | The lock the plan would install, as `LOCK.md` describes it. It must have a `snapshot`, equal to `repository.snapshot` |
| `changes` | array of objects | no | How each package changes, sorted by name, one per name; see Changes. Left out when no package changes |
| `repository` | object | yes | The repository the packages were chosen from; see Bound |
| `updates` | object | no | The repository updates were looked for in (ORD-341), if there was one; see Bound |
| `signatures` | array of objects | when the lock has packages | The signatures of each package of the lock, sorted by manifest, one entry per package; see Signatures |
| `expires` | integer | yes | When the plan may no longer be applied: seconds since 1970-01-01T00:00:00 UTC. From that second on, it is refused |

### Request

| Field | Type | Required | Meaning |
| --- | --- | --- | --- |
| `action` | string | yes | `install`, `remove` or `update` |
| `requires` | set of *expr* | for `install` only | What to install, beside what is installed |
| `names` | set of *name* | for `remove`; optional for `update` | The packages to remove, or to update. An update without `names` updates every package |

### From

| Field | Type | Required | Meaning |
| --- | --- | --- | --- |
| `generation` | integer | yes | The generation's number, at least 1 |
| `digest` | *digest* | yes | `blake3:` and the identity of its record (`GENERATION.md`) |
| `lock` | *digest* | yes | `blake3:` and the identity of its lock |

A plan is applied only while the generation it names is still the current one.

### Changes

A change is listed for every package whose version, `arch`, manifest or facets differ between the lock installed now and the plan's `lock`, and for every package only one of them has. A package that stays as it is isn't listed.

| Field | Type | Required | Meaning |
| --- | --- | --- | --- |
| `name` | *name* | yes | The package |
| `from` | object | no | The package as installed now; left out for a package being added |
| `to` | object | no | The package as the plan installs it; left out for a package being removed |

At least one of `from` and `to` is there, and they differ. `to` is exactly the package as the plan's `lock` holds it, and a change without `to` names a package the lock doesn't hold. Each side has the fields of a lock's package without its name:

| Field | Type | Required | Meaning |
| --- | --- | --- | --- |
| `version` | *version* | yes | Its version, in canonical form |
| `arch` | string | yes | `x86_64`, `aarch64` or `noarch` |
| `manifest` | *digest* | yes | Its identity: `blake3:` and the digest of its manifest |
| `facets` | set of *facets* | no | The facets installed |

The reader can't check that the list is complete, since a plan doesn't hold the old lock, only its identity. `ordind` diffs the lock that `from.lock` names against the plan's `lock` again before it applies a plan, and refuses one whose changes differ.

### Bound

What a plan is bound to: a repository as its signed metadata was trusted when the plan was made. A plan is refused once the repository's current snapshot is another one.

| Field | Type | Required | Meaning |
| --- | --- | --- | --- |
| `url` | string | yes | The repository's URL: `https://` or `oci://` and a host, printable ASCII without spaces |
| `versions` | object | yes | The versions of its TUF roles that were trusted: `root`, `targets`, `snapshot` and `timestamp`, each an integer of at least 1 |
| `snapshot` | object | yes | Its snapshot: `name`, the UTC time it was published (`20261206T164012Z`), and `index`, `sha256:` and the digest of its index file, as in a lock |

### Signatures

What each package of the lock was signed with when the plan was checked. Applying the plan keeps exactly these signatures with each package it adds, and refuses one whose signatures, as they are read again, are any other set.

| Field | Type | Required | Meaning |
| --- | --- | --- | --- |
| `manifest` | *digest* | yes | The package's identity: `blake3:` and the digest of its manifest |
| `digests` | set of *digest* | yes | `blake3:` and the digest of each signature and sigstore bundle it carries, from 1 to 64, sorted |

There is an entry for every package of the lock and for no other. Entries are sorted by `manifest`, and digests are sorted, as text; for BLAKE3 digests that is the order of their bytes. The field is left out only when the lock has no packages.

## Example

A plan to install `nginx[doc] >= 1.2`, which updates nginx, adds openssl and removes exim4 (digests shortened, the lock and all but one entry of `signatures` left out):

```json
{"changes":[{"from":{"arch":"x86_64","manifest":"blake3:…","version":"4.98-1"},"name":"exim4"},{"from":{"arch":"x86_64","facets":["runtime"],"manifest":"blake3:…","version":"1.0-1"},"name":"nginx","to":{"arch":"x86_64","facets":["doc","runtime"],"manifest":"blake3:…","version":"1.2-1"}},{"name":"openssl","to":{"arch":"noarch","manifest":"blake3:…","version":"3.5.0-1"}}],"expires":1797000000,"from":{"digest":"blake3:…","generation":3,"lock":"blake3:…"},"lock":{…},"plan":1,"repository":{"snapshot":{"index":"sha256:…","name":"20261206T164012Z"},"url":"https://repo.example.org/yoxela/","versions":{"root":2,"snapshot":40,"targets":5,"timestamp":41}},"request":{"action":"install","requires":["nginx[doc] >= 1.2"]},"scope":"system","signatures":[{"digests":["blake3:…","blake3:…"],"manifest":"blake3:…"},…]}
```
