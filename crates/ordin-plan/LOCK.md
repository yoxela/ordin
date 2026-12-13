<!-- SPDX-License-Identifier: CC-BY-4.0 -->
<!-- SPDX-FileCopyrightText: 2026 The Ordin Authors -->

# The Ordin lock, format 1

A lock records what a resolution chose: every package, by the identity of its manifest, with the facets installed; every requirement that more than one package could have satisfied, with the one taken and the policy rule that took it; every recommend and supplement that installed something or was skipped; what was asked for, under which policy; and the repository snapshot the packages were chosen from, if they came from one. The same packages, request and policy always give the same lock, so a generation can be rebuilt exactly from it. A lock's identity is the BLAKE3 digest of its canonical bytes.

This document is the reference for every field. `ordin-plan` implements it, and a lock that doesn't follow it is refused. `ordin-solve` writes locks.

## Encoding rules

The manifest's rules (`ordin-manifest`'s `SCHEMA.md`) hold here too:

1. **Canonical JSON (RFC 8785).** A lock's bytes must already be canonical, byte for byte.
2. **No duplicate keys.**
3. **Integers only**, within ±(2⁵³−1).
4. **Defaults are left out.** An empty array or object is refused; leave the field out.
5. **Sets are sorted** in ascending byte order of their canonical text, without duplicates.
6. **Text is checked.** Names, atoms, versions, facets, digests and expressions must be in their canonical form; an expression must be the text `ordin-depexpr` prints for it.
7. **Size.** A lock is at most 16 MiB.
8. **Nothing varies between runs.** There is no timestamp, host name or user.

## Versions and evolution

`"lock": 1` is the format's major version. A reader refuses any other value, and any field it doesn't know. Later milestones add fields (the digest of the effective settings in milestone 5; `snapshot` came with milestone 3); a reader that predates a field refuses a lock that has it rather than misreading it. There is no `ignorable` list: a lock is written and read by Ordin itself, and every field changes what the generation is.

## Fields

| Field | Type | Required | Meaning |
| --- | --- | --- | --- |
| `lock` | integer | yes | The format: `1` |
| `arch` | string | yes | The machine resolved for: `x86_64` or `aarch64` |
| `request` | set of *expr* | no | What was asked for |
| `snapshot` | object | no | The repository snapshot the packages were chosen from; left out for a directory of packages. See Snapshot |
| `policy` | object | no | The preference policy beyond the default; see Policy |
| `packages` | array of objects | no | Every package, sorted by name, one per name; see Packages |
| `choices` | array of objects | no | Every requirement with alternatives; see Choices |
| `soft` | array of objects | no | Every recommend and supplement that installed something or was skipped; see Soft |

### Packages

| Field | Type | Required | Meaning |
| --- | --- | --- | --- |
| `name` | *name* | yes | The package |
| `version` | *version* | yes | Its version, in canonical form |
| `arch` | string | yes | The lock's `arch`, or `noarch` |
| `manifest` | *digest* | yes | Its identity: `blake3:` and the digest of its manifest |
| `facets` | set of *facets* | no | The facets installed: the package's default facets and every facet a requirement named |

### Choices

A choice is recorded for every requirement that more than one package could have satisfied: an `or` group, or an atom several packages provide (`cap:mta`). Choices are sorted by `by`, with the request's (no `by`) first, then by the text of `requires`, one per requirement.

| Field | Type | Required | Meaning |
| --- | --- | --- | --- |
| `by` | *name* | no | The package the requirement came from, one of `packages`; left out for the request |
| `requires` | *expr* | yes | The `or` group or the atom |
| `chose` | string | yes | What satisfied it: a package from `packages`, or, for a branch of an `or` group that is more than one requirement, that branch's canonical text (`bb and cc`, `not dd`) |
| `reason` | string | yes | The rule that decided it; see Reasons |

### Reasons

The preference policy ranks the alternatives of a choice by these rules, in this order. `reason` names the rule that decided it.

| Reason | Meaning |
| --- | --- |
| `only` | Only one alternative could be installed at all |
| `prefer` | The policy's `prefer` names it for this atom |
| `installed` | It was already installed |
| `level` | The level names it |
| `priority` | Its repository has the higher priority |
| `present` | Something else needed it anyway, so it adds no package (the spec's "fewest new packages") |
| `order` | It is written first in its `or` group: packagers put the alternative they intend first |
| `lexical` | It sorts first, by name: providers of one atom, which have no written order |
| `fallback` | Every alternative ranked before it couldn't be installed with the rest |

### Soft

Recommends and supplements are resolved after the hard requirements, and never change what those chose: a recommend, or a package that supplements what is installed, is installed only if every package already chosen stays, the same one, with at least its facets. Each one tried is recorded here; one that what is installed already meets is not. A recommend taken is a requirement its package wrote, so an `or` in it is recorded under Choices with that package as `by`; one skipped at first and then met by what another installed is `installed` too, but adds no choice. Entries are sorted by `by`, then `kind` (`recommends` first), then the text of `requires`, one each.

| Field | Type | Required | Meaning |
| --- | --- | --- | --- |
| `by` | *name* | yes | The package that wrote it: the recommending package, which is one of `packages`; or the supplementing package, which is one of `packages` exactly when `result` is `installed` |
| `kind` | string | yes | `recommends` or `supplements` |
| `requires` | *expr* | yes | The expression as written: what is recommended, or what the package supplements |
| `result` | string | yes | `installed`: it was installed, with what it needs, or what was installed for another one meets it. `missing`: nothing that meets it can be installed at all, even on its own. `conflicts`: it can't be installed without breaking or changing what the hard requirements chose |

### Snapshot

The snapshot a resolution read from a repository (ORD-323): `ordin-repo`'s `FORMAT.md` says what a snapshot and its index file are. The index file lists every package of the snapshot, so its digest fixes what the packages were chosen from. The repository's metadata versions aren't recorded: they say how the snapshot was found to be current, not what it holds, and a later timestamp or a mirror's copy names the same snapshot.

| Field | Type | Required | Meaning |
| --- | --- | --- | --- |
| `name` | string | yes | The snapshot's name: the UTC time it was published, eight digits, `T`, six digits and `Z` (`20261206T164012Z`) |
| `index` | *digest* | yes | `sha256:` and the SHA-256 digest of the snapshot's index file, as TUF lists it |

### Policy

| Field | Type | Required | Meaning |
| --- | --- | --- | --- |
| `prefer` | object | yes | From an *atom* to the *name* of the package to try first when a requirement on that atom has several providers: `{"cap:mta": "postfix"}` |

## Example

Shown spaced for reading; the lock itself has no whitespace.

```json
{
  "arch": "x86_64",
  "choices": [
    {"chose": "openssh-server", "reason": "lexical", "requires": "cap:ssh-server"},
    {"by": "nginx", "chose": "postfix", "reason": "prefer", "requires": "cap:mta or exim4"}
  ],
  "lock": 1,
  "packages": [
    {"arch": "x86_64", "facets": ["doc", "runtime"], "manifest": "blake3:…", "name": "nginx", "version": "1.26.3-3"},
    {"arch": "x86_64", "manifest": "blake3:…", "name": "openssh-server", "version": "1:10.0p1-7"},
    {"arch": "x86_64", "manifest": "blake3:…", "name": "postfix", "version": "3.10.4-1"}
  ],
  "policy": {"prefer": {"cap:mta": "postfix"}},
  "request": ["cap:ssh-server", "nginx[doc] >= 1.26"],
  "snapshot": {"index": "sha256:…", "name": "20261206T164012Z"},
  "soft": [
    {"by": "nginx", "kind": "recommends", "requires": "geoip-database", "result": "missing"},
    {"by": "nginx-lang-fr", "kind": "supplements", "requires": "nginx", "result": "conflicts"}
  ]
}
```
