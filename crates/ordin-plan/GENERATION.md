<!-- SPDX-License-Identifier: CC-BY-4.0 -->
<!-- SPDX-FileCopyrightText: 2026 The Ordin Authors -->

# Generation records and refs, format 1

A generation is a resolved system: its lock, its composed `/usr`, and later its `/etc` layer, boot entry and declared state. Its record says which, by digest, and is written once and never changed. A generation's identity is its number together with the BLAKE3 digest of its record's canonical bytes.

Whether a generation is current, staged, committed or booted isn't in its record. The refs say it: each is a small file naming one generation, replaced atomically when it moves. A rejection is recorded by the change records (milestone 5). So nothing about a generation is ever rewritten.

`ordin-plan` implements both formats, and `ordin-store` keeps them:

```text
generations/<n>/generation.json   the record of generation n
refs/current                      the generation running now
refs/staged                       the generation waiting to be switched to
refs/committed                    the generation last committed
refs/booted                       the generation the machine last booted
```

## Encoding rules

The lock's rules (`LOCK.md`) hold: canonical JSON (RFC 8785), the bytes already canonical, no duplicate keys, integers only, defaults left out, text in canonical form, and no field the reader doesn't know. A record or ref is at most 64 KiB. Nothing varies between runs: there is no timestamp, host name or user; when a generation was made belongs to the change records.

## The record

| Field | Type | Required | Meaning |
| --- | --- | --- | --- |
| `generation` | integer | yes | The format: `1` |
| `number` | integer | yes | The generation's number, from 1, one more than the last for each new one |
| `lock` | *digest* | yes | `blake3:` and the identity of its lock, which the store keeps as a metadata object |
| `parent` | object | no | The generation it was made from, left out for the first: `number` (lower than this generation's) and `digest` (the BLAKE3 identity of its record) |
| `usr` | object | no | The composed `/usr` (ORD-220): `image`, `sha256:` and the fs-verity digest of `usr.erofs`, which every mount pins |

Later milestones add fields: the `/etc` layer (ORD-221 and milestone 5), the boot entry (milestone 4) and the declared state (milestone 5). A reader that predates a field refuses a record that has it, rather than misreading it.

```json
{"generation":1,"lock":"blake3:…","number":42,"parent":{"digest":"blake3:…","number":41},"usr":{"image":"sha256:…"}}
```

## A ref

| Field | Type | Required | Meaning |
| --- | --- | --- | --- |
| `generation` | integer | yes | The generation's number |
| `digest` | *digest* | yes | `blake3:` and the identity of its record; a reader checks the record against it |

```json
{"digest":"blake3:…","generation":42}
```

A ref that points at no generation is absent. A ref is written to a temporary file in `refs/`, synced, and renamed over the old one; a record is written into `generations/.new/`, synced, and renamed to its number without replacing anything. A crash leaves the old state or the new one.
