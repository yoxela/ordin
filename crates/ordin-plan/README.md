# ordin-plan

Plan data structures, lock diffs and plan digests. Layer 0 (pure core), licensed MIT OR Apache-2.0.

## The lock

`Lock` records what a resolution chose: every package by its manifest digest and facets, every requirement that had alternatives with the one taken and the policy rule that took it, the request and the policy. `Lock::to_canonical_bytes` checks every rule and writes canonical JSON (RFC 8785); `Lock::from_bytes` reads only bytes that are already canonical, and returns the lock with its identity, the BLAKE3 digest of those bytes. [`LOCK.md`](LOCK.md) is the reference for the format.

## Generations

`Generation` is a generation's record: its number, its lock's identity, its parent and its composed `/usr`. `Ref` is what a ref (`current`, `staged`, `committed`, `booted`) points at. Both are canonical JSON, read as strictly as the lock. [`GENERATION.md`](GENERATION.md) is the reference.

## Plans

`Plan` is what a change would do to a host: the request, its scope, the generation it starts from, the lock it would install, how each package changes (`diff` of two locks), the repository state it is bound to, and its expiry. It is canonical JSON too, identified by the BLAKE3 digest of its bytes, which is all `v1.apply` takes. [`PLAN.md`](PLAN.md) is the reference.

Nothing here does I/O, and no input makes it panic.
