# ordin-plan

Plan data structures, lock diffs and plan digests. Layer 0 (pure core), licensed MIT OR Apache-2.0.

## The lock

`Lock` records what a resolution chose: every package by its manifest digest and facets, every requirement that had alternatives with the one taken and the policy rule that took it, the request and the policy. `Lock::to_canonical_bytes` checks every rule and writes canonical JSON (RFC 8785); `Lock::from_bytes` reads only bytes that are already canonical, and returns the lock with its identity, the BLAKE3 digest of those bytes. [`LOCK.md`](LOCK.md) is the reference for the format.

Nothing here does I/O, and no input makes it panic.
