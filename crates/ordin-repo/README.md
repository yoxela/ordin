# ordin-repo

Repository layout, publishing, index shards and retention. Layer 2 (engine), licensed GPL-3.0-or-later.

The repository format is [`FORMAT.md`](FORMAT.md). `init` makes a repository, `publish` adds a snapshot to one, and `set_grants` changes who may publish what to it (`grants`), through an `Output`: `LocalDir`, a local directory, for now. The `ordin` CLI runs them as `ordin repo init`, `ordin repo publish` and `ordin repo grants`.
