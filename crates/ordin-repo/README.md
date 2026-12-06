# ordin-repo

Repository layout, publishing, index shards and retention. Layer 2 (engine), licensed GPL-3.0-or-later.

The repository format is [`FORMAT.md`](FORMAT.md). `init` makes a repository and `publish` adds a snapshot to one, through an `Output`: `LocalDir`, a local directory, for now. The `ordin` CLI runs both as `ordin repo init` and `ordin repo publish`.
