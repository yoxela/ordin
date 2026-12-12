# ordin-repo

Repository layout, publishing, index shards and retention. Layer 2 (engine), licensed GPL-3.0-or-later.

The repository format is [`FORMAT.md`](FORMAT.md). `init` makes a repository, `publish` adds a snapshot to one, `set_grants` changes who may publish what to it (`grants`), `draft_root`, `draft_targets` and `apply` change its offline roles' metadata from drafts signed offline one key at a time, `collect` removes what no kept snapshot reaches (`gc`: retention by a window, a grace period for unreferenced files), and `verify` checks it as a host would. All but `verify` write through an `Output`: `LocalDir`, a local directory, for now. `verify_remote` checks a repository that mirrors serve over HTTPS, with `ordin-fetch`. The `ordin` CLI runs them as `ordin repo init`, `publish`, `grants`, `root`, `targets`, `sign`, `apply`, `gc` and `verify`.
