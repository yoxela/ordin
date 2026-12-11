# ordin-tuf

The TUF metadata client and publisher. Layer 1 (infrastructure), licensed GPL-3.0-or-later.

It wraps `tough`: `init` signs a repository's first metadata with the offline `root` and `targets` keys and the online ones, `publish` signs a new snapshot's `index`, `snapshot` and `timestamp` metadata, `grants` signs a change of the repository's grants with the `targets` keys and the online ones, `draft_root`, `draft_targets` and `apply` make the offline roles' next versions as drafts, signed one key at a time with `Draft::sign`, and apply them, `load` and `load_for_grants` read a repository's metadata back through its chain, and `refresh` reads it as a host does, from a pinned root. The roles, keys and expiry times are in `ordin-repo`'s `FORMAT.md`.
