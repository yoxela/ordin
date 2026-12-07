# ordin-tuf

The TUF metadata client and publisher. Layer 1 (infrastructure), licensed GPL-3.0-or-later.

It wraps `tough`: `init` signs a repository's first metadata with the offline `root` and `targets` keys and the online ones, `publish` signs a new snapshot's `index`, `snapshot` and `timestamp` metadata, `grants` signs a change of the repository's grants with the `targets` key and the online ones, and `load` and `load_for_grants` read a repository's metadata back through its chain. The roles, keys and expiry times are in `ordin-repo`'s `FORMAT.md`.
