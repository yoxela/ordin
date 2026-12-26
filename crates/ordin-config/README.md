# ordin-config

Ordin's own configuration, which a host's administrator writes in `/etc/ordin/`. Layer 0 (pure core), licensed MIT OR Apache-2.0.

So far it reads `/etc/ordin/repository.toml` (ORD-430): `Repositories::parse(text)` returns the repository a host takes its packages from, the root it pins, its mirrors, the files that hold what it is read with, and an optional repository of updates. It refuses any key the file doesn't have and any value that breaks its rules, naming the line and column of the first problem. `REPOSITORY.md` is the reference for the file.

It does no I/O, and uses only the `toml` crate's spanned document parser, without serde. `ordind` reads the file, after checking that only root can change it, and opens each credential file itself.
