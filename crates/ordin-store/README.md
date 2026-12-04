# ordin-store

The on-disk object store: writing objects, generations and refs, and garbage collection. Layer 1 (infrastructure), licensed GPL-3.0-or-later. It never reads `.ordin` files, so `ordind` can link it.

- **Objects** (ORD-200): file content by its fs-verity SHA-256 in composefs's layout, and manifests, trees, license texts and locks by BLAKE3, each checked as it is written and never trusted because it is there. Each is read back checked against its digests: `read_file` for a small file, `copy_file` streaming one of any size into a writer (ORD-221).
- **Generations and refs** (ORD-222): `generations/<n>/generation.json`, never changed, with the generation's composed `/usr` beside it as `usr.erofs` (ORD-220), written like a file object and recorded by its fs-verity digest, and `refs/current`, `staged`, `committed` and `booted`, replaced atomically. The store's `lock` is taken shared to add objects and exclusive to number generations, move refs and collect garbage.
- **Garbage collection** (ORD-201): `Store::collect` keeps every generation a ref names and the newest few, marks everything they refer to, and removes the rest: generations first, then metadata, then file objects. If a kept generation can't be read, nothing is removed; if collection stops part way, every kept generation is still whole and the next collection finishes.

- **Checking** (ORD-202): `Store::verify` walks from every generation to every object it refers to, checks each against its name, and reports what is missing, corrupt or orphaned, with the generations each affects, each generation's image included. It changes nothing.

No `unsafe`: fs-verity comes through `composefs-ioctls`.
