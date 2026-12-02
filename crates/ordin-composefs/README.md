# ordin-composefs

Writing composefs images. Layer 0 (pure core: no I/O), licensed MIT OR Apache-2.0.

A composefs image is an erofs file system that holds only metadata. Each regular file larger than 64 bytes is an overlayfs redirect to an object named by its fs-verity digest, with that digest, so the kernel checks it as it is read; smaller ones are inline. `FileSystem` is the tree, checked as it is built, and `FileSystem::write` writes it as format version 1, byte for byte what C `mkcomposefs --min-version=1` writes. `tests/golden.rs` holds it to that on golden images made by `mkcomposefs` 1.0.8 (see `tests/data/README.md`).

The writer is derived from composefs-rs; see `NOTICE.md`.
