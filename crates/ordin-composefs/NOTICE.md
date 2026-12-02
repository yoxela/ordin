<!-- SPDX-License-Identifier: CC-BY-4.0 -->
<!-- SPDX-FileCopyrightText: 2026 The Ordin Authors -->

# Notice

The image writer in this crate (`src/writer.rs` and `src/format.rs`) is derived from composefs-rs, <https://github.com/composefs/composefs-rs>, at commit `424c820`: its `crates/composefs/src/erofs/writer.rs` and `erofs/format.rs`, by the composefs-rs contributors. composefs-rs is licensed under the MIT License or the Apache License 2.0, at the user's option, as this crate is; their texts are `LICENSES/MIT.txt` and `LICENSES/Apache-2.0.txt` at the root of this repository.

The port keeps composefs format version 1 only, and leaves out device nodes, FIFOs, sockets, sparse files, user whiteouts and modification times, which Ordin's trees don't have. Its XXH32 is written from the published algorithm.
