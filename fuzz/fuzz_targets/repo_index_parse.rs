// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! A repository's index file and shards (ORD-300), as a client reads them
//! from a server. The first byte picks what the rest is read as: an index
//! file, a shard's JSON (the second byte its number), or a compressed
//! shard. Bytes either are refused, or are read and write back exactly.
//! What each entry of a shard says of its package is then read as
//! resolving reads it (ORD-323), from either of its maps (ORD-324).

#![no_main]

use libfuzzer_sys::fuzz_target;
use ordin_core::Digest;
use ordin_manifest::Listing;
use ordin_repo::index::{IndexFile, Shard, ShardRef};

/// The largest shard decompressed here: big enough for every rule, small
/// enough to keep each run fast.
const MAX_SIZE: u64 = 1 << 20;

/// Reads the listing of each of `shard`'s packages, as providing and as
/// supplementing.
fn listings(shard: &Shard) {
    for entry in shard.keys.values().chain(shard.supplements.values()).flatten() {
        if let Ok(listing) = Listing::from_fields(&entry.fields) {
            assert_eq!(listing.name.as_str(), entry.identity().name);
            assert_eq!(listing.version, entry.identity().version);
        }
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&kind, rest)) = data.split_first() else {
        return;
    };
    match kind % 3 {
        0 => {
            if let Ok(index) = IndexFile::from_bytes(rest) {
                assert_eq!(index.to_bytes(), rest, "an index file read writes back");
            }
        }
        1 => {
            let Some((&number, json)) = rest.split_first() else {
                return;
            };
            if let Ok(shard) = Shard::from_json(json, number) {
                assert_eq!(shard.number, number);
                assert_eq!(shard.to_json(), json, "a shard read writes back");
                listings(&shard);
            }
        }
        _ => {
            let Some((&number, bytes)) = rest.split_first() else {
                return;
            };
            let size = zstd::zstd_safe::get_frame_content_size(bytes)
                .ok()
                .flatten()
                .filter(|s| (1..=MAX_SIZE).contains(s));
            let Some(size) = size else {
                return;
            };
            let record = ShardRef {
                digest: Digest::blake3(bytes),
                length: bytes.len() as u64,
                size,
            };
            if let Ok(shard) = Shard::from_compressed(bytes, &record, number) {
                assert_eq!(shard.to_json().len() as u64, size);
                listings(&shard);
            }
        }
    }
});
