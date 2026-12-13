// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! Reading an image manifest from a registry (ORD-321). Any input is
//! refused or is exactly what Ordin writes for the image it gives.
//!
//! An input whose first byte is even is read as a whole image manifest.
//! Otherwise its second byte picks a valid one, and the rest is a list of
//! changes to it: two bytes of offset, one of how many bytes are taken
//! out there, one of how many are put in, and those.

#![no_main]

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use ordin_archive::{BlobId, Image, Part};
use ordin_core::Facet;

fn images() -> &'static [Vec<u8>; 3] {
    static IMAGES: OnceLock<[Vec<u8>; 3]> = OnceLock::new();
    IMAGES.get_or_init(|| {
        let id = |text: &str| BlobId::of(text.as_bytes());
        let facet = |name: &str| name.parse::<Facet>().unwrap();
        let package = Image::package(vec![
            (Part::Manifest, id("manifest")),
            (
                Part::Signature(format!("ed25519:{}", "ab".repeat(32))),
                id("signature"),
            ),
            (
                Part::Bundle {
                    identity: "someone".to_owned(),
                    issuer: "https://issuer.example".to_owned(),
                },
                id("bundle"),
            ),
            (Part::License("MIT".to_owned()), id("text")),
            (Part::Tree(facet("doc")), id("doc tree")),
            (Part::Tree(facet("runtime")), id("runtime tree")),
            (Part::ChunkIndex, id("index")),
            (Part::PackTable(facet("doc")), id("doc table")),
            (Part::PackTable(facet("runtime")), id("runtime table")),
            (Part::ChunkPack(facet("doc")), id("doc pack")),
            (Part::ChunkPack(facet("runtime")), id("runtime pack")),
        ]);
        let shards = (0..ordin_archive::SNAPSHOT_SHARDS).map(|n| id(&format!("shard {n}")));
        let snapshot = Image::snapshot(id("index"), shards.collect());
        [
            package.unwrap().to_bytes(),
            snapshot.unwrap().to_bytes(),
            Image::file(id("file")).to_bytes(),
        ]
    })
}

/// The valid image manifest `which`, with `changes` made to it.
fn changed(which: u8, mut changes: &[u8]) -> Vec<u8> {
    let images = images();
    let mut bytes = images[usize::from(which) % images.len()].clone();
    while let [a, b, out, put, rest @ ..] = changes {
        let at = usize::from(u16::from_le_bytes([*a, *b])) % (bytes.len() + 1);
        let end = bytes.len().min(at + usize::from(*out));
        let (new, rest) = rest.split_at(rest.len().min(usize::from(*put)));
        bytes.splice(at..end, new.iter().copied());
        changes = rest;
    }
    bytes
}

fuzz_target!(|data: &[u8]| {
    let bytes = match data {
        [first, which, changes @ ..] if first % 2 == 1 => changed(*which, changes),
        [_, rest @ ..] => rest.to_vec(),
        [] => return,
    };
    if let Ok(image) = Image::from_bytes(&bytes) {
        assert_eq!(image.to_bytes(), bytes);
        assert_eq!(image.find(&image.main().blake3), Some(image.main()));
        assert!(image.packs().len() * 2 < image.blobs().count());
    }
});
