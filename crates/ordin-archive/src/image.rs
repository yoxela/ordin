// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! What a registry holds of a repository (ORD-321): image manifests on
//! their own, without an archive around them.
//!
//! An [`Image`] is a package, with the layers its `.ordin` file has; a
//! snapshot, whose layers are its index file and its shards; or one file
//! of the repository, its only layer. `ordin-repo`'s `FORMAT.md` says
//! which tag each has.
//!
//! A registry isn't trusted, and neither is an image read from one: it
//! only says where a blob may be, and whoever fetches the blob checks it.

use std::collections::BTreeMap;

use ordin_core::Digest;

use crate::blob::BlobId;
use crate::error::{Part, ReadError, ReadErrorKind};
use crate::oci::{
    EMPTY_CONFIG, LAYER_TYPES, Layer, annotations, artifact_type, image_manifest, media,
    read_image_manifest,
};
use crate::read::{MAX_IMAGE_MANIFEST_SIZE, sort_layers};

/// How many shards a snapshot has.
pub const SNAPSHOT_SHARDS: usize = 256;

/// What an image holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Artifact {
    Package,
    Snapshot,
    File,
}

impl Artifact {
    /// Every one.
    const ALL: [Self; 3] = [Self::Package, Self::Snapshot, Self::File];

    /// Its `artifactType`.
    fn media_type(self) -> &'static str {
        match self {
            Self::Package => media::PACKAGE,
            Self::Snapshot => media::SNAPSHOT,
            Self::File => media::REPOSITORY_FILE,
        }
    }

    /// The media types its layers may have.
    fn layer_types(self) -> &'static [&'static str] {
        match self {
            Self::Package => &LAYER_TYPES,
            Self::Snapshot => &[media::SNAPSHOT_INDEX, media::SNAPSHOT_SHARD],
            Self::File => &[media::REPOSITORY_JSON],
        }
    }
}

/// The image manifest of a package, a snapshot or one file of a
/// repository, as a registry holds it.
#[derive(Debug, PartialEq, Eq)]
pub struct Image {
    artifact: Artifact,
    layers: Vec<Layer>,
    /// The first layer.
    main: BlobId,
}

/// A layer with no annotations but its BLAKE3 digest.
fn plain(media_type: &'static str, id: BlobId) -> Layer {
    Layer {
        media_type,
        id,
        annotations: BTreeMap::new(),
    }
}

/// The layer that holds a package's `part`, if one does.
fn part_layer(part: Part, id: BlobId) -> Option<Layer> {
    let facet = |facet: ordin_core::Facet| vec![(annotations::FACET, facet.to_string())];
    let (media_type, notes) = match part {
        Part::Manifest => (media::MANIFEST, Vec::new()),
        Part::Signature(key) => (media::SIGNATURE, vec![(annotations::KEY, key)]),
        Part::Bundle { identity, issuer } => (
            media::BUNDLE,
            vec![
                (annotations::IDENTITY, identity),
                (annotations::ISSUER, issuer),
            ],
        ),
        Part::License(id) => (media::LICENSE, vec![(annotations::LICENSE, id)]),
        Part::Tree(f) => (media::TREE, facet(f)),
        Part::ChunkIndex => (media::CHUNK_INDEX, Vec::new()),
        Part::PackTable(f) => (media::PACK_TABLE, facet(f)),
        Part::ChunkPack(f) => (media::CHUNK_PACK, facet(f)),
        _ => return None,
    };
    Some(Layer {
        media_type,
        id,
        annotations: notes.into_iter().map(|(k, v)| (k.to_owned(), v)).collect(),
    })
}

fn error(kind: ReadErrorKind) -> ReadError {
    ReadError::new(Part::ImageManifest, kind)
}

impl Image {
    /// The image of a package made of `parts`, in the order a `.ordin`
    /// file has them: see `FORMAT.md`.
    ///
    /// # Errors
    ///
    /// A part isn't a layer, or is out of order; the manifest or the chunk
    /// index is missing; or a facet lacks its tree, pack table or chunk
    /// pack.
    pub fn package(parts: Vec<(Part, BlobId)>) -> Result<Self, ReadError> {
        let layers = parts
            .into_iter()
            .map(|(part, id)| {
                part_layer(part.clone(), id)
                    .ok_or_else(|| error(ReadErrorKind::Malformed(format!("{part} isn't a layer"))))
            })
            .collect::<Result<Vec<_>, _>>()?;
        Self::checked(Artifact::Package, layers)
    }

    /// The image of a snapshot: its index file and its shards, in order of
    /// number.
    ///
    /// # Errors
    ///
    /// There aren't [`SNAPSHOT_SHARDS`] shards.
    pub fn snapshot(index: BlobId, shards: Vec<BlobId>) -> Result<Self, ReadError> {
        let layers = std::iter::once(plain(media::SNAPSHOT_INDEX, index))
            .chain(
                shards
                    .into_iter()
                    .map(|id| plain(media::SNAPSHOT_SHARD, id)),
            )
            .collect();
        Self::checked(Artifact::Snapshot, layers)
    }

    /// The image of one file of a repository.
    #[must_use]
    pub fn file(id: BlobId) -> Self {
        Self {
            artifact: Artifact::File,
            layers: vec![plain(media::REPOSITORY_JSON, id)],
            main: id,
        }
    }

    /// Checks that `layers` are what an image of `artifact` has.
    fn checked(artifact: Artifact, layers: Vec<Layer>) -> Result<Self, ReadError> {
        let malformed = |why: String| error(ReadErrorKind::Malformed(why));
        let main = layers
            .first()
            .ok_or_else(|| malformed("it has no layers".to_owned()))?
            .id;
        if artifact == Artifact::Package {
            let sorted = sort_layers(&layers)?;
            if sorted.chunk_index.is_none() {
                return Err(error(ReadErrorKind::MissingLayer("chunk index")));
            }
            if !(sorted.trees.keys().eq(sorted.tables.keys())
                && sorted.trees.keys().eq(sorted.packs.keys()))
            {
                return Err(malformed(
                    "its trees, pack tables and chunk packs aren't for the same facets".to_owned(),
                ));
            }
        } else {
            let wanted: &[(&str, usize)] = match artifact {
                Artifact::Snapshot => &[
                    (media::SNAPSHOT_INDEX, 1),
                    (media::SNAPSHOT_SHARD, SNAPSHOT_SHARDS),
                ],
                _ => &[(media::REPOSITORY_JSON, 1)],
            };
            let wanted = wanted
                .iter()
                .flat_map(|(media_type, n)| std::iter::repeat_n(*media_type, *n));
            if !layers.iter().map(|l| l.media_type).eq(wanted) {
                return Err(malformed(format!(
                    "its {} layers aren't the ones of {}",
                    layers.len(),
                    artifact.media_type()
                )));
            }
            if layers.iter().any(|l| !l.annotations.is_empty()) {
                return Err(malformed(
                    "a layer has an annotation other than com.ordinpm.blake3".to_owned(),
                ));
            }
        }
        Ok(Self {
            artifact,
            layers,
            main,
        })
    }

    /// Reads an image manifest, which must be exactly what
    /// [`Image::to_bytes`] gives.
    ///
    /// # Errors
    ///
    /// It is over [`MAX_IMAGE_MANIFEST_SIZE`] bytes, isn't of an artifact
    /// Ordin writes, isn't written as Ordin writes it, or its layers aren't
    /// the ones its artifact has.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ReadError> {
        let size = bytes.len() as u64;
        if size > MAX_IMAGE_MANIFEST_SIZE {
            return Err(error(ReadErrorKind::TooLarge {
                size,
                max: MAX_IMAGE_MANIFEST_SIZE,
            }));
        }
        let named = artifact_type(bytes).map_err(error)?;
        let artifact = Artifact::ALL
            .into_iter()
            .find(|a| a.media_type() == named)
            .ok_or_else(|| {
                error(ReadErrorKind::Malformed(format!(
                    "it is an artifact of type {named:?}, which a repository doesn't have"
                )))
            })?;
        let (config, layers) =
            read_image_manifest(bytes, artifact.media_type(), artifact.layer_types())
                .map_err(error)?;
        if config != BlobId::of(EMPTY_CONFIG) {
            return Err(ReadError::new(Part::Config, ReadErrorKind::NotFixed));
        }
        Self::checked(artifact, layers)
    }

    /// The image manifest, in canonical JSON.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        image_manifest(
            self.artifact.media_type(),
            &BlobId::of(EMPTY_CONFIG),
            &self.layers,
        )
    }

    /// What it is about: a package's manifest, a snapshot's index file, or
    /// the file it holds.
    #[must_use]
    pub fn main(&self) -> &BlobId {
        &self.main
    }

    /// Every layer's blob, in order.
    pub fn blobs(&self) -> impl Iterator<Item = &BlobId> {
        self.layers.iter().map(|l| &l.id)
    }

    /// The blob whose BLAKE3 digest is `digest`, if a layer says so. A
    /// chunk isn't a blob: it is in a pack.
    #[must_use]
    pub fn find(&self, digest: &Digest) -> Option<&BlobId> {
        self.blobs().find(|id| id.blake3 == *digest)
    }

    /// Each facet's pack table and chunk pack. Only a package has any.
    #[must_use]
    pub fn packs(&self) -> Vec<(BlobId, BlobId)> {
        // They come in order of facet, and there is one of each for each.
        let of = |media_type: &'static str| {
            self.layers
                .iter()
                .filter(move |l| l.media_type == media_type)
                .map(|l| l.id)
        };
        of(media::PACK_TABLE).zip(of(media::CHUNK_PACK)).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(text: &str) -> BlobId {
        BlobId::of(text.as_bytes())
    }

    fn parts() -> Vec<(Part, BlobId)> {
        let facet = |name: &str| name.parse::<ordin_core::Facet>().unwrap();
        vec![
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
        ]
    }

    fn shards() -> Vec<BlobId> {
        (0..SNAPSHOT_SHARDS)
            .map(|n| id(&format!("shard {n}")))
            .collect()
    }

    fn why(result: Result<Image, ReadError>) -> String {
        result.unwrap_err().to_string()
    }

    #[test]
    fn each_kind_reads_back_as_written() {
        let package = Image::package(parts()).unwrap();
        let snapshot = Image::snapshot(id("index file"), shards()).unwrap();
        let file = Image::file(id("timestamp"));
        for (image, main, layers) in [
            (&package, "manifest", 11),
            (&snapshot, "index file", 257),
            (&file, "timestamp", 1),
        ] {
            assert_eq!(Image::from_bytes(&image.to_bytes()).unwrap(), *image);
            assert_eq!(*image.main(), id(main));
            assert_eq!(image.blobs().count(), layers);
        }
        assert_eq!(
            package.packs(),
            [
                (id("doc table"), id("doc pack")),
                (id("runtime table"), id("runtime pack"))
            ]
        );
        assert!(snapshot.packs().is_empty());
        assert_eq!(snapshot.find(&id("shard 7").blake3), Some(&id("shard 7")));
        assert_eq!(snapshot.find(&id("shard 256").blake3), None);
    }

    #[test]
    fn a_package_needs_its_parts_in_order() {
        let without = |n: usize| {
            let mut parts = parts();
            parts.remove(n);
            Image::package(parts)
        };
        assert!(why(Image::package(Vec::new())).contains("it has no layers"));
        assert!(why(without(0)).contains("layer 0"), "no manifest");
        assert!(why(without(6)).contains("chunk index"));
        for n in [4, 7, 10] {
            assert!(
                why(without(n)).contains("aren't for the same facets"),
                "{n}"
            );
        }
        let mut swapped = parts();
        swapped.swap(4, 5);
        assert!(Image::package(swapped).is_err());
        let mut other = parts();
        other.push((Part::Archive, id("x")));
        assert!(why(Image::package(other)).contains("isn't a layer"));
    }

    #[test]
    fn a_snapshot_has_an_index_file_and_every_shard() {
        let mut few = shards();
        few.pop();
        assert!(why(Image::snapshot(id("i"), few)).contains("its 256 layers"));
        let mut many = shards();
        many.push(id("one more"));
        assert!(why(Image::snapshot(id("i"), many)).contains("its 258 layers"));
    }

    #[test]
    fn only_an_image_ordin_writes_is_read() {
        let file = String::from_utf8(Image::file(id("timestamp")).to_bytes()).unwrap();
        let read = |text: &str| why(Image::from_bytes(text.as_bytes()));
        assert!(read("[]").contains("it isn't an object"));
        assert!(read("{}").contains("it has no artifactType"));
        assert!(read(&file.replace(media::REPOSITORY_FILE, "a/b")).contains("\"a/b\""));
        // Another kind's name on this kind's layers.
        assert!(read(&file.replace(media::REPOSITORY_FILE, media::PACKAGE)).contains("layer"));
        // A space changes nothing but the bytes.
        assert!(Image::from_bytes(file.replacen(':', ": ", 1).as_bytes()).is_err());
        // Another config, which says it is something to run.
        let config = BlobId::of(EMPTY_CONFIG);
        let other = file
            .replace(&config.sha256.to_string(), &id("x").sha256.to_string())
            .replace(&config.blake3.to_string(), &id("x").blake3.to_string());
        assert!(Image::from_bytes(other.as_bytes()).is_err());
        // A note nobody reads.
        let noted = Image {
            artifact: Artifact::File,
            main: id("t"),
            layers: vec![Layer {
                media_type: media::REPOSITORY_JSON,
                id: id("t"),
                annotations: BTreeMap::from([("a".to_owned(), "b".to_owned())]),
            }],
        };
        assert!(why(Image::from_bytes(&noted.to_bytes())).contains("annotation"));
        // Two files.
        let two = Image {
            layers: vec![
                plain(media::REPOSITORY_JSON, id("t")),
                plain(media::REPOSITORY_JSON, id("u")),
            ],
            ..noted
        };
        assert!(why(Image::from_bytes(&two.to_bytes())).contains("its 2 layers"));
    }

    #[test]
    fn an_image_may_be_as_large_as_its_limit_and_no_larger() {
        let max = usize::try_from(MAX_IMAGE_MANIFEST_SIZE).unwrap();
        let too_large = |len| {
            let e = Image::from_bytes(&vec![b' '; len]).unwrap_err();
            matches!(e.kind(), ReadErrorKind::TooLarge { .. })
        };
        assert!(!too_large(max));
        assert!(too_large(max + 1));
    }
}
