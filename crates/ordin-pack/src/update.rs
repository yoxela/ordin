// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! Update packages (ORD-340): what changed since a base, facet by facet.
//!
//! An update's facet trees carry only the entries that are new or changed
//! since its base, with the directories above them and the files their
//! hard links share; what the base has and the update doesn't is listed
//! in its manifest's `updates.removes`. `ordin-manifest`'s `SCHEMA.md`
//! says what an update package is.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::BufReader;
use std::path::{Path, PathBuf};

use ordin_archive::Reader;
use ordin_core::{Facet, FilePath};
use ordin_manifest::{Kind as PackageKind, Manifest};
use ordin_tree::{Kind, Tree};

use crate::pack::PackError;

/// The base an update package is made on.
#[derive(Clone, Debug)]
pub struct UpdateOf {
    /// The base's `.ordin` file, for messages.
    pub file: PathBuf,
    /// The base's manifest.
    pub base: Manifest,
    /// The base's facet trees.
    pub trees: BTreeMap<Facet, Tree>,
    /// The update level, 1 or more.
    pub level: u32,
}

impl UpdateOf {
    /// Reads the base package `file`, and checks that update `level` can
    /// be made on it.
    ///
    /// # Errors
    ///
    /// The file can't be read or isn't a package; it isn't a `base` or
    /// `system-base` package; or `level` is 0.
    pub fn read(file: &Path, level: u32) -> Result<Self, PackError> {
        let refused = |why: String| PackError::Base {
            file: file.to_path_buf(),
            why,
        };
        if level == 0 {
            return Err(refused(
                "an update's level is 1 or more, so --update-level 0 is refused".to_owned(),
            ));
        }
        let input = File::open(file).map_err(|e| refused(e.to_string()))?;
        let mut reader = Reader::open(BufReader::new(input)).map_err(|e| refused(e.to_string()))?;
        let base = reader.manifest().clone();
        if base.kind == PackageKind::Update {
            return Err(refused(format!(
                "{} {} is an update; an update is made on its base, which has no update level",
                base.name, base.version
            )));
        }
        let facets: Vec<Facet> = reader.facets().cloned().collect();
        let mut trees = BTreeMap::new();
        for facet in facets {
            let tree = reader.tree(&facet).map_err(|e| refused(e.to_string()))?;
            trees.insert(facet, tree);
        }
        Ok(Self {
            file: file.to_path_buf(),
            base,
            trees,
            level,
        })
    }
}

/// What an update carries of one facet.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Kept {
    /// The entries kept.
    pub tree: Tree,
    /// The bytes of file content in them.
    pub size: u64,
}

/// How an update differs from its base.
#[derive(Debug)]
pub(crate) struct Delta {
    /// For each facet with anything new or changed, the entries kept.
    pub kept: BTreeMap<Facet, Kept>,
    /// For each facet, the base's paths that the update removes.
    pub removes: BTreeMap<Facet, Vec<FilePath>>,
}

/// What an update carries, from the facet trees `new` of the whole
/// package and its base's `base`.
pub(crate) fn delta(
    base: &BTreeMap<Facet, Tree>,
    new: &BTreeMap<Facet, Tree>,
) -> Result<Delta, PackError> {
    let mut kept = BTreeMap::new();
    let mut removes = BTreeMap::new();
    for (facet, tree) in new {
        let before = base.get(facet);
        let carried = changed(before, tree).map_err(|source| PackError::Tree {
            facet: facet.clone(),
            source: Box::new(source),
        })?;
        if !carried.entries().is_empty() {
            let size = carried
                .entries()
                .iter()
                .filter_map(|e| match &e.kind {
                    Kind::File(f) => Some(f.size),
                    _ => None,
                })
                .fold(0, u64::saturating_add);
            kept.insert(
                facet.clone(),
                Kept {
                    tree: carried,
                    size,
                },
            );
        }
        let gone = before.map_or(Ok(Vec::new()), |b| removed(b, Some(tree)))?;
        if !gone.is_empty() {
            removes.insert(facet.clone(), gone);
        }
    }
    for (facet, tree) in base.iter().filter(|(f, _)| !new.contains_key(*f)) {
        let gone = removed(tree, None)?;
        if !gone.is_empty() {
            removes.insert(facet.clone(), gone);
        }
    }
    Ok(Delta { kept, removes })
}

/// The entries of `new` that `base` doesn't have as they are, with what
/// they need: the directories above them, the file a hard link among them
/// shares, and every hard link to a file among them.
fn changed(base: Option<&Tree>, new: &Tree) -> Result<Tree, ordin_tree::Error> {
    let mut keep: BTreeSet<&str> = new
        .entries()
        .iter()
        .filter(|e| base.and_then(|b| b.get(e.path.as_str())) != Some(e))
        .map(|e| e.path.as_str())
        .collect();
    // A hard link and the file it shares go together, either way.
    let links: Vec<(&str, &str)> = new
        .entries()
        .iter()
        .filter_map(|e| match &e.kind {
            Kind::HardLink(target) => Some((e.path.as_str(), target.as_str())),
            _ => None,
        })
        .collect();
    let linked: Vec<&str> = links
        .iter()
        .filter(|(link, target)| keep.contains(link) || keep.contains(target))
        .flat_map(|(link, target)| [*link, *target])
        .collect();
    keep.extend(linked);
    // Every directory above what is kept.
    let above: Vec<&str> = keep
        .iter()
        // A path is absolute: each `/` after the first ends a directory
        // above it.
        .flat_map(|path| {
            path.strip_prefix('/')
                .into_iter()
                .flat_map(|rest| rest.match_indices('/').map(|(i, _)| &path[..=i]))
        })
        .collect();
    keep.extend(above);
    let entries = new
        .entries()
        .iter()
        .filter(|e| keep.contains(e.path.as_str()))
        .cloned()
        .collect();
    Tree::new(entries)
}

/// The paths of `base` that `new` doesn't have, in order; all of them
/// with no `new`.
fn removed(base: &Tree, new: Option<&Tree>) -> Result<Vec<FilePath>, PackError> {
    base.entries()
        .iter()
        .filter(|e| new.is_none_or(|t| t.get(e.path.as_str()).is_none()))
        .map(|e| {
            e.path
                .as_str()
                .parse()
                .map_err(|why: ordin_core::Error| PackError::Removes {
                    path: e.path.as_str().to_owned(),
                    why: why.to_string(),
                })
        })
        .collect()
}

#[cfg(test)]
mod tests;
