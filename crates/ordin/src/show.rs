// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! `ordin show`: what a package holds, read without installing or
//! unpacking it; with `--installed`, what an installed package holds, read
//! from the system's store (ORD-240).
//!
//! Opening the file checks its archive, its OCI files and its manifest.
//! `--facets` also reads each facet's tree, checked against the digest the
//! manifest records. The chunks are never read: checking them is
//! `ordin verify`'s work.

use std::io::BufReader;
use std::path::Path;

use anyhow::{Context, Result, anyhow};
use ordin_archive::Reader;
use ordin_compose::{read_manifest, read_trees};
use ordin_core::{Facet, PackageName};

use crate::cli::ShowArgs;
use crate::files;
use crate::output::show::{self as out, Package, Source};
use crate::query;

/// The canonical entries array of a tree's canonical bytes.
fn entries(bytes: Vec<u8>) -> Result<String> {
    let text = String::from_utf8(bytes)?;
    text.strip_prefix("{\"entries\":")
        .and_then(|rest| rest.strip_suffix(",\"ordin-tree\":1}"))
        .map(str::to_owned)
        .context("a tree isn't laid out as format 1 writes it")
}

/// Runs `ordin show` and returns what it prints.
///
/// # Errors
///
/// The file can't be opened, isn't a package, or a tree it holds doesn't
/// read; or, for an installed package, it isn't installed or the store
/// can't give what is shown.
pub fn run(args: &ShowArgs) -> Result<String> {
    if args.installed || args.root.is_some() {
        return installed(args);
    }
    let path = &args.file;
    let shown = || path.display().to_string();
    let mut reader = Reader::open(BufReader::new(files::open_regular(
        path,
        "not a regular file",
    )?))
    .with_context(shown)?;
    let facets: Vec<Facet> = reader.facets().cloned().collect();
    let manifest = reader.manifest().clone();
    let signatures = reader.signatures().to_vec();
    let bundles = reader.bundles().to_vec();
    let package = Package {
        source: Source::File {
            path,
            image: reader.image(),
        },
        manifest: &manifest,
        package: reader.package(),
        signatures: &signatures,
        bundles: &bundles,
    };
    if args.json {
        let signed = String::from_utf8(manifest.to_canonical_bytes()?)?;
        let mut files = Vec::new();
        if args.facets {
            for facet in &facets {
                let tree = reader.tree(facet).with_context(shown)?;
                files.push((facet.clone(), entries(tree.to_canonical_bytes()?)?));
            }
        }
        return Ok(out::json(
            &package,
            &signed,
            args.facets.then_some(&files[..]),
        ));
    }
    if !args.facets {
        return Ok(out::text(&package, None));
    }
    // One tree at a time: each is listed, counted and dropped.
    let (mut counts, mut listings) = (Vec::new(), String::new());
    for facet in &facets {
        let tree = reader.tree(facet).with_context(shown)?;
        counts.push((facet.clone(), tree.entries().len()));
        listings.push_str(&out::facet_text(facet, &tree));
    }
    Ok(out::text(&package, Some(&counts)) + &listings)
}

/// `ordin show --installed`: the package named, as a generation of a
/// system installs it, read from the system's store.
fn installed(args: &ShowArgs) -> Result<String> {
    let root = args.root.as_deref().unwrap_or(Path::new("/"));
    let name: PackageName = args
        .file
        .to_str()
        .and_then(|n| n.parse().ok())
        .ok_or_else(|| anyhow!("{} isn't a package name", args.file.display()))?;
    let store = query::open(root)?;
    let ordin_compose::Installed {
        number: generation,
        lock,
        ..
    } = ordin_compose::installed(&store, args.generation)?;
    let package = lock
        .packages
        .iter()
        .find(|p| p.name == name)
        .ok_or_else(|| anyhow!("generation {generation} doesn't install {name}"))?;
    let manifest = read_manifest(&store, package)?;
    let (signatures, bundles) = query::signers(&store, &package.manifest)?;
    let shown = Package {
        source: Source::Installed {
            root,
            generation,
            facets: &package.facets,
        },
        manifest: &manifest,
        package: package.manifest,
        signatures: &signatures,
        bundles: &bundles,
    };
    let trees = if args.facets {
        read_trees(&store, package, &manifest)?
    } else {
        Vec::new()
    };
    let facets = package.facets.iter().zip(&trees);
    if args.json {
        let signed = String::from_utf8(manifest.to_canonical_bytes()?)?;
        let mut files = Vec::new();
        for (facet, tree) in facets {
            files.push((facet.clone(), entries(tree.to_canonical_bytes()?)?));
        }
        return Ok(out::json(
            &shown,
            &signed,
            args.facets.then_some(&files[..]),
        ));
    }
    if !args.facets {
        return Ok(out::text(&shown, None));
    }
    let (mut counts, mut listings) = (Vec::new(), String::new());
    for (facet, tree) in facets {
        counts.push((facet.clone(), tree.entries().len()));
        listings.push_str(&out::facet_text(facet, tree));
    }
    Ok(out::text(&shown, Some(&counts)) + &listings)
}
