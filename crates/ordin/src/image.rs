// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! `ordin image --out FILE`: a disk image whose root partition holds a
//! first generation, from a directory of `.ordin` files (ORD-231).
//!
//! The packages are offered and trusted as `ordin install` offers and
//! trusts them, and installed as an install by root does: with owners
//! and fs-verity. The image is made only as root.

use std::path::PathBuf;

use anyhow::Result;
use ordin_image::{Error as ImageError, Layout, image, root_shown};
use ordin_install::Error as InstallError;
use ordin_solve::Error as SolveError;

use crate::cli::ImageArgs;
use crate::install::{Install, Outcome, done};
use crate::resolve::{Trusted, source};

/// What making an image did.
#[derive(Debug)]
pub struct Image {
    /// The image file.
    pub out: PathBuf,
    /// Its layout, if it was made.
    pub layout: Option<Layout>,
    /// The install into its root partition, or why the request can't be
    /// met.
    pub install: Install,
}

/// Runs `ordin image`.
///
/// # Errors
///
/// A `--trust` file isn't a public key file, the `--trusted-root` file
/// isn't a trusted root, the directory can't be read, or the image can't
/// be made other than by finding the request can't be met.
pub fn run(args: &ImageArgs) -> Result<Image> {
    let trusted = Trusted::from_args(&args.request)?;
    let trust = trusted.trust();
    let (dir, request) = source(&args.request, &trust)?;
    let made = image(&args.out, args.size, args.esp_size, &dir, &request, &trust);
    let (layout, outcome) = match made {
        Ok(imaged) => (Some(imaged.layout), done(imaged.installed)?),
        Err(ImageError::Install(InstallError::Solve(SolveError::Unsolvable(why)))) => {
            (None, Outcome::Unsolvable(why))
        }
        Err(e) => return Err(e.into()),
    };
    Ok(Image {
        out: args.out.clone(),
        layout,
        install: Install {
            root: PathBuf::from(root_shown(&args.out)),
            from: args.request.from.clone(),
            offered: dir.packages().len(),
            skipped: dir.skipped().to_vec(),
            outcome,
        },
    })
}
