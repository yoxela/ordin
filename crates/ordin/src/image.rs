// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! `ordin image --out FILE`: a disk image whose root partition holds a
//! first generation, from a directory of `.ordin` files (ORD-231)
//! or a remote repository (ORD-323).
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
use crate::resolve::with_source;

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
    /// Warnings: about where the packages were taken from, and that the
    /// kernel hadn't let the image's loop device go yet.
    pub warnings: Vec<String>,
}

/// Runs `ordin image`.
///
/// # Errors
///
/// As [`with_source`]; or the image can't be made other than by finding
/// the request can't be met.
pub fn run(args: &ImageArgs) -> Result<Image> {
    let (origin, (layout, outcome, warnings)) = with_source(&args.request, |source, request| {
        match image(&args.out, args.size, args.esp_size, source, request) {
            Ok(imaged) => Ok((
                Some(imaged.layout),
                done(imaged.installed)?,
                imaged.warnings,
            )),
            Err(e) => {
                let (why, warnings) = unsolvable(e)?;
                Ok((None, Outcome::Unsolvable(why), warnings))
            }
        }
    })?;
    let warnings = origin.warnings().into_iter().chain(warnings).collect();
    Ok(Image {
        out: args.out.clone(),
        layout,
        install: Install {
            root: PathBuf::from(root_shown(&args.out)),
            origin,
            outcome,
        },
        warnings,
    })
}

/// Why the request can't be met, with any warning that came with it, or
/// the error if it is another.
///
/// # Errors
///
/// The image couldn't be made for another reason.
fn unsolvable(e: ImageError) -> Result<(String, Vec<String>), ImageError> {
    match e {
        ImageError::Install(InstallError::Solve(SolveError::Unsolvable(why))) => {
            Ok((why, Vec::new()))
        }
        ImageError::Lingered { error, warning } => match *error {
            ImageError::Install(InstallError::Solve(SolveError::Unsolvable(why))) => {
                Ok((why, vec![warning]))
            }
            error => Err(ImageError::Lingered {
                error: Box::new(error),
                warning,
            }),
        },
        e => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_request_that_cant_be_met_keeps_its_warning() {
        let cant = || ImageError::Install(InstallError::Solve(SolveError::Unsolvable("no".into())));
        let lingered = |error| ImageError::Lingered {
            error: Box::new(error),
            warning: "still in use".to_owned(),
        };
        assert_eq!(unsolvable(cant()).unwrap(), ("no".to_owned(), Vec::new()));
        assert_eq!(
            unsolvable(lingered(cant())).unwrap(),
            ("no".to_owned(), vec!["still in use".to_owned()])
        );
        // Another error stays as it was, its warning with it.
        let other = unsolvable(lingered(ImageError::Mount("why".to_owned()))).unwrap_err();
        assert!(matches!(other, ImageError::Lingered { .. }), "{other}");
        assert_eq!(other.to_string(), "why; still in use");
        let other = unsolvable(ImageError::Mount("why".to_owned())).unwrap_err();
        assert!(matches!(other, ImageError::Mount(_)), "{other}");
    }
}
