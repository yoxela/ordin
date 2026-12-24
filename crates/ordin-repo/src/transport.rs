// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! What a remote repository is read through (ORD-430).
//!
//! The CLI reads a repository from its mirrors itself, with
//! [`ordin_fetch::Remote`]. A helper that checks a repository for `ordind`
//! has no network, and asks `ordind` for each file, which a fetching helper
//! fetches. Both are a [`Transport`], so the same code checks what either
//! brings.
//!
//! A transport needs no trust. Every file it brings is checked against
//! the signed metadata when it is read, whether or not the transport ran
//! the check its [`Want`] carries; one that brings the wrong bytes is
//! refused there.

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use ordin_fetch::{Remote, Url, Want};
use ordin_tuf::Fetch;

use crate::Error;

/// A transport's answer, when it comes.
pub type Pending<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// What a transport hands each file to as it arrives: its number among the
/// files asked for, and its bytes.
pub type Each<'a> = dyn FnMut(usize, Vec<u8>) -> Result<(), Error> + Send + 'a;

/// What a remote repository is read through: its mirrors, the TUF metadata
/// each serves, and the files its metadata names.
pub trait Transport: fmt::Debug + Send + Sync {
    /// The mirrors' URLs, each ending in `/`, in the order they are tried.
    fn mirrors(&self) -> Vec<Url>;

    /// Puts the mirrors in the order they are best tried in, if it can
    /// tell.
    fn rank(&self) -> Pending<'_, ()>;

    /// A fetcher of TUF metadata from `mirror` alone, one of
    /// [`Transport::mirrors`]: a refresh must see one mirror's state, not
    /// a mix.
    fn metadata(&self, mirror: &Url) -> Arc<dyn Fetch>;

    /// Tries `mirror` after the others from now on: what it serves was
    /// refused.
    fn distrust(&self, mirror: &Url);

    /// Fetches `wants`, each from the first mirror that gives one that
    /// passes its check, and hands each to `each` as it arrives, in any
    /// order. The first error stops it.
    fn files<'a>(
        &'a self,
        wants: Vec<Want>,
        each: &'a mut Each<'_>,
    ) -> Pending<'a, Result<(), Error>>;
}

impl Transport for Remote {
    fn mirrors(&self) -> Vec<Url> {
        Remote::mirrors(self)
    }

    fn rank(&self) -> Pending<'_, ()> {
        Box::pin(Remote::rank(self))
    }

    fn metadata(&self, mirror: &Url) -> Arc<dyn Fetch> {
        Arc::new(Remote::metadata(self, mirror))
    }

    fn distrust(&self, mirror: &Url) {
        Remote::distrust(self, mirror);
    }

    fn files<'a>(
        &'a self,
        wants: Vec<Want>,
        each: &'a mut Each<'_>,
    ) -> Pending<'a, Result<(), Error>> {
        Box::pin(Remote::files(self, wants, each))
    }
}
