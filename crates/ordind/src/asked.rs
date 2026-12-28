// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! What a plan asks the helpers (ORD-430): the request the verify helper
//! finds the candidates of and the solve helper resolves, made from what
//! the caller asked and the lock of the generation installed now.
//!
//! - **install**: the installed lock's request, and the new expressions
//!   not already in it, sorted as a plan records them ([`request`]).
//! - **remove**: the installed lock's request without the requirements
//!   that are a removed package alone, whatever its version or facets.
//!   Each name must be installed. If the new lock still holds one, it is
//!   still needed, and the plan is refused, naming it ([`still_needed`]).
//! - **update**: the request as it is. Each name must be installed.
//!
//! The installed packages are preferred, so that only what must change
//! does: all of them, but for those an update names, or every one if it
//! names none ([`Asked::free`]). What is recommended is wanted, as
//! `ordin resolve` wants it by default; a host's policy and level come
//! with their own stories.

use std::collections::BTreeSet;

use ordin_core::{Atom, PackageName};
use ordin_depexpr::Expr;
use ordin_helper_api::verify::Ask;
use ordin_plan::{Lock, Request};

/// What a plan asks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Asked {
    /// The request.
    pub ask: Ask,
    /// The installed packages whose installed versions aren't preferred.
    pub free: BTreeSet<PackageName>,
}

/// Why a request can't be asked.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum AskError {
    /// An expression isn't one.
    #[error("{text:?} isn't a dependency expression: {why}")]
    Expression {
        /// The text.
        text: String,
        /// Why.
        why: String,
    },
    /// Nothing was named.
    #[error("{0}")]
    Nothing(&'static str),
    /// A name isn't installed.
    #[error("not installed: {}", names(.0))]
    NotInstalled(Vec<PackageName>),
}

/// `a, b, c`.
fn names(names: &[PackageName]) -> String {
    let all: Vec<&str> = names.iter().map(PackageName::as_str).collect();
    all.join(", ")
}

/// The request of `lock`, as text, in its order.
fn request_of(lock: &Lock) -> Vec<String> {
    lock.request.iter().map(ToString::to_string).collect()
}

/// An ask on the machine of `lock`, of `requires`.
fn ask(lock: &Lock, requires: Vec<String>) -> Ask {
    Ask {
        arch: lock.arch,
        requires,
        soft: true,
    }
}

/// Refuses every name of `names` `lock` doesn't install.
fn installed(lock: &Lock, names: &BTreeSet<PackageName>) -> Result<(), AskError> {
    let missing: Vec<PackageName> = names
        .iter()
        .filter(|n| !lock.packages.iter().any(|p| &p.name == *n))
        .cloned()
        .collect();
    if missing.is_empty() {
        Ok(())
    } else {
        Err(AskError::NotInstalled(missing))
    }
}

/// The request the caller made, as a plan records it: an install's
/// expressions sorted as their text is, each once.
pub fn request(of: &ordin_api::Plan) -> Result<Request, AskError> {
    Ok(match of {
        ordin_api::Plan::Install(add) => {
            let mut parsed: Vec<(String, Expr)> = Vec::new();
            for text in add {
                let expr: Expr =
                    text.parse()
                        .map_err(|e: ordin_depexpr::Error| AskError::Expression {
                            text: text.clone(),
                            why: e.to_string(),
                        })?;
                parsed.push((expr.to_string(), expr));
            }
            parsed.sort_by(|a, b| a.0.cmp(&b.0));
            parsed.dedup_by(|a, b| a.0 == b.0);
            Request::Install(parsed.into_iter().map(|(_, e)| e).collect())
        }
        ordin_api::Plan::Remove(names) => Request::Remove(names.iter().cloned().collect()),
        ordin_api::Plan::Update(names) => Request::Update(names.iter().cloned().collect()),
    })
}

/// What `request` asks of the helpers, against what `lock` installs.
pub fn asked(lock: &Lock, request: &Request) -> Result<Asked, AskError> {
    match request {
        Request::Install(add) => install(lock, add),
        Request::Remove(names) => remove(lock, names),
        Request::Update(names) => update(lock, names),
    }
}

/// Installs what `add` requires, beside what `lock` installs.
fn install(lock: &Lock, add: &[Expr]) -> Result<Asked, AskError> {
    if add.is_empty() {
        return Err(AskError::Nothing("install needs something to install"));
    }
    let mut requires = request_of(lock);
    for expr in add {
        // As the lock writes it, so that the same expression written
        // another way is the same.
        let written = expr.to_string();
        if !requires.contains(&written) {
            requires.push(written);
        }
    }
    Ok(Asked {
        ask: ask(lock, requires),
        free: BTreeSet::new(),
    })
}

/// Whether `expr` is a requirement on one of `names` alone.
fn names_one_of(expr: &Expr, names: &BTreeSet<PackageName>) -> bool {
    match expr {
        Expr::Req(r) => matches!(&r.atom, Atom::Package(n) if names.contains(n)),
        _ => false,
    }
}

/// Removes the packages `names` from what `lock` installs.
fn remove(lock: &Lock, names: &BTreeSet<PackageName>) -> Result<Asked, AskError> {
    if names.is_empty() {
        return Err(AskError::Nothing("remove needs a package to remove"));
    }
    installed(lock, names)?;
    let requires = lock
        .request
        .iter()
        .filter(|e| !names_one_of(e, names))
        .map(ToString::to_string)
        .collect();
    Ok(Asked {
        ask: ask(lock, requires),
        free: BTreeSet::new(),
    })
}

/// Takes the newest of the packages `names` the repository offers, or of
/// every package `lock` installs if there are none.
fn update(lock: &Lock, names: &BTreeSet<PackageName>) -> Result<Asked, AskError> {
    installed(lock, names)?;
    let free = if names.is_empty() {
        lock.packages.iter().map(|p| p.name.clone()).collect()
    } else {
        names.clone()
    };
    Ok(Asked {
        ask: ask(lock, request_of(lock)),
        free,
    })
}

/// The packages of `removed` that `lock`, the answer to a removal, still
/// installs: something else needs them.
pub fn still_needed(lock: &Lock, removed: &BTreeSet<PackageName>) -> Vec<PackageName> {
    lock.packages
        .iter()
        .filter(|p| removed.contains(&p.name))
        .map(|p| p.name.clone())
        .collect()
}

#[cfg(test)]
mod tests;
