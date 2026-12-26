// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! Dependency resolution, the preference policy and conflict explanations.
//!
//! [`solve`] takes the packages that may be installed ([`Candidate`]s) and
//! a [`Request`], and returns a [`Lock`]: every package installed, with its
//! facets, and every requirement that had alternatives, with the one taken
//! and the policy rule that took it. The same candidates and request always
//! give the same lock, in whatever order the candidates come.
//!
//! The solver is resolvo, a CDCL SAT solver, behind this interface so that
//! another can replace it. Ordin's whole dependency language maps onto it:
//! see the `model` module for how. A request that can't be met returns
//! an explanation: resolvo's conflict, written by the `explain` module as
//! a short chain of causes in Ordin's terms.
//!
//! The preference policy ranks alternatives: the policy's `prefer`, then
//! installed packages, then those the level names, then the repository's
//! priority, then those the solution needs anyway, then by name. Within a
//! package, the installed version is tried first, then the highest.
//!
//! A hostile repository can send a problem built to be hard, so the solver
//! stops after the request's budget, and a panic inside resolvo is caught
//! and returned as an error. Nor is its answer taken on trust: every lock is
//! checked against the request and its packages' own expressions (the
//! `check` module): resolvo before 0.13.0 could drop a conditional
//! requirement (resolvo#316), and a check costs little next to a wrong
//! install. A lock that fails is solved again without resolvo's
//! conditions, and checked again. [`check`] runs the same check on a lock
//! someone else solved, as the verify helper does on the solve helper's
//! (ORD-430).
//!
//! Recommends and supplements are resolved after the hard requirements,
//! and never change what those chose: see the `soft` module. `obsoletes`
//! waits for upgrades.

mod check;
mod choose;
mod explain;
mod input;
mod model;
mod provider;
mod soft;

use std::collections::BTreeSet;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::time::Instant;

use ordin_core::Arch;
pub use ordin_plan::Lock;
use resolvo::{Problem, Solver, UnsolvableOrCancelled};

pub use input::{Candidate, DEFAULT_BUDGET, Error, Request};
use model::Conditions;

/// Resolves `request` against `candidates`.
///
/// # Errors
///
/// Returns [`Error::Unsolvable`] with the solver's explanation if the
/// request can't be met, [`Error::TimedOut`] if the solver ran out of its
/// budget, [`Error::Noarch`] for a request for `noarch`, and
/// [`Error::Internal`] if the solver failed or its answer breaks a rule
/// however conditions are written. If only the explanation
/// fails, the error is still [`Error::Unsolvable`], saying so.
pub fn solve(candidates: &[Candidate], request: &Request) -> Result<Lock, Error> {
    if request.arch == Arch::Noarch {
        return Err(Error::Noarch);
    }
    let mut sorted = candidates.to_vec();
    // One solvable per identity, the highest priority kept, in an order
    // that doesn't depend on the input's.
    sorted.sort_by(|a, b| {
        a.name
            .cmp(&b.name)
            .then_with(|| a.version.cmp(&b.version))
            .then_with(|| a.manifest.to_string().cmp(&b.manifest.to_string()))
            .then_with(|| b.priority.cmp(&a.priority))
    });
    sorted.dedup_by(|later, kept| later.manifest == kept.manifest);
    // A budget too large to add to the clock is no deadline.
    let deadline = Instant::now().checked_add(request.budget);
    let hard = run(&sorted, request, &[], deadline)?;
    if request.soft {
        soft::resolve(&sorted, request, deadline, hard)
    } else {
        Ok(hard)
    }
}

/// Checks that `lock` is a valid answer to `request` from `candidates`,
/// for a lock solved somewhere else (ORD-430): its machine, request and
/// policy are the request's, and each package is a candidate, as the
/// candidate lists it, one version of each, for the machine, with every
/// facet it installs by default and none it lacks, and the request and
/// every package's requirements and conflicts hold. Its choices and soft
/// records aren't checked: they explain it, and change nothing installed.
///
/// # Errors
///
/// Returns [`Error::Noarch`] for a request for `noarch`, and
/// [`Error::Broken`] with the first rule the lock breaks.
pub fn check(candidates: &[Candidate], request: &Request, lock: &Lock) -> Result<(), Error> {
    if request.arch == Arch::Noarch {
        return Err(Error::Noarch);
    }
    match check::foreign(candidates, request, lock) {
        None => Ok(()),
        Some(why) => Err(Error::Broken(why)),
    }
}

/// One resolution of `request` and `wishes` against the sorted
/// `candidates`, by `deadline`, checked.
pub(crate) fn run(
    candidates: &[Candidate],
    request: &Request,
    wishes: &[model::Wish],
    deadline: Option<Instant>,
) -> Result<Lock, Error> {
    checked(
        |how| attempt(candidates, request, wishes, deadline, how),
        |lock| check::broken(candidates, request, wishes, lock),
    )
}

/// The lock `attempt` gives with resolvo's conditions, or, if `broken`
/// says it breaks a rule, the one it gives without them.
fn checked(
    attempt: impl Fn(Conditions) -> Result<Lock, Error>,
    broken: impl Fn(&Lock) -> Option<String>,
) -> Result<Lock, Error> {
    let lock = attempt(Conditions::Native)?;
    if broken(&lock).is_none() {
        return Ok(lock);
    }
    let lock = attempt(Conditions::Written)?;
    match broken(&lock) {
        None => Ok(lock),
        Some(why) => Err(Error::Internal(format!("its answer is wrong: {why}"))),
    }
}

/// One answer from resolvo, not checked.
fn attempt(
    candidates: &[Candidate],
    request: &Request,
    wishes: &[model::Wish],
    deadline: Option<Instant>,
    how: Conditions,
) -> Result<Lock, Error> {
    let mut universe = model::Universe::new(candidates, request, wishes, how);
    let root = std::mem::take(&mut universe.root);
    if let Some(why) = root.unknown {
        return Err(Error::Unsolvable(format!("the request: {why}")));
    }
    let mut solver = Solver::new(provider::Provider { universe, deadline });
    let problem = Problem::new()
        .requirements(root.requirements)
        .constraints(root.constrains);
    // Solving and explaining are caught apart: when only the explanation
    // fails, the request still can't be met.
    let solution = match catch_unwind(AssertUnwindSafe(|| solver.solve(problem))) {
        Err(panic) => return Err(Error::Internal(message(panic.as_ref()))),
        Ok(Err(UnsolvableOrCancelled::Cancelled(_))) => {
            return Err(Error::TimedOut(request.budget));
        }
        Ok(Err(UnsolvableOrCancelled::Unsolvable(conflict))) => {
            let explained = catch_unwind(AssertUnwindSafe(|| {
                let graph = conflict.graph(&solver);
                explain::explain(&solver.provider().universe, &graph)
            }));
            return Err(Error::Unsolvable(explanation(
                explained.map_err(|p| message(p.as_ref())),
            )));
        }
        Ok(Ok(solution)) => solution,
    };
    let chosen: BTreeSet<_> = solution.into_iter().collect();
    Ok(choose::lock(&solver.provider().universe, request, &chosen))
}

/// The text for a request that can't be met: resolvo's explanation, or
/// why there is none.
fn explanation(explained: Result<String, String>) -> String {
    match explained {
        Ok(text) if !text.trim().is_empty() => text,
        Ok(_) => "the solver gave no explanation".to_owned(),
        Err(panic) => format!("the solver couldn't explain it: {panic}"),
    }
}

/// A panic's message.
fn message(payload: &(dyn std::any::Any + Send)) -> String {
    payload
        .downcast_ref::<&str>()
        .map(|s| (*s).to_owned())
        .or_else(|| payload.downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "a panic without a message".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_missing_explanation_is_said_so() {
        assert_eq!(explanation(Ok("because".to_owned())), "because");
        assert_eq!(
            explanation(Ok(" \n".to_owned())),
            "the solver gave no explanation"
        );
        assert_eq!(
            explanation(Err("boom".to_owned())),
            "the solver couldn't explain it: boom"
        );
    }

    fn lock(arch: Arch) -> Lock {
        Lock {
            arch,
            request: Vec::new(),
            snapshot: None,
            policy: ordin_plan::Policy::default(),
            packages: Vec::new(),
            choices: Vec::new(),
            soft: Vec::new(),
        }
    }

    #[test]
    fn a_lock_solved_elsewhere_is_checked_for_a_machine() {
        let x86 = Request::new(Arch::X86_64, Vec::new());
        assert_eq!(check(&[], &x86, &lock(Arch::X86_64)), Ok(()));
        let broken = check(&[], &x86, &lock(Arch::Aarch64)).unwrap_err();
        assert_eq!(
            broken.to_string(),
            "the lock isn't an answer to the request: \
             the lock is for aarch64, and the request for x86_64"
        );
        let noarch = Request::new(Arch::Noarch, Vec::new());
        assert_eq!(check(&[], &noarch, &lock(Arch::Noarch)), Err(Error::Noarch));
    }

    /// An answer for each way of writing conditions, told apart by the
    /// machine.
    fn answer(how: Conditions) -> Result<Lock, Error> {
        Ok(lock(match how {
            Conditions::Native => Arch::X86_64,
            Conditions::Written => Arch::Aarch64,
        }))
    }

    #[test]
    fn a_broken_answer_is_solved_again_without_conditions() {
        // A good answer is kept.
        assert_eq!(checked(answer, |_| None), Ok(lock(Arch::X86_64)));
        // A broken one is replaced by the other way's.
        let first = |l: &Lock| (l.arch == Arch::X86_64).then(|| "bad".to_owned());
        assert_eq!(checked(answer, first), Ok(lock(Arch::Aarch64)));
        // Neither is given if both are broken.
        assert_eq!(
            checked(answer, |_| Some("aa isn't there".to_owned())),
            Err(Error::Internal(
                "its answer is wrong: aa isn't there".to_owned()
            ))
        );
        // The second way's failure is the answer.
        let second = |how| match how {
            Conditions::Native => answer(how),
            Conditions::Written => Err(Error::Unsolvable("no".to_owned())),
        };
        assert_eq!(
            checked(second, |_| Some("bad".to_owned())),
            Err(Error::Unsolvable("no".to_owned()))
        );
    }

    #[test]
    fn panic_messages_are_read() {
        let text: Box<dyn std::any::Any + Send> = Box::new("static");
        assert_eq!(message(text.as_ref()), "static");
        let owned: Box<dyn std::any::Any + Send> = Box::new("owned".to_owned());
        assert_eq!(message(owned.as_ref()), "owned");
        let other: Box<dyn std::any::Any + Send> = Box::new(7u8);
        assert_eq!(message(other.as_ref()), "a panic without a message");
    }
}
