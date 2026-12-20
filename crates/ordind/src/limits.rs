// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! What keeps one user from using up the daemon: anyone may connect.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

/// The daemon's limits.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// The most connections from everyone but root.
    pub others: usize,
    /// The most connections from one user who isn't root.
    pub each: usize,
    /// The most connections from root, beside the others'.
    pub admins: usize,
    /// How many reads of the system run at once for root, and as many for
    /// everyone else.
    pub reads: usize,
    /// How many questions polkit is asked at once. Those that wait for a
    /// person don't count: each user has at most one.
    pub questions: usize,
    /// How long a person has to give a password.
    pub prompt: Duration,
    /// How long a connection may ask nothing, unless it follows a job.
    pub quiet: Duration,
    /// How long a request may take to arrive once it has begun.
    pub request: Duration,
    /// How long a client may take to read a line sent to it.
    pub reply: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            others: 48,
            each: 8,
            admins: 16,
            reads: 4,
            questions: 4,
            prompt: Duration::from_secs(120),
            quiet: Duration::from_secs(60),
            request: Duration::from_secs(10),
            reply: Duration::from_secs(30),
        }
    }
}

/// Who is at the other end of a connection, by the kernel's word.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Caller {
    /// Their user.
    pub uid: u32,
    /// The process that connected.
    pub pid: Option<i32>,
    /// Whether they may change the system.
    pub admin: bool,
}

impl Caller {
    /// The caller `uid`, to a daemon running as `me`.
    pub fn new(uid: u32, pid: Option<i32>, me: u32) -> Self {
        Self {
            uid,
            pid,
            admin: uid == 0 || uid == me,
        }
    }

    /// Whether they may see and cancel what `owner` started.
    pub fn may_see(&self, owner: u32) -> bool {
        self.admin || self.uid == owner
    }
}

#[derive(Debug, Default)]
struct Taken {
    admins: usize,
    others: BTreeMap<u32, usize>,
}

/// The connections open, by whose they are.
#[derive(Debug, Default)]
pub struct Slots(Mutex<Taken>);

impl Slots {
    /// A place for a connection from `caller`, or `None` if there is none
    /// left for them. It is free again once dropped.
    pub fn take(self: &Arc<Self>, caller: Caller, limits: &Limits) -> Option<Slot> {
        let mut taken = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if caller.admin {
            if taken.admins >= limits.admins {
                return None;
            }
            taken.admins += 1;
        } else {
            let all: usize = taken.others.values().sum();
            let theirs = taken.others.get(&caller.uid).copied().unwrap_or(0);
            if all >= limits.others || theirs >= limits.each {
                return None;
            }
            taken.others.insert(caller.uid, theirs + 1);
        }
        Some(Slot {
            slots: Arc::clone(self),
            caller,
        })
    }

    /// How many connections are open.
    pub fn open(&self) -> usize {
        let taken = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        taken.admins + taken.others.values().sum::<usize>()
    }
}

/// A connection's place among the [`Slots`].
#[derive(Debug)]
pub struct Slot {
    slots: Arc<Slots>,
    caller: Caller,
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut taken = self.slots.0.lock().unwrap_or_else(PoisonError::into_inner);
        if self.caller.admin {
            taken.admins = taken.admins.saturating_sub(1);
        } else if let Some(theirs) = taken.others.get_mut(&self.caller.uid) {
            *theirs = theirs.saturating_sub(1);
            if *theirs == 0 {
                taken.others.remove(&self.caller.uid);
            }
        }
    }
}

/// The users who are being asked for a password, once each: nobody can
/// cover a screen with prompts, or leave many waiting.
#[derive(Debug, Default)]
pub struct Prompts(Mutex<BTreeSet<u32>>);

impl Prompts {
    /// Leave to ask `uid`, or `None` if they are being asked already. They
    /// can be asked again once it is dropped.
    pub fn take(self: &Arc<Self>, uid: u32) -> Option<Prompt> {
        let mut asked = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        asked.insert(uid).then(|| Prompt {
            prompts: Arc::clone(self),
            uid,
        })
    }
}

/// Leave to ask a user for a password, from [`Prompts`].
#[derive(Debug)]
pub struct Prompt {
    prompts: Arc<Prompts>,
    uid: u32,
}

impl Drop for Prompt {
    fn drop(&mut self) {
        let mut asked = self
            .prompts
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        asked.remove(&self.uid);
    }
}

/// How often refusals are logged, so that nobody can fill the journal with
/// them and push out what matters.
const LOG_EVERY: Duration = Duration::from_secs(1);

/// When a refusal was last logged, and how many weren't since.
#[derive(Debug, Default)]
pub struct Refusals(Mutex<(Option<Instant>, u64)>);

impl Refusals {
    /// Whether a refusal at `now` is to be logged: if so, how many before
    /// it weren't.
    pub fn log(&self, now: Instant) -> Option<u64> {
        let mut state = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let (last, skipped) = *state;
        if last.is_some_and(|at| now.saturating_duration_since(at) < LOG_EVERY) {
            *state = (last, skipped.saturating_add(1));
            return None;
        }
        *state = (Some(now), 0);
        Some(skipped)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn caller(uid: u32) -> Caller {
        Caller::new(uid, None, 0)
    }

    #[test]
    fn root_and_the_daemons_own_user_are_admins() {
        assert!(Caller::new(0, None, 0).admin);
        assert!(Caller::new(0, None, 1000).admin);
        assert!(Caller::new(1000, None, 1000).admin);
        assert!(!Caller::new(1000, None, 0).admin);
        assert!(!Caller::new(1001, None, 1000).admin);
        // Who may see a job.
        assert!(caller(0).may_see(1000));
        assert!(caller(1000).may_see(1000));
        assert!(!caller(1000).may_see(1001));
        assert!(!caller(1000).may_see(0));
    }

    #[test]
    fn nobody_can_take_every_place() {
        let limits = Limits {
            others: 3,
            each: 2,
            admins: 1,
            ..Limits::default()
        };
        let slots = Arc::new(Slots::default());
        let first = slots.take(caller(1000), &limits).unwrap();
        let _second = slots.take(caller(1000), &limits).unwrap();
        // One user has their share; another still gets in, then all are gone.
        assert!(slots.take(caller(1000), &limits).is_none());
        let other = slots.take(caller(1001), &limits).unwrap();
        assert!(slots.take(caller(1002), &limits).is_none());
        // Root's are kept apart.
        let root = slots.take(caller(0), &limits).unwrap();
        assert!(slots.take(caller(0), &limits).is_none());
        assert_eq!(slots.open(), 4);
        // A place comes back when its connection ends.
        drop(root);
        assert!(slots.take(caller(0), &limits).is_some());
        drop(other);
        assert!(slots.take(caller(1000), &limits).is_none());
        drop(first);
        let again = slots.take(caller(1000), &limits).unwrap();
        assert!(slots.take(caller(1000), &limits).is_none());
        drop(again);
        assert_eq!(slots.open(), 1);
    }

    #[test]
    fn a_user_is_asked_for_one_password_at_a_time() {
        let prompts = Arc::new(Prompts::default());
        let first = prompts.take(1000).unwrap();
        assert!(prompts.take(1000).is_none());
        // A refusal doesn't end the first one's turn, nor hold up another.
        assert!(prompts.take(1000).is_none());
        let _other = prompts.take(1001).unwrap();
        drop(first);
        assert!(prompts.take(1000).is_some());
        assert!(prompts.take(1001).is_none());
    }

    #[test]
    fn refusals_are_logged_once_a_second_with_how_many_were_not() {
        let refusals = Refusals::default();
        let start = Instant::now();
        let at = |ms| start + Duration::from_millis(ms);
        assert_eq!(refusals.log(at(0)), Some(0));
        assert_eq!(refusals.log(at(1)), None);
        assert_eq!(refusals.log(at(999)), None);
        assert_eq!(refusals.log(at(1000)), Some(2));
        assert_eq!(refusals.log(at(1500)), None);
        assert_eq!(refusals.log(at(2000)), Some(1));
        assert_eq!(refusals.log(at(3000)), Some(0));
    }
}
