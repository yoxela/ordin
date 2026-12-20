// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

use ordin_api::Collected;

use super::*;

const KEEP: Duration = Duration::from_secs(600);

fn id(n: u8) -> JobId {
    JobId::from_bytes([n; 16])
}

fn caller(uid: u32) -> Caller {
    Caller::new(uid, None, 0)
}

fn result() -> JobResult {
    JobResult::Gc(Collected {
        bytes: 1,
        dry_run: false,
        files: 1,
        kept: vec![2],
        meta: 0,
        removed: vec![1],
    })
}

fn kind<T: std::fmt::Debug>(r: Result<T, RpcError>) -> String {
    r.unwrap_err().data.kind
}

#[test]
fn one_job_runs_at_a_time_and_the_next_is_told_which() {
    let jobs = Jobs::new(KEEP);
    assert!(!jobs.running());
    let (first, follow) = jobs.start(id(1), 0, "v1.gc").unwrap();
    assert!(jobs.running());
    let now = follow.borrow().clone();
    assert_eq!(
        (now.job, now.owner, now.state, now.cancellable),
        (id(1), 0, State::Running, true)
    );
    assert_eq!(now.stage.as_deref(), Some("starting"));
    assert_eq!(now.method, "v1.gc");
    let e = jobs.start(id(2), 0, "v1.gc").unwrap_err();
    assert_eq!((e.data.kind.as_str(), e.data.job), ("busy", Some(id(1))));
    first.end(End::Done(result()));
    assert!(!jobs.running());
    let done = follow.borrow().clone();
    assert_eq!((done.state, done.result), (State::Done, Some(result())));
    assert_eq!((done.stage, done.cancellable), (None, false));
    let (second, _) = jobs.start(id(2), 0, "v1.gc").unwrap();
    assert_eq!(second.id(), id(2));
}

#[test]
fn a_job_ends_however_its_work_does() {
    let jobs = Jobs::new(KEEP);
    let (failed, follow) = jobs.start(id(1), 0, "v1.gc").unwrap();
    failed.end(End::Failed("why".to_owned()));
    assert_eq!(follow.borrow().state, State::Failed);
    assert_eq!(follow.borrow().error.as_deref(), Some("why"));
    // A panic drops it.
    let (dropped, follow) = jobs.start(id(2), 0, "v1.gc").unwrap();
    drop(dropped);
    assert_eq!(follow.borrow().state, State::Failed);
    assert!(
        follow
            .borrow()
            .error
            .as_deref()
            .unwrap()
            .contains("unexpectedly")
    );
    assert!(!jobs.running());
}

#[test]
fn a_job_told_to_stop_never_goes_on() {
    let jobs = Jobs::new(KEEP);
    let (job, mut follow) = jobs.start(id(1), 0, "v1.gc").unwrap();
    assert!(job.stage("reading", true));
    assert!(follow.has_changed().unwrap());
    follow.mark_unchanged();
    // The same stage again is no news.
    assert!(job.stage("reading", true));
    assert!(!follow.has_changed().unwrap());
    let now = jobs.cancel(caller(0), id(1)).unwrap();
    assert_eq!(now.state, State::Running);
    assert_eq!(now.stage.as_deref(), Some("cancelling"));
    assert!(!now.cancellable);
    // Asking twice is the same as asking once.
    assert_eq!(jobs.cancel(caller(0), id(1)).unwrap(), now);
    assert!(!job.stage("removing", false));
    assert_eq!(follow.borrow().stage.as_deref(), Some("cancelling"));
    job.end(End::Cancelled);
    assert_eq!(follow.borrow().state, State::Cancelled);
    let e = jobs.cancel(caller(0), id(1)).unwrap_err();
    assert_eq!(e.data.kind, "not_cancellable");
    assert!(e.message.ends_with("has ended"), "{e}");
}

#[test]
fn a_job_that_has_begun_to_change_things_cant_be_stopped() {
    let jobs = Jobs::new(KEEP);
    let (job, follow) = jobs.start(id(1), 0, "v1.gc").unwrap();
    assert!(job.stage("removing", false));
    let e = jobs.cancel(caller(0), id(1)).unwrap_err();
    assert_eq!(e.data.kind, "not_cancellable");
    assert!(e.message.contains("has begun to change"), "{e}");
    jobs.stop();
    assert_eq!(follow.borrow().stage.as_deref(), Some("removing"));
    assert!(job.stage("removing", false));
}

#[test]
fn a_stopping_daemon_stops_its_job_and_starts_none() {
    let jobs = Jobs::new(KEEP);
    let (job, _follow) = jobs.start(id(1), 0, "v1.gc").unwrap();
    jobs.stop();
    assert!(!job.stage("reading", true));
    job.end(End::Cancelled);
    assert_eq!(kind(jobs.start(id(2), 0, "v1.gc")), "stopping");
}

#[test]
fn only_its_owner_and_root_see_a_job() {
    let jobs = Jobs::new(KEEP);
    jobs.start(id(1), 1000, "v1.gc")
        .unwrap()
        .0
        .end(End::Cancelled);
    let (_running, _) = jobs.start(id(2), 0, "v1.gc").unwrap();
    let seen = |uid| -> Vec<JobId> { jobs.list(caller(uid)).iter().map(|j| j.job).collect() };
    assert_eq!(seen(0), [id(1), id(2)]);
    assert_eq!(seen(1000), [id(1)]);
    assert!(seen(1001).is_empty());
    assert!(jobs.watch(caller(0), id(1)).is_ok());
    assert!(jobs.watch(caller(1000), id(1)).is_ok());
    // Someone else's job looks just like one that isn't there.
    let theirs = jobs.watch(caller(1000), id(2)).unwrap_err();
    let none = jobs.watch(caller(1000), id(3)).unwrap_err();
    assert_eq!(theirs.code, none.code);
    assert_eq!(
        theirs.message.replace(&id(2).to_string(), "ID"),
        none.message.replace(&id(3).to_string(), "ID")
    );
    assert_eq!(kind(jobs.cancel(caller(1000), id(2))), "no_such_job");
    assert_eq!(jobs.list(caller(0))[1].stage.as_deref(), Some("starting"));
}

#[test]
fn finished_jobs_are_forgotten_in_time_and_running_ones_are_not() {
    let jobs = Jobs::new(KEEP);
    let now = Instant::now();
    assert!(!jobs.any(now));
    let (job, _) = jobs.start(id(1), 0, "v1.gc").unwrap();
    assert!(jobs.any(now + KEEP * 10));
    job.end(End::Cancelled);
    let ended = jobs.lock().entries[0].ended.unwrap();
    assert!(jobs.any(ended + KEEP - Duration::from_nanos(1)));
    assert!(!jobs.any(ended + KEEP));
    assert_eq!(kind(jobs.watch(caller(0), id(1))), "no_such_job");
    // With nothing kept, a job is gone as soon as it ends; who follows it
    // still sees how it did.
    let jobs = Jobs::new(Duration::ZERO);
    let (job, follow) = jobs.start(id(1), 0, "v1.gc").unwrap();
    job.end(End::Done(result()));
    assert!(jobs.list(caller(0)).is_empty());
    assert_eq!(follow.borrow().state, State::Done);
    assert!(follow.has_changed().is_err());
}

#[test]
fn only_so_many_finished_jobs_are_remembered() {
    let jobs = Jobs::new(KEEP);
    for n in 0..40 {
        jobs.start(id(n), 0, "v1.gc").unwrap().0.end(End::Cancelled);
    }
    let left: Vec<JobId> = jobs.list(caller(0)).iter().map(|j| j.job).collect();
    assert_eq!(left, (8..40).map(id).collect::<Vec<_>>());
    // The one running is kept beside them.
    let (_running, _) = jobs.start(id(50), 0, "v1.gc").unwrap();
    assert_eq!(jobs.list(caller(0)).len(), 33);
}
