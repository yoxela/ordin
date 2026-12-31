// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! The ordin command-line interface.
//!
//! Exit codes are in the `exit` module, and listed in the README.

mod agent;
mod cli;
mod daemon;
mod exit;
mod files;
mod gc;
mod image;
mod install;
mod keys;
mod lint;
mod output;
mod pack;
mod passphrase;
mod query;
mod recipe;
mod repo;
mod resolve;
mod show;
mod sign;
mod token;
mod unpack;
mod verify;

use std::path::Path;
use std::process::ExitCode;

use clap::Parser;
use ordin_api::{ClientError, ErrorKind, Plan};

use crate::cli::{Cli, Command, JobCommand, KeyCommand, PlanCommand, RepoCommand};
use crate::verify::Checked;

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Command::Pack(args) => match pack::run(&args) {
            Ok(report) if args.json => {
                output::print(&output::pack_json(&report), &[]);
                ExitCode::SUCCESS
            }
            Ok(report) => {
                output::print(&output::pack_text(&report), &report.warnings);
                ExitCode::SUCCESS
            }
            Err(e) => {
                if args.json {
                    output::print(&output::error_json(&e), &[]);
                } else {
                    output::print_error(&e);
                }
                if e.is::<pack::Usage>() {
                    ExitCode::from(exit::USAGE)
                } else {
                    ExitCode::FAILURE
                }
            }
        },
        Command::Sign(args) => match sign::run(&args) {
            Ok(signed) if args.json => {
                output::print(&output::sign_json(&signed), &[]);
                ExitCode::SUCCESS
            }
            Ok(signed) => {
                output::print(&output::sign_text(&signed), &[]);
                ExitCode::SUCCESS
            }
            Err(e) => fail(&e, args.json),
        },
        Command::Verify(args) if args.store || args.root.is_some() => {
            match verify::run_store(&args) {
                Ok((path, found)) => {
                    if args.json {
                        output::print(&output::store_json(&path, &found), &[]);
                    } else {
                        output::print(&output::store_text(&path, &found), &[]);
                    }
                    if found.damaged() {
                        ExitCode::from(exit::CORRUPT)
                    } else {
                        ExitCode::SUCCESS
                    }
                }
                Err(e) => fail(&e, args.json),
            }
        }
        Command::Verify(args) => match verify::run(&args) {
            Ok(Checked::Intact(report)) => {
                if args.json {
                    output::print(&output::verify_json(&report), &[]);
                } else {
                    output::print(&output::verify_text(&report), &[]);
                    if let Some(why) = output::verify_failure(&report) {
                        output::print_failure(&why);
                    }
                }
                ExitCode::from(report.verdict().exit_code())
            }
            Ok(Checked::Corrupt(e)) => {
                if args.json {
                    output::print(&output::corrupt_json(&e), &[]);
                } else {
                    output::print_error(&e);
                }
                ExitCode::from(exit::CORRUPT)
            }
            Err(e) => fail(&e, args.json),
        },
        Command::Lint(args) => match lint::run(&args) {
            Ok(lint::Outcome::Linted(linted)) => {
                if args.json {
                    output::print(&output::lint_json(&linted), &[]);
                } else {
                    output::print(&output::lint_text(&linted), &[]);
                }
                ExitCode::from(linted.exit_code())
            }
            Ok(lint::Outcome::Corrupt(e)) => {
                if args.json {
                    output::print(&output::corrupt_json(&e), &[]);
                } else {
                    output::print_error(&e);
                }
                ExitCode::from(exit::CORRUPT)
            }
            Err(e) => fail(&e, args.json),
        },
        Command::Unpack(args) => match unpack::run(&args) {
            Ok(unpacked) if args.json => {
                output::print(&output::unpack_json(&unpacked), &[]);
                ExitCode::SUCCESS
            }
            Ok(unpacked) => {
                output::print(&output::unpack_text(&unpacked), &[]);
                ExitCode::SUCCESS
            }
            Err(e) => fail(&e, args.json),
        },
        Command::Gc(args) => {
            let collected = match &args.root {
                Some(root) => gc::run(root, args.keep, args.dry_run, Path::new("/")),
                None => {
                    let asker = daemon::Asker::here(args.no_ask_password, args.json);
                    let dirs = ordin_image::DIRS.map(Path::new);
                    daemon::gc(&args, asker, &dirs)
                }
            };
            match collected {
                Ok(collected) if args.json => {
                    output::print(&output::gc_json(&collected), &[]);
                    ExitCode::SUCCESS
                }
                Ok(collected) => {
                    output::print(&output::gc_text(&collected), &[]);
                    ExitCode::SUCCESS
                }
                Err(e) => fail(&e, args.json),
            }
        }
        Command::Plan(command) => {
            let (out, change) = match command {
                PlanCommand::Install(a) => (a.out, Plan::Install(a.requires)),
                PlanCommand::Remove(a) => (a.out, Plan::Remove(a.names)),
                PlanCommand::Update(a) => (a.out, Plan::Update(a.names)),
            };
            let shown = daemon::plan(&out.daemon, change);
            match shown.and_then(|s| {
                let text = if out.json {
                    output::plan_json(&s)?
                } else {
                    output::plan_text(&s)
                };
                Ok(text)
            }) {
                Ok(text) => {
                    output::print(&text, &[]);
                    ExitCode::SUCCESS
                }
                Err(e) => match unsolvable(&e) {
                    Some(why) if !out.json => {
                        output::print_unsolvable(why);
                        ExitCode::from(exit::UNSOLVABLE)
                    }
                    _ => fail(&e, out.json),
                },
            }
        }
        Command::Apply(args) => {
            let asker = daemon::Asker::here(args.no_ask_password, args.json);
            let dirs = ordin_image::DIRS.map(Path::new);
            match daemon::apply(&args, asker, &dirs) {
                Ok(staged) if args.json => {
                    output::print(&output::staged_json(&staged), &[]);
                    ExitCode::SUCCESS
                }
                Ok(staged) => {
                    output::print(&output::staged_text(&staged), &[]);
                    ExitCode::SUCCESS
                }
                Err(e) => fail(&e, args.json),
            }
        }
        Command::Job(JobCommand::List(args)) => match daemon::list(&args) {
            Ok(jobs) if args.json => {
                output::print(&output::jobs_json(&jobs), &[]);
                ExitCode::SUCCESS
            }
            Ok(jobs) => {
                output::print(&output::jobs_text(&jobs), &[]);
                ExitCode::SUCCESS
            }
            Err(e) => fail(&e, args.json),
        },
        Command::Job(JobCommand::Watch(args)) => match daemon::watch(&args, !args.json) {
            Ok(job) => {
                shown(&job, args.json);
                ExitCode::from(daemon::exit_code(&job))
            }
            Err(e) => fail(&e, args.json),
        },
        Command::Job(JobCommand::Cancel(args)) => match daemon::cancel(&args) {
            Ok(job) => {
                shown(&job, args.json);
                ExitCode::SUCCESS
            }
            Err(e) => fail(&e, args.json),
        },
        Command::Resolve(args) => match resolve::run(&args) {
            Ok(resolution) => {
                let warnings = resolution.origin.warnings();
                if args.json {
                    output::print(&output::resolve_json(&resolution), &warnings);
                } else {
                    output::print(&output::resolve_text(&resolution), &warnings);
                }
                match &resolution.outcome {
                    resolve::Outcome::Resolved { .. } => ExitCode::SUCCESS,
                    resolve::Outcome::Unsolvable(why) => {
                        if !args.json {
                            output::print_unsolvable(why);
                        }
                        ExitCode::from(exit::UNSOLVABLE)
                    }
                }
            }
            Err(e) => fail(&e, args.json),
        },
        Command::Install(args) => match install::run(&args) {
            Ok(done) => {
                let warnings = done.origin.warnings();
                if args.json {
                    output::print(&output::install_json(&done), &warnings);
                } else {
                    output::print(&output::install_text(&done), &warnings);
                }
                installed(&done.outcome, args.json)
            }
            Err(e) => fail(&e, args.json),
        },
        Command::Image(args) => match image::run(&args) {
            Ok(done) => {
                if args.json {
                    output::print(&output::image::image_json(&done), &done.warnings);
                } else {
                    output::print(&output::image::image_text(&done), &done.warnings);
                }
                installed(&done.install.outcome, args.json)
            }
            Err(e) => fail(&e, args.json),
        },
        Command::Status(args) => match query::status(&args) {
            Ok(status) => {
                if args.json {
                    output::print(&output::query::status_json(&status), &[]);
                } else {
                    output::print(&output::query::status_text(&status), &[]);
                }
                ExitCode::SUCCESS
            }
            Err(e) => fail(&e, args.json),
        },
        Command::List(args) => match query::list(&args) {
            Ok(listing) => {
                if args.json {
                    output::print(&output::query::list_json(&listing), &[]);
                } else {
                    output::print(&output::query::list_text(&listing), &[]);
                }
                ExitCode::SUCCESS
            }
            Err(e) => fail(&e, args.json),
        },
        Command::Owns(args) => match query::owns(&args) {
            Ok(owned) => {
                if args.json {
                    output::print(&output::query::owns_json(&owned), &[]);
                } else {
                    output::print(&output::query::owns_text(&owned), &[]);
                }
                if owned.unowned() {
                    ExitCode::from(exit::UNOWNED)
                } else {
                    ExitCode::SUCCESS
                }
            }
            Err(e) => fail(&e, args.json),
        },
        Command::Key(KeyCommand::Generate(args)) if args.pkcs11.is_some() => {
            match keys::generate_in_token(&args) {
                Ok(made) if args.json => {
                    output::print(&output::token_key_json(&made), &[]);
                    ExitCode::SUCCESS
                }
                Ok(made) => {
                    output::print(&output::token_key_text(&made), &[]);
                    ExitCode::SUCCESS
                }
                Err(e) => fail(&e, args.json),
            }
        }
        Command::Key(KeyCommand::Public(args)) => match keys::public(&args) {
            Ok(found) if args.json => {
                output::print(&output::token_key_json(&found), &[]);
                ExitCode::SUCCESS
            }
            Ok(found) => {
                output::print(&output::token_key_text(&found), &[]);
                ExitCode::SUCCESS
            }
            Err(e) => fail(&e, args.json),
        },
        Command::Key(KeyCommand::Generate(args)) => match keys::generate(&args) {
            Ok(made) if args.json => {
                output::print(&output::key_json(&made), &[]);
                ExitCode::SUCCESS
            }
            Ok(made) => {
                let warnings = output::key_warnings(&made);
                output::print(&output::key_text(&made), &warnings);
                ExitCode::SUCCESS
            }
            Err(e) => fail(&e, args.json),
        },
        Command::Repo(RepoCommand::Init(args)) => match repo::init(&args) {
            Ok(made) => {
                if args.json {
                    output::print(&output::repo::init_json(&made), &[]);
                } else {
                    output::print(&output::repo::init_text(&made), &[]);
                }
                ExitCode::SUCCESS
            }
            Err(e) => fail(&e, args.json),
        },
        Command::Repo(RepoCommand::Push(args)) => match repo::push(&args) {
            Ok(copied) => {
                if args.json {
                    output::print(&output::repo::push_json(&copied), &[]);
                } else {
                    output::print(&output::repo::push_text(&copied), &[]);
                }
                ExitCode::SUCCESS
            }
            Err(e) => fail(&e, args.json),
        },
        Command::Repo(RepoCommand::Grants(args)) => match repo::set_grants(&args) {
            Ok(granted) => {
                if args.json {
                    output::print(&output::repo::grants_json(&granted), &[]);
                } else {
                    output::print(&output::repo::grants_text(&granted), &[]);
                }
                ExitCode::SUCCESS
            }
            Err(e) => fail(&e, args.json),
        },
        Command::Repo(RepoCommand::Root(args)) => match repo::draft_root(&args) {
            Ok(drafted) => {
                if args.json {
                    output::print(&output::repo::drafted_json(&drafted), &[]);
                } else {
                    output::print(&output::repo::drafted_text(&drafted), &[]);
                }
                ExitCode::SUCCESS
            }
            Err(e) => fail(&e, args.json),
        },
        Command::Repo(RepoCommand::Targets(args)) => match repo::draft_targets(&args) {
            Ok(drafted) => {
                if args.json {
                    output::print(&output::repo::drafted_json(&drafted), &[]);
                } else {
                    output::print(&output::repo::drafted_text(&drafted), &[]);
                }
                ExitCode::SUCCESS
            }
            Err(e) => fail(&e, args.json),
        },
        Command::Repo(RepoCommand::Sign(args)) => match repo::sign(&args) {
            Ok(signed) => {
                if args.json {
                    output::print(&output::repo::signed_json(&signed), &[]);
                } else {
                    output::print(&output::repo::signed_text(&signed), &[]);
                }
                ExitCode::SUCCESS
            }
            Err(e) => fail(&e, args.json),
        },
        Command::Repo(RepoCommand::Apply(args)) => match repo::apply(&args) {
            Ok(applied) => {
                if args.json {
                    output::print(&output::repo::applied_json(&applied), &[]);
                } else {
                    output::print(&output::repo::applied_text(&applied), &[]);
                }
                ExitCode::SUCCESS
            }
            Err(e) => fail(&e, args.json),
        },
        Command::Repo(RepoCommand::Gc(args)) => match repo::gc(&args) {
            Ok(cleaned) => {
                if args.json {
                    output::print(&output::repo::gc_json(&cleaned), &[]);
                } else {
                    output::print(&output::repo::gc_text(&cleaned), &[]);
                }
                ExitCode::SUCCESS
            }
            Err(e) => fail(&e, args.json),
        },
        Command::Repo(RepoCommand::Verify(args)) => match repo::verify(&args) {
            Ok(verified) => {
                let warnings = verified.warnings();
                if args.json {
                    output::print(&output::repo::verify_json(&verified), &warnings);
                } else {
                    output::print(&output::repo::verify_text(&verified), &warnings);
                }
                ExitCode::SUCCESS
            }
            Err(e) => fail(&e, args.json),
        },
        Command::Repo(RepoCommand::Publish(args)) => match repo::publish(&args) {
            Ok(done) => {
                if args.json {
                    output::print(&output::repo::publish_json(&done), &[]);
                } else {
                    output::print(&output::repo::publish_text(&done), &[]);
                }
                ExitCode::SUCCESS
            }
            Err(e) => fail(&e, args.json),
        },
        Command::Show(args) => match show::run(&args) {
            Ok(shown) => {
                output::print(&shown, &[]);
                ExitCode::SUCCESS
            }
            Err(e) if args.json => {
                output::print(&output::error_json(&e), &[]);
                ExitCode::FAILURE
            }
            Err(e) => {
                output::print_error(&e);
                ExitCode::FAILURE
            }
        },
    }
}

/// The exit code of an install, `ordin install`'s or `ordin image`'s:
/// 6, with the solver's explanation unless the result is JSON, if the
/// request can't be met.
fn installed(outcome: &install::Outcome, json: bool) -> ExitCode {
    match outcome {
        install::Outcome::Installed { .. } => ExitCode::SUCCESS,
        install::Outcome::Unsolvable(why) => {
            if !json {
                output::print_unsolvable(why);
            }
            ExitCode::from(exit::UNSOLVABLE)
        }
    }
}

/// Prints a job, as JSON if asked.
fn shown(job: &ordin_api::Job, json: bool) {
    if json {
        output::print(&output::job_json(job), &[]);
    } else {
        output::print(&output::job_text(job), &[]);
    }
}

/// Prints an error, as JSON if asked, and fails with the code it gives
/// (`exit::of`).
/// Why the daemon found a request can't be met, if that is what `e` is.
fn unsolvable(e: &anyhow::Error) -> Option<&str> {
    e.chain()
        .find_map(|cause| match cause.downcast_ref::<ClientError>() {
            Some(ClientError::Refused(r)) if r.kind() == Some(ErrorKind::Unsolvable) => {
                Some(r.message.as_str())
            }
            _ => None,
        })
}

fn fail(e: &anyhow::Error, json: bool) -> ExitCode {
    if json {
        output::print(&output::error_json(e), &[]);
    } else {
        output::print_error(e);
    }
    ExitCode::from(exit::of(e))
}
