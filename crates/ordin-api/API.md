<!-- SPDX-License-Identifier: CC-BY-4.0 -->
<!-- SPDX-FileCopyrightText: 2026 The Ordin Authors -->

# The Ordin daemon's API, version 1

`ordind` answers JSON-RPC 2.0 over the Unix stream socket `/run/ordin/ordind.sock`. The `ordin-api` crate is its reference in Rust. This document is for clients in other languages.

[`schema.json`](schema.json) describes every message as a JSON Schema (2020-12). Each release has it as `ordin-api-<version>.schema.json`. Its root takes any line on the socket, and its `$defs` hold the parts:

| Definition | What it describes |
| --- | --- |
| `Request`, `Reply`, `Failure`, `Update` | The four kinds of message |
| `v1.status.params`, `v1.status.result` | A method's parameters and its result; every method has both |
| `Job`, `Status`, `Packages`, `Error` and others | The types they share |

It describes the daemon of its own release. A newer one may send more, so don't refuse a message only because the schema doesn't know a field, a kind of error or a kind of job result. The schema can't say everything: a text ID's limit is 128 bytes, not characters.

Until the first release that says otherwise, version 1 may still change.

## Messages

Each message is one JSON object on one line, in UTF-8, ended by a newline (`\n`).

```
→ {"jsonrpc":"2.0","id":1,"method":"v1.list","params":{"generation":4}}
← {"jsonrpc":"2.0","id":1,"result":{"generation":4,"packages":[],"root":"/"}}
```

A request has exactly these fields:

| Field | Value |
| --- | --- |
| `jsonrpc` | `"2.0"` |
| `id` | An integer within ±(2^53-1), or a text of at most 128 bytes. The reply repeats it. |
| `method` | A method's name |
| `params` | An object. It can be left out if the method needs no parameter. |

The daemon is stricter than JSON-RPC 2.0:

- **Every request needs an `id`.** A notification from a client is refused, because its sender would never learn that it failed.
- **No batches.** Send one request per line. Many can be sent without waiting; they are answered one at a time, in order.
- **No unknown fields, no repeated keys, and no numbers with a fraction or exponent.** A misspelt parameter is an error, not ignored.

The daemon sends two kinds of message: replies, which have an `id`, and updates, which have a `method` and no `id`. An update can arrive between any two replies. **Ignore fields you don't know:** the daemon may add some without changing the version.

## Who may call what

The kernel tells the daemon which user connected, and from which process. Anyone may call the methods that read. A job can be seen and cancelled by the user who started it, and by root.

Root may call the methods that change the system. For anyone else the daemon asks polkit, which has an action for each of them:

| Method | Action | Details a rule can look up |
| --- | --- | --- |
| `v1.gc` | `com.ordinpm.gc` | `keep`, a number, and `dry_run`, `true` or `false`: what would be done, with defaults filled in |
| `v1.apply` | `com.ordinpm.apply` | `plan`, the plan's digest |

By default each action needs an administrator's password, every time. Such a call is refused with `authorization_required`, unless it has `"interactive": true`: polkit then asks for the password through the agent in the caller's session.

- **Send `interactive` only if a person is there,** and tell them that a prompt is open. They have two minutes.
- **Keep the connection whole while you wait.** Closing it, or only its sending side, closes the prompt. Requests sent meanwhile are answered afterwards.
- **A user has one prompt at a time.** A second is refused with `authorization_required`.
- **If polkit isn't there, doesn't answer within 10 seconds or fails, the answer is `forbidden`,** and the message says why. Root isn't affected.

A system's own rule can decide otherwise. This one, in a file such as `/etc/polkit-1/rules.d/50-ordin.rules`, lets members of the group `operators` see what a collection would remove, without a password:

```js
polkit.addRule(function(action, subject) {
    if (action.id == "com.ordinpm.gc" && action.lookup("dry_run") == "true"
        && subject.isInGroup("operators")) {
        return polkit.Result.YES;
    }
});
```

Always look at `action.id` first: a rule without it decides about every action on the system.

## Methods

| Method | Parameters | Result | Who |
| --- | --- | --- | --- |
| `v1.version` | None | `version`, and `methods`, every method's name | Anyone |
| `v1.status` | None | What `ordin status --json` prints | Anyone |
| `v1.list` | `generation`, optional: the current one if left out | What `ordin list --json` prints | Anyone |
| `v1.gc` | `keep`, optional: how many of the newest generations to keep, besides those a ref names (3 if left out). `dry_run`, optional: only say what would be removed. `interactive`, optional: whether someone is there to give a password. | A job | Root, or whoever polkit allows |
| `v1.plan` | One key: `install`, a list of dependency expressions, at least one; `remove`, a list of installed packages, at least one; or `update`, a list of installed packages, none for all of them | A plan, kept for an hour (see Plans) | Anyone |
| `v1.apply` | `plan`: the digest `v1.plan` gave. `interactive`, optional: whether someone is there to give a password. | A job (see Applying a plan) | Root, or whoever polkit allows |
| `v1.job.list` | None | `jobs`: every job the caller may see, oldest first | Anyone |
| `v1.job.watch` | `job` | The job | Its owner, or root |
| `v1.job.cancel` | `job` | The job | Its owner, or root |

## Jobs

A change runs as a job. The method that starts one answers at once with the job, always `running`, and the connection then gets an update each time it changes, until it ends:

```
→ {"jsonrpc":"2.0","id":2,"method":"v1.gc","params":{}}
← {"jsonrpc":"2.0","id":2,"result":{"job":"5f…","state":"running",…}}
← {"jsonrpc":"2.0","method":"v1.job.update","params":{"job":"5f…","state":"running","stage":"reading",…}}
← {"jsonrpc":"2.0","method":"v1.job.update","params":{"job":"5f…","state":"done","result":{"gc":{…}},…}}
```

| Field | Value |
| --- | --- |
| `job` | Its ID: 32 lowercase hex digits, never used again |
| `method` | The method that started it |
| `owner` | The numeric user ID of who started it |
| `state` | `running`, `done`, `failed` or `cancelled` |
| `stage` | What it is doing while it runs, for people. For `v1.gc`: `starting`, `waiting` (for another program to let go of the store), `reading`, `removing`, or `cancelling`. For `v1.apply`: `starting`, `waiting`, `checking`, `opening` (the repository), `fetching`, `taking in` (the files fetched), `composing`, `staging`, or `cancelling`. Otherwise null. |
| `cancellable` | Whether it can still be cancelled |
| `result` | If `done`, what it did, under a name for what it was. For `v1.gc`, `gc` holds what `ordin gc --json` prints. For `v1.apply`, `apply` holds `plan`, the plan's digest; `generation` and `record`, the number of the generation staged and its record's digest; and `packages`, `files` and `bytes`, how many packages were taken from the repository and how many file objects, of how many bytes, were added. Otherwise null. |
| `error` | If `failed`, why. Otherwise null. |

- **An update has the whole job, not what changed.** Stages that pass quickly may not be sent, but the end always is, if the reply said `running`. `v1.job.watch` on a job that has ended answers with how it ended, and no update follows.
- **A job doesn't need its client.** If the connection is lost, the job goes on. Connect again and call `v1.job.watch`; `v1.job.list` finds the job if its ID was lost too.
- **One job runs at a time.** Another change is refused with `busy`, which names the running job. It isn't queued: it would meet a system other than the one its caller saw.
- **Cancelling works until the job starts to change things.** A cancelled job has changed nothing. `v1.job.cancel` answers before the job has ended. Wait for its end, because a job that only reads may be `done` before it notices.
- **Finished jobs are remembered for 10 minutes,** the last 32 of them, in memory. A daemon that restarts has forgotten them.

## Plans

`v1.plan` works out what a change would do to the generation installed now, and changes nothing on the system but the trusted state of its repositories, which only moves forward. It reads the host's repositories from `/etc/ordin/repository.toml` (see `ordin-config`'s `REPOSITORY.md`); a caller never names one. It reads the repository, checks it as a host must, and solves the request in the daemon's sandboxed helpers, so it may take minutes. One plan is made at a time; a second waits its turn.

```
→ {"jsonrpc":"2.0","id":3,"method":"v1.plan","params":{"install":["nginx"]}}
← {"jsonrpc":"2.0","id":3,"result":{"digest":"blake3:…","plan":{…},"signers":[…],"updates":[],"passed_over":[]}}
```

- **install** asks for what the installed generation asks for, and the new expressions besides.
- **remove** drops each requirement that is a removed package alone. If what stays still needs a package, the plan is refused with `still_needed`, naming it.
- **update** asks for the same as before, preferring the installed version of each package but those named, or of none if no package is named.

What is installed is preferred in every plan, so only what must change does. What packages recommend is wanted.

| Field | Value |
| --- | --- |
| `digest` | The plan's identity: the BLAKE3 digest of its canonical JSON |
| `plan` | The plan, as `ordin-plan`'s `PLAN.md` describes it: the request, the generation it starts from, the new lock, the changes, the repositories' role versions and snapshots it was checked against, and when it expires |
| `signers` | `manifest` and `signer`: who signed each package the new lock holds |
| `updates` | `name`, `version`, `package` and `from_updates_repository`: the updates offered of the packages chosen, which no plan takes yet |
| `passed_over` | `mirror` and `why`: each mirror passed over |

The daemon keeps each plan in memory for the hour it is good for, the last 32 of them. A daemon that restarts has forgotten them.

## Applying a plan

`v1.apply` stages the generation a plan makes, while the system keeps running: nothing changes on the running system, and the generation it runs stays as it was. It takes only a plan's digest, and only a plan this daemon made, once.

```
→ {"jsonrpc":"2.0","id":4,"method":"v1.apply","params":{"plan":"blake3:…"}}
← {"jsonrpc":"2.0","id":4,"result":{"job":"7a…","method":"v1.apply","state":"running",…}}
← {"jsonrpc":"2.0","method":"v1.job.update","params":{"job":"7a…","state":"done","result":{"apply":{"generation":4,…}},…}}
```

- **The plan is checked before anyone is asked for a password.** It must be kept and not have expired (`no_such_plan`). The repository in `/etc/ordin/repository.toml` must be the plan's, and the generation it starts from must still be current (`plan_stale`). No generation may be staged already (`already_staged`).
- **A plan is applied once.** It is forgotten as its job starts, whatever then happens to the job: if the job fails or is cancelled, plan again. A plan that couldn't start, because another change runs or polkit said no, is still kept.
- **The repository is read again,** in the daemon's sandboxed helpers. Its snapshot must still be the plan's, by name and index digest; else the job fails, and you plan again. Each package must carry exactly the signatures the plan lists. Only what the store lacks is fetched, and every object and file is checked against the digest that names it before the store takes it.
- **A package whose `check` or `pre-apply` hooks would have to run is refused,** naming it, until a version of Ordin can run them.
- **It can be cancelled until it begins to stage.** What it added until then is only objects that nothing refers to, which `v1.gc` removes.
- **Staged is not running.** The job points `refs/staged` at the new generation; `/etc` isn't touched, and nothing switches to the generation yet.

## Errors

`error.code` and `error.data.kind` say the same, for programs. `error.message` is for people, and may change.

| Code | Kind | Meaning |
| --- | --- | --- |
| -32700 | `parse` | The line isn't strict JSON |
| -32600 | `invalid_request` | The line isn't a request, or is too long |
| -32601 | `method_not_found` | There is no such method |
| -32602 | `invalid_params` | The method doesn't take these parameters |
| -32603 | `internal` | The daemon failed in a way it shouldn't |
| 1 | `forbidden` | The caller may not do this |
| 2 | `busy` | Another change is running; `error.data.job` is its ID |
| 3 | `no_such_job` | There is no such job, or it is someone else's |
| 4 | `not_cancellable` | The job has begun to change things, or has ended |
| 5 | `no_such_generation` | There is no such generation, or none is current |
| 6 | `failed` | The system couldn't be read |
| 7 | `too_large` | The reply would be longer than a line may be |
| 8 | `too_many_connections` | Too many connections, in all or from this user |
| 9 | `stopping` | The daemon is stopping; connect again |
| 10 | `authorization_required` | The caller may do this once a password is given, and none was: `interactive` wasn't sent, nobody answered in time, or there is no agent to ask with |
| 11 | `unsolvable` | What was asked can't be had from what the repository offers; the message says why |
| 12 | `not_installed` | A package named isn't installed |
| 13 | `still_needed` | A package asked to be removed is needed by what stays |
| 14 | `misconfigured` | The host's configuration in `/etc/ordin` is missing, isn't safe to trust, or isn't what it must be |
| 15 | `rolled_back` | The repository offered metadata older than the host has trusted, and a host never goes back |
| 16 | `no_such_plan` | There is no such plan: it was never made here, has expired or been applied, or the daemon has restarted since. Plan again. |
| 17 | `plan_stale` | The system or its repository isn't as it was when the plan was made. Plan again. |
| 18 | `already_staged` | A generation is staged already; the message names it |

`id` is null if the request was too broken to have one, and for `too_many_connections`, which is sent before any request is read.

## Limits

| What | Limit | If passed |
| --- | --- | --- |
| A request | 64 KiB, 1,024 JSON values | Refused. One too long also ends the connection. |
| A message from the daemon | 4 MiB | `too_large` |
| Connections | 8 for each user and 48 in all; root has 16 of its own | `too_many_connections`, then closed |
| Time between requests | 60 seconds, unless the connection follows a running job | Closed |
| Time for a request to arrive | 10 seconds from its first byte | Closed |
| Time for the client to read a message | 30 seconds | Closed |
| Time to give a password | 2 minutes | `authorization_required` |
| Time for each of a plan's helpers | 10 minutes | `failed` |
| Time for each of an apply's helpers | 2 hours | The job fails |

The daemon exits when nobody needs it, and systemd starts it again for the next connection. A client notices nothing.
