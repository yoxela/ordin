# ordin-helper

The unprivileged, sandboxed helper that does Ordin's risky work. Layer 3 (program), licensed GPL-3.0-or-later.

`ordind` starts it as `ordin-helper --role NAME`, as the `ordin-helper` user, with one end of a socket pair as its standard input (ORD-420). It reads its start message, checks it against the role, confines itself with `ordin-sandbox` (namespaces, an empty root, no capabilities, resource limits, Landlock and a seccomp filter), and says it is ready before it reads anything else. The protocol is described in `ordin-helper-api`, each role's messages in a module of its own there.

## Roles

With plans (ORD-430), three roles resolve a request against a remote repository:

- `fetch`, in the network kind of sandbox: the transport. It reads files and TUF metadata from a repository's mirrors and writes each into a memfd `ordind` hands it. It holds no keys and no trusted state; it checks only that a file has the digest asked for and is no larger than it may be. What the repository's own URL is told comes as descriptors with its setup, and no mirror is told it.
- `verify`, writing into one directory, with no network: the repository checked as a host checks it, from the root its pin names, into a scratch copy of the trusted state. Every file it needs it asks `ordind` for, which asks a fetch helper and hands the file back sealed. It writes the candidates a request reaches, and checks the lock the solve helper gives before anything believes it. It reads an updates repository too, through a fetch helper of its own that holds no login.
- `solve`, in the compute kind of sandbox: one request resolved against the candidates `verify` wrote, reaching nothing else. It writes the lock, or why there is none.

Unpack comes with apply (ORD-431), the `/etc` merge with ORD-530, and payload identification with ORD-841. It refuses a start for any other role.

## Tests

Each role is tested twice over:

- **In the test process** (the unit tests, `src/serving.rs`): the role is served on a thread over a socket pair, through `ordin_helper_api::Session::new`, with the test as `ordind`. The fetch role reads from the HTTPS test server, and the verify role from repositories the test reads from their directories. These run anywhere, and they are what coverage counts: a confined helper can't write its coverage profile. They test every refusal a role makes.
- **Confined** (`tests/roles.rs`): the real program, started as `ordind` starts it, through real fetch helpers. These need a kernel that can confine helpers, Linux 6.12 with user namespaces allowed; elsewhere each case is skipped with a note, unless `ORDIN_TEST_SANDBOX_REQUIRED` is set, as CI sets it. Run as root, the helpers start as `nobody`, so `ORDIN_TEST_HELPER` names a copy of the program `nobody` may run.

What only a confined helper runs, the verify role's `run` that makes its temporary directory and the confinement itself, is proved by the confined tests and by mutation testing in CI, which runs them. The repositories both kinds of test publish are in `tests/fixture`.
