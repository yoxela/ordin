# ordin-sandbox

Namespaces, Landlock and seccomp setup, shared by Ordin's helpers, builds and scripts. Layer 1 (infrastructure), licensed GPL-3.0-or-later.

`enter` confines the process that calls it, which must have one thread, no capabilities and no root among its user or group IDs. A `Profile` names one of three kinds:

- **Compute** reaches nothing but the descriptors it was handed.
- **Network** may connect to named TCP ports, over IPv4 or IPv6, and read named paths.
- **Write into** may make, write and remove files beneath one directory it was handed, and nothing else.

In order, it refuses descriptors it wasn't told of; makes new user, mount, IPC, UTS and cgroup namespaces, and a network namespace unless the kind is network; pivots into an empty, read-only root (except for network, which Landlock narrows); drops every capability; sets limits on memory, open files and file size, with no core files; and marks the process not dumpable, with no new privileges. Then it applies Landlock, which must be enforced in full at ABI 6 (Linux 6.12), and a seccomp filter that kills the process for any call it doesn't allow.

Because a stray descriptor is refused, whatever starts confined processes first calls `close_on_exec_above_stdio`, which marks every descriptor above standard error close-on-exec, so none it inherited reaches them. It is this crate's one use of `unsafe`: a `close_range` call that only sets a flag and closes nothing.

The tests in `tests/confine.rs` run without libtest's harness, because a process with more than one thread can't make a user namespace: the test binary runs itself again as each confined process. They skip where the sandbox can't be entered, unless `ORDIN_TEST_SANDBOX_REQUIRED` is set, as CI sets it. They mark inherited descriptors close-on-exec first, since a test runner may leave some open.
