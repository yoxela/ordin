# ordin-helper

The unprivileged, sandboxed helper that does Ordin's risky work. Layer 3 (program), licensed GPL-3.0-or-later.

`ordind` starts it as `ordin-helper --role NAME`, as the `ordin-helper` user, with one end of a socket pair as its standard input (ORD-420). It reads its start message, checks it against the role, confines itself with `ordin-sandbox` (namespaces, an empty root, no capabilities, resource limits, Landlock and a seccomp filter), and says it is ready before it reads anything else. The protocol is described in `ordin-helper-api`.

It has no roles yet, and refuses every start. Solve and fetch come with plans (ORD-430), unpack with apply (ORD-431), the `/etc` merge with ORD-530, and payload identification with ORD-841.
