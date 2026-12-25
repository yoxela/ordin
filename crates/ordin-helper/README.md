# ordin-helper

The unprivileged, sandboxed helper that does Ordin's risky work. Layer 3 (program), licensed GPL-3.0-or-later.

`ordind` starts it as `ordin-helper --role NAME`, as the `ordin-helper` user, with one end of a socket pair as its standard input (ORD-420). It reads its start message, checks it against the role, confines itself with `ordin-sandbox` (namespaces, an empty root, no capabilities, resource limits, Landlock and a seccomp filter), and says it is ready before it reads anything else. The protocol is described in `ordin-helper-api`.

Its roles come with the stories that use them. With plans (ORD-430): `fetch`, the transport, in the network kind of sandbox; `verify`, a repository checked as a host checks it, writing only into a scratch copy of the trusted state, with no network; and `solve`, a request resolved against the candidates `verify` found, reaching nothing else. Unpack comes with apply (ORD-431), the `/etc` merge with ORD-530, and payload identification with ORD-841. It refuses a start for any other role.
