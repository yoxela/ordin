# ordin-helper-api

How `ordind` starts its sandboxed helpers, and talks to them (ORD-420). Layer 1 (infrastructure), licensed GPL-3.0-or-later.

`ordind` starts `ordin-helper --role NAME` as the `ordin-helper` user, with one end of a Unix socket pair as its standard input. The first message names the role, how the helper is to be confined and how much it may use, and carries the descriptors it is handed. The helper confines itself with `ordin-sandbox` before it reads anything else, then says it is ready, and the role's own messages follow. The helper refuses any descriptor it wasn't handed, so `ordind` calls `ordin_sandbox::close_on_exec_above_stdio` when it starts (ORD-430), and no descriptor it inherited reaches a helper.

Each message is a frame: four bytes giving the length, big-endian, then that many bytes of JSON. Descriptors travel with a frame's first byte, as `SCM_RIGHTS`. Whatever a helper sends is untrusted: a frame is refused past its size limit, a message with a field that isn't known is refused, and so are descriptors that weren't asked for.

The roles themselves come with the stories that use them: `fetch`, `verify` and `solve` with plans (ORD-430), unpack with apply (ORD-431), the `/etc` merge with ORD-530, and payload identification with ORD-841. Each role's messages are in a module of its own: `fetch`, `verify` and `solve`. `Session::new` makes a helper's session over any socket, which confines nothing, so that a role can be served in a test's own process; `verify::relay` passes the verify helper's fetches to a fetch helper, for `ordind` and tests alike.
