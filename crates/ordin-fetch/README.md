# ordin-fetch

HTTPS and OCI transport: mirrors, failover, caching and range requests. Layer 1 (infrastructure), licensed GPL-3.0-or-later.

`Remote` fetches a repository's files over HTTPS (ORD-320) from one or more mirrors, none of them trusted: whoever asks for a file gives the check it must pass. It tries the fastest mirror first and the next on any error, continues an interrupted file with a range request, and fetches several files at once, with limits on size, time and memory. `Remote::metadata` is the fetcher `ordin-tuf` takes for one mirror's metadata. How a client uses mirrors is in `ordin-repo`'s [`FORMAT.md`](../ordin-repo/FORMAT.md), under Clients. OCI registries come with ORD-321.

The tests run against `tests/server`, a small HTTPS server with a CA of its own that can drop, stall, trickle or falsify its answers. `ordin-repo` and `ordin` use it too.
