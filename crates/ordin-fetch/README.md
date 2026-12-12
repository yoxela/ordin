# ordin-fetch

HTTPS and OCI transport: mirrors, failover, caching and range requests. Layer 1 (infrastructure), licensed GPL-3.0-or-later.

`Remote` fetches a repository's files over HTTPS (ORD-320) from one or more mirrors, none of them trusted: whoever asks for a file gives the check it must pass. It tries the fastest mirror first and the next on any error, continues an interrupted file with a range request, and fetches several files at once, with limits on size, time and memory. `Remote::metadata` is the fetcher `ordin-tuf` takes for one mirror's metadata. How a client uses mirrors is in `ordin-repo`'s [`FORMAT.md`](../ordin-repo/FORMAT.md), under Clients.

**Registries** (ORD-321). A mirror may also be a repository in an OCI registry, `oci://HOST/NAME`. Each `Want` says where its file is on a web server (`path`) and in a registry (`place`): the tag of an image, and a blob of it or a chunk in one of its packs, which is fetched by range. `Target` is a registry to write to: it uploads blobs the registry lacks, streamed from pieces, and tags images. Both get a token from the registry's token service when it asks for one. Credentials go only to the registry and that service, and tokens only to the registry. The layout is in the same [`FORMAT.md`](../ordin-repo/FORMAT.md), under OCI registries.

The tests run against `tests/server`, a small HTTPS server with a CA of its own that can drop, stall, trickle or falsify its answers. `tests/fake` is an OCI registry on that server. `ordin-repo` and `ordin` use both too. `scripts/registry/test.sh` runs a push and a check against the CNCF's registry, a real one; CI's `registry` job does so on every pull request.
