# ordin-cache

The site cache (ORD-330). Layer 2 (engine), licensed GPL-3.0-or-later.

`Cache` serves public repositories over HTTPS, at `/NAME/PATH`, fetching each file from its repository once through `ordin-fetch` and keeping it. Hosts list it as a mirror, so it needs no trust: they check what it gives them as they check any mirror. A file named by a digest is checked against that name before it is given or kept, metadata is kept as fetched, and the timestamp only for a minute. `serve` runs the server, on `hyper` over `tokio-rustls`, TLS 1.3 only, with limits on connections and slow clients; `tls_files` reads its certificate and key, refusing a key others can read. The rules are in `ordin-repo`'s [`FORMAT.md`](../ordin-repo/FORMAT.md), under Caches.

`ordind` never links it. The program is `ordin-repo cache serve`, in `ordin-repo-bin`.

The tests run the cache in front of `ordin-fetch`'s test server, and ask it as `ordin-fetch` and as a plain HTTPS client would. `ordin`'s tests verify and install through it.
