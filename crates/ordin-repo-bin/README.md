# ordin-repo-bin

The `ordin-repo` program. Layer 3 (program), licensed GPL-3.0-or-later.

Its one command is `ordin-repo cache serve`, the site cache (ORD-330), on `ordin-cache`:

```
ordin-repo cache serve --dir DIR --listen ADDRESS:PORT --tls-cert FILE --tls-key FILE \
    --upstream NAME=URL [--upstream NAME=URL …] [--max-size SIZE] [--json]
```

It runs until `SIGTERM` or `SIGINT`, never as root, and logs each fetch from a repository on standard error. Publishing is `ordin repo` in the `ordin` CLI.
