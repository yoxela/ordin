# ordin-keyless

Keyless signing (ORD-141): a sigstore bundle over a package, from a CI job's OIDC identity, through Fulcio and Rekor. Layer 1 (infrastructure), licensed GPL-3.0-or-later.

- **`sign(message, token, email)`** gets a certificate from Fulcio for a key that lives only in memory, signs the package's message (`ordin-signature 1 package blake3:…`, the message plain keys sign) and records the signature in Rekor, Sigstore's public transparency log. It returns the bundle as canonical JSON, with the identity and issuer the token named. `ordin-sign` reads and verifies it, offline.
- **The token** comes from the CI environment (`Token::Ambient`: GitHub Actions with `id-token: write`, GitLab CI, Buildkite and others), or from the caller (`Token::Jwt`). There is no interactive login.
- **An identity in Rekor is public and permanent.** A CI token names the workflow that ran; a person's token names their email address. `check_token` refuses a token with an email claim unless the caller passes `Email::Publish`, and refuses an expired one. A token is never shown by `Debug`.
- **The instance** is Sigstore's public-good one, at the addresses `sigstore-sign` embeds, over HTTPS (rustls). This is the only Ordin crate that talks to it.
