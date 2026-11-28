# ordin-sign

Package signatures with plain Ed25519 keys, so air-gapped and hobby use works without any service, and keyless signatures: sigstore bundles, read and verified offline (ORD-141). Layer 1 (infrastructure), licensed MIT OR Apache-2.0.

[`FORMAT.md`](FORMAT.md) is the reference for every format here (CC-BY-4.0).

- `SecretKey::generate` makes a key from the operating system's random bytes, and `SecretKey::sign` signs a package's identity, the BLAKE3 digest of its manifest. Signing never changes the manifest.
- `Signature::from_bytes` reads a signature and checks that it verifies, with Ed25519's strict rules, so every `Signature` value verifies. Whether its key is trusted is the caller's question.
- `PublicKey` is written `ed25519:` and 64 hex digits, and is its own identity. Weak keys are refused.
- `PublicKeyFile` is the one-line public key file. `SecretKeyFile` is the secret key file: canonical JSON, with the secret encrypted by XChaCha20-Poly1305 under a key Argon2id derives from a passphrase, or in the clear when made without one. Reading a key file refuses Argon2 costs beyond fixed limits, so a hostile file can't exhaust memory.

- `Bundle::from_bytes` reads a keyless signature over one package: a sigstore bundle of format 0.3 in canonical JSON, holding a message signature over that package's message and a Fulcio certificate naming an identity and an OIDC issuer. `Bundle::verify` checks it against a `TrustedRoot` (Sigstore's public-good one, embedded, or a `trusted_root.json`): the certificate chain at the logged time, its timestamp, the transparency log's proof and the signature, and, with a `Pin`, exactly that identity and issuer. It uses `sigstore-verify`, with no network.

Secrets, derived keys and passphrases are cleared from memory when dropped, and `Debug` never shows them. Nothing here reads or writes files, and no input makes it panic: every parser has a fuzz target.

The cryptography comes from RustCrypto, `ed25519-dalek` and, for sigstore, `sigstore-verify` with `aws-lc-rs`, wrapped here so it can be replaced.
