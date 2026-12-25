# muse-ai-connector-pq

Clean-room rewrite of the Muse connector idea with one non-negotiable rule:
**session material (cookies, tokens) is never stored or transmitted in
plaintext, on any machine, on any wire, at any time.**

The original concept drives the Muse web app from persistent Chrome profiles
and copies account cookies between machines. That copy step is exactly where
an attacker steals everything. This rewrite replaces it with hybrid
post-quantum end-to-end encryption between pinned machine identities.

## Cryptography

| Layer | Choice | Why |
|---|---|---|
| Key establishment | **X25519 + ML-KEM-1024** (FIPS 203, NIST category 5) | Hybrid: both components must fall. ML-KEM-1024 defeats harvest-now-decrypt-later quantum attacks; X25519 keeps classical security if ML-KEM ever weakens. |
| Key derivation | HKDF-SHA-512 over both shared secrets + transcript hash | Binds the key to the exact header and recipient keys. |
| Bulk encryption | XChaCha20-Poly1305, random 24-byte nonce, header as AAD | Any header tampering fails authentication. |
| Sender authentication | **ML-DSA-87** (FIPS 204, category 5) signature over header + ciphertext | A relay or hub cannot forge or re-address an envelope. |
| Replay protection | Timestamp inside the signed header, 10-minute default window | Captured envelopes expire. |
| Vault at rest | scrypt (N=2^17, r=8, p=1) passphrase wrap + XChaCha20-Poly1305 entries, mode 0600, atomic writes | Disk theft yields ciphertext only. Entry names are AAD, so entries cannot be swapped. |

Primitives come from the audited, dependency-light
[noble](https://paulmillr.com/noble/) family
(`@noble/post-quantum`, `@noble/curves`, `@noble/ciphers`, `@noble/hashes`).
No home-grown cryptography.

## Quick start

```sh
npm install
npm test            # 10 tests: roundtrip, tamper, forgery, replay, vault

# On each machine: create an identity, pin the fingerprint out of band.
node src/cli.mjs keygen ~/.muse-bridge-pq/identity.json
node src/cli.mjs export-public ~/.muse-bridge-pq/identity.json > my-public.json

# Machine A seals session material for machine B (stdin, never argv):
cat cookies.json | node src/cli.mjs seal identity-a.json public-b.json cookie-sync > envelope.json

# Machine B opens it, requiring A's pinned public bundle:
node src/cli.mjs open identity-b.json public-a.json cookie-sync < envelope.json

# Encrypted vault at rest:
export MUSEBRIDGE_PASSPHRASE='...'   # or a secret manager
node src/cli.mjs vault-init vault.json
cat cookies.json | node src/cli.mjs vault-put vault.json muse-cookies
node src/cli.mjs vault-get vault.json muse-cookies
```

## Threat model

Protected against:

- Network attacker, malicious relay/hub, cloud snapshot or backup theft:
  only PQ-encrypted envelopes and vault ciphertext exist outside process memory.
- Harvest-now-decrypt-later: ML-KEM-1024 (category 5) protects recorded
  traffic against a future cryptographically relevant quantum computer.
- Envelope forgery, re-addressing, context confusion (cookie-sync replayed as
  tool-call), and replay outside the timestamp window: ML-DSA-87 signatures,
  AAD binding, context strings, expiry.
- Disk theft of the vault or identity files: 0600 permissions, scrypt-wrapped
  vault key. Identity secret keys still need OS-level protection (full-disk
  encryption, hardware keystore) — see SECURITY.md.

Not protected against (no software can fix these):

- A compromised endpoint while unlocked: plaintext exists in memory by design.
- The Muse service itself seeing your prompts: it is the provider.
- Account-level risks of automating a web app or rotating accounts: that is a
  terms-of-service question, not a cryptography question. Use your own
  accounts, within the provider's rules.

## Status

v0.2.0: cryptographic core (machine identities, sealed envelopes, encrypted
vault) plus the bridge layer (`src/bridge.mjs`, ACP-like JSON-RPC 2.0 over
stdio, sessions sealed end to end with `chat` / `tool-call` / `cookie-sync`
contexts, pinned peers only, no plaintext on the wire or in logs), CI on
Node 22/24, an operations guide (`docs/OPERATIONS.md`) and a published
adversarial audit (`audits/`). 100 tests green, including 76 adversarial
attack tests. Known open design items from the audit: identity secret keys
are protected by file permissions only (encrypted identity file planned),
vault rollback detection and forward secrecy are proposed for v0.3. No real
Muse account is connected by this code; the prompt handler is a hook.
Clean-room implementation written from the public concept; no code copied
from the original project.

Licence: Apache-2.0.
