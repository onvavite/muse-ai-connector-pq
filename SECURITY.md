# Security policy

## Rules this codebase enforces

1. Session material is never written to disk in plaintext. The vault file and
   every sync envelope contain ciphertext only (verified by tests).
2. Secrets are never accepted on the command line (visible in process
   listings) and never printed or logged.
3. Every envelope is signed (ML-DSA-87) and bound to sender, recipient,
   context and timestamp. Unsigned, mis-signed, stale or re-addressed
   envelopes are rejected.
4. Hybrid key establishment: X25519 + ML-KEM-1024. Recorded traffic stays
   protected against a future quantum attacker as long as ML-KEM-1024 holds,
   and against a classical attacker even if ML-KEM weakens.
5. Identity and vault files are created mode 0600 and written atomically.

## Operator responsibilities

- Pin peer fingerprints out of band before first sync. Encryption to an
  unpinned key is encryption to whoever handed you that key.
- Protect identity secret keys with full-disk encryption and, where
  available, an OS keystore or hardware token. Anyone holding a machine's
  secret identity can decrypt envelopes addressed to it and sign as it.
- Use a long vault passphrase from a password manager. scrypt slows guessing;
  it does not rescue a weak passphrase.
- Rotate identities if a machine is lost, and re-seal session material to the
  new identity. Old envelopes remain decryptable by the old key forever.
- Automate only your own accounts and respect the provider's terms.

## Reporting

Open a private security advisory on the GitHub repository. Do not include
real cookies, tokens, identity files or passphrases in any report.
