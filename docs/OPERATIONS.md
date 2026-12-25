# Operations guide

How to run `muse-ai-connector-pq` day to day without defeating its own
cryptography. The core rule never changes: **session material (cookies,
tokens) exists in plaintext only in memory, only while in use.** Everything on
disk and everything on the wire is ciphertext.

Prerequisites: Node 22 or later, `npm ci` in the checkout, full-disk
encryption on every machine that holds an identity or a vault.

## 1. Generate one identity per machine

Every machine gets its **own** identity. Never copy an identity file to a
second machine: a shared identity means a shared blast radius, no way to tell
machines apart, and no way to revoke one without revoking all.

```sh
mkdir -p ~/.muse-bridge-pq
chmod 700 ~/.muse-bridge-pq
node src/cli.mjs keygen ~/.muse-bridge-pq/identity.json
node src/cli.mjs export-public ~/.muse-bridge-pq/identity.json \
  > ~/.muse-bridge-pq/my-public.json
node src/cli.mjs fingerprint ~/.muse-bridge-pq/identity.json
```

- `identity.json` contains the secret keys. It is created mode `0600`. Keep
  it that way; verify after any restore or copy: `ls -l` must show
  `-rw-------`.
- `my-public.json` is the public bundle. It is safe to share, but its
  **authenticity** is what matters, which is what fingerprint pinning is for.
- Record, in your password manager or an offline note, which fingerprint
  belongs to which machine and when it was created.

## 2. Pin fingerprints out of band

Encryption to an unpinned key is encryption to whoever handed you that key.
Before the first sync between two machines, verify each other's fingerprint
through a channel an attacker on the sync path cannot alter: reading it aloud
in person or on a call, a photo of the screen, or a previously trusted
messaging thread.

```sh
# On machine B, after receiving A's public bundle by any transport:
node src/cli.mjs fingerprint public-a.json
# Compare, character by character, with the fingerprint A showed you
# out of band. Only then keep public-a.json as the pinned bundle.
```

- Store pinned public bundles read-only where practical, and treat any
  unexpected change to a pinned bundle as an incident, not an update.
- A fingerprint change is legitimate only during a planned rotation
  (section 4), announced out of band before it happens.
- The CLI refuses envelopes from an unexpected sender and envelopes not
  addressed to this machine, but it can only enforce the bundle you pinned.
  Pinning is the trust decision; everything after it is mechanics.

## 3. Daily use

Seal on the sending machine, open on the receiving one. Secrets travel via
stdin, never via command-line arguments (argv is visible in process
listings) and never via shell history.

```sh
# Machine A
cat cookies.json | node src/cli.mjs seal \
  ~/.muse-bridge-pq/identity.json public-b.json cookie-sync > envelope.json

# Machine B (within the 10-minute replay window)
node src/cli.mjs open \
  ~/.muse-bridge-pq/identity.json public-a.json cookie-sync < envelope.json
```

- Use the exact context string for the purpose (`cookie-sync`, `tool-call`,
  `chat`). An envelope sealed for one context cannot be opened as another.
- Envelopes expire after 10 minutes by default. A stale envelope is rejected:
  re-seal, do not widen the window to make an old capture work.
- Store session material at rest only in the vault:

```sh
export MUSEBRIDGE_PASSPHRASE='...'   # from your password manager
node src/cli.mjs vault-init ~/.muse-bridge-pq/vault.json
cat cookies.json | node src/cli.mjs vault-put \
  ~/.muse-bridge-pq/vault.json muse-cookies
node src/cli.mjs vault-list ~/.muse-bridge-pq/vault.json
unset MUSEBRIDGE_PASSPHRASE
```

- Use a long, unique vault passphrase from a password manager. scrypt slows
  guessing; it does not rescue a weak passphrase.
- Unset the passphrase environment variable when done, and never put it in a
  script, a dotfile, a CI variable, or a shell history file.

## 4. Rotate keys

Rotate an identity on a schedule (for example yearly), after any suspected
exposure, and whenever a machine changes owner or role. There is no in-place
rotation command in v0.1.0: rotation is generating a new identity and
re-pinning it, in this order so nothing is ever sealed to a key nobody holds:

1. Generate the new identity on the machine (section 1), keeping the old one
   in place for now.
2. Announce the new fingerprint to every peer **out of band**, before they
   receive the new public bundle.
3. Each peer verifies the fingerprint, replaces the pinned bundle, and
   confirms back.
4. Re-seal any session material that must move to the new identity, and
   re-issue or refresh the underlying sessions where the provider allows it.
   Old envelopes remain decryptable by the old secret key forever; rotation
   protects the future, it does not rewrite the past.
5. Once every peer confirms the new pin, delete the old identity file
   securely and remove it from backups as they age out. Until deletion, the
   old key is still a live credential: guard it like one.

Rotate the vault passphrase by creating a fresh vault with the new
passphrase, copying entries through memory (`vault-get` piped to
`vault-put`), verifying with `vault-list`, then securely deleting the old
vault file. Never edit a vault file by hand.

## 5. Revoke a lost or compromised machine

There is no central revocation list in v0.1.0: revocation is every peer
removing the pin and every provider session being invalidated. Treat a lost
machine as compromised until proven otherwise.

1. On every peer, delete the lost machine's pinned public bundle. From that
   moment its envelopes are rejected as unexpected-sender, and nothing new is
   sealed to it.
2. Invalidate the underlying sessions at the provider (sign out everywhere,
   revoke tokens). This is the step that actually kills stolen cookies;
   cryptography cannot un-steal a session that is still valid.
3. Rotate the identities of any machine that shared material with the lost
   one if exposure is plausible (section 4), and change the vault passphrase
   if the lost machine held a vault.
4. Issue a fresh identity only on a machine you control, pin it out of band
   (section 2), and record the incident: which fingerprint, when last seen,
   what was invalidated.

## 6. Back up the vault (and the identity)

The vault file is ciphertext and is safe to back up as-is. The passphrase is
the backup's other half and must live somewhere else.

- Back up `vault.json` with your normal encrypted backup. A stolen vault
  backup plus a weak passphrase is still a break, so the passphrase quality
  rule in section 3 applies to every copy.
- Store the passphrase only in your password manager. Never in the same
  backup, never in the same cloud account note as the vault file, never in
  this repository.
- Back up `identity.json` separately from the vault, encrypted, with the
  same care as a private SSH key. Losing it means that machine can no longer
  open envelopes addressed to it; peers must pin a fresh identity.
- Test restores: unlock a restored vault copy and list its entries, and check
  a restored identity's fingerprint matches your record, **before** you need
  them in an incident. An untested backup is a hope, not a backup.
- Keep backup retention in mind during rotation and revocation: old identity
  and vault copies in old backups stay valid until they age out or are
  purged.

## 7. Never do this

- Never copy an identity file to another machine, and never share one
  identity between machines or people.
- Never send session material, identity files, or vault passphrases in
  plaintext over chat, email, tickets, or logs, not even "just this once",
  not even to yourself.
- Never pass a secret as a command-line argument, and never print one to a
  terminal that is being recorded or shared.
- Never accept a new or changed public bundle without out-of-band fingerprint
  verification, however urgent the request sounds. Urgency is the attack.
- Never widen the replay window, disable signature checks, or add a plaintext
  fallback path to make something work. Fix the cause instead.
- Never commit `identity.json`, `vault.json`, cookies, envelopes, or `.env`
  files. The shipped `.gitignore` covers the default names; keep it that way.
- Never reuse the vault passphrase anywhere else, and never store it next to
  the vault it unlocks.
- Never automate accounts you do not own, and respect the provider's terms:
  that risk is contractual, not cryptographic, and no cipher fixes it.

## 8. Quick health check

```sh
node src/cli.mjs doctor        # suite and parameter sizes
npm test                       # roundtrip, tamper, forgery, replay, vault
ls -l ~/.muse-bridge-pq/       # identity and vault must be -rw------- (0600)
```

If `doctor` output ever differs from the suite in the README, or a pinned
fingerprint changes without a planned rotation, stop syncing and treat it as
an incident until explained.
