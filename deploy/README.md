# Deploying the bridge service

One process per machine. Each side holds its own identity secret key and a
pinned copy of the peer's public bundle. Everything that crosses between
machines is a sealed envelope (X25519 + ML-KEM-1024, ML-DSA-87 signed);
the relay that carries envelopes between the two processes never sees
plaintext and needs no trust.

## 1. Create identities and pin fingerprints

On machine A and machine B:

```sh
node src/cli.mjs keygen identity.json          # 0600, never copy this file
node src/cli.mjs export-public identity.json > my-public.json
node src/cli.mjs fingerprint identity.json     # read it out of band
```

Exchange `my-public.json` files over any channel, then verify each side's
fingerprint against the value read out of band (voice, in person, a second
trusted channel) before first use. Encryption to an unpinned key is
encryption to whoever handed you that key.

## 2. Launch both sides

```sh
# Machine A (peer file = B's public bundle)
node deploy/bridge-service.mjs identity-a.json public-b.json

# Machine B (peer file = A's public bundle)
node deploy/bridge-service.mjs identity-b.json public-a.json
```

Only file paths travel in argv, never secret material. Startup logs go to
stderr and print both fingerprints for a final visual check:

```
bridge-service ready self=<fingerprint> peer=<fingerprint>
```

## 3. Relay envelopes

The service speaks JSON-RPC 2.0, one JSON object per line, on stdio:

- Local calls on stdin: `session/new`, `session/prompt`, `session/close`,
  `tool/result`, `cookie/sync`, each answered on stdout with the same `id`.
- Outbound peer traffic appears on stdout as `peer/envelope` notifications.
  Your relay (ssh pipe, websocket, message queue, a file copied by hand)
  delivers each notification's `params.envelope` to the other side.
- Inbound peer traffic is handed in on stdin as a `peer/envelope` call with
  `params.envelope`. Rejection notices travel the same way and let the
  sender fail fast.

Minimal health check from machine A, once the relay is wired:

```sh
printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"session/new"}' \
  | node deploy/bridge-service.mjs identity-a.json public-b.json
```

Then `session/prompt` with the returned `sessionId`; the peer answers
`health ok host=... uptime_s=... ts=... echo=...` inside the sealed reply.
A successful roundtrip proves pinning, signature and hybrid PQ decryption
on both sides. The health handler calls no external service.

## 4. Stop cleanly

Send `SIGINT` or `SIGTERM`, or close stdin. The process exits 0. Sessions
are in-memory only: a restart drops sessions and pending calls, identities
and the vault are unaffected.

## Limits

- No socket is opened by the service; the relay between machines is yours.
- No streaming: one prompt, one sealed reply.
- Identity secret keys are protected by file permissions (0600) only;
  keep full-disk encryption on and see `docs/OPERATIONS.md` for rotation
  and revocation.
