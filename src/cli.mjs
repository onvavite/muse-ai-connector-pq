#!/usr/bin/env node
// musebridge-pq: post-quantum encrypted identity, vault and machine sync.
//
//   keygen <identity.json>            create a machine identity (0600)
//   fingerprint <identity.json>       print the public fingerprint to pin
//   export-public <identity.json>     print the public bundle to share
//   seal <my-id> <peer-public.json> <context>   stdin -> envelope JSON
//   open <my-id> <peer-public.json> <context>   envelope JSON stdin -> stdout
//   vault-init <vault.json>           passphrase from MUSEBRIDGE_PASSPHRASE
//   vault-put <vault.json> <name>     value from stdin, never from argv
//   vault-get <vault.json> <name>
//   vault-list <vault.json>
//   doctor                            print suite and parameter sizes
//
// Secrets are read from stdin or the environment, never from argv (argv is
// visible in process listings), and never printed.
import { readFileSync, writeFileSync, chmodSync } from 'node:fs';
import { generateIdentity, fingerprint, seal, open, SUITE } from './crypto.mjs';
import { Vault } from './vault.mjs';

const [cmd, ...args] = process.argv.slice(2);
const stdin = () => readFileSync(0);
const loadJSON = (p) => JSON.parse(readFileSync(p, 'utf8'));
const passphrase = () => {
  const p = process.env.MUSEBRIDGE_PASSPHRASE;
  if (!p) { console.error('set MUSEBRIDGE_PASSPHRASE'); process.exit(2); }
  return p;
};

switch (cmd) {
  case 'keygen': {
    if (!args[0]) { console.error('usage: musebridge-pq keygen <identity.json>'); process.exit(2); }
    const identity = generateIdentity();
    // 'wx': refuse to overwrite an existing identity (silent truncation of
    // secret keys) and never write secrets into a pre-existing file whose
    // permissions we do not control.
    writeFileSync(args[0], JSON.stringify(identity, null, 2), { mode: 0o600, flag: 'wx' });
    chmodSync(args[0], 0o600);
    console.log(`identity written to ${args[0]} (0600)`);
    console.log(`fingerprint: ${fingerprint(identity.public)}`);
    break;
  }
  case 'fingerprint':
    console.log(fingerprint(loadJSON(args[0]).public ?? loadJSON(args[0])));
    break;
  case 'export-public':
    console.log(JSON.stringify(loadJSON(args[0]).public, null, 2));
    break;
  case 'seal': {
    const me = loadJSON(args[0]);
    const peer = loadJSON(args[1]);
    console.log(JSON.stringify(seal(new Uint8Array(stdin()), peer.public ?? peer, me, args[2] ?? 'data')));
    break;
  }
  case 'open': {
    const me = loadJSON(args[0]);
    const peer = loadJSON(args[1]);
    const envelope = JSON.parse(stdin().toString('utf8'));
    process.stdout.write(open(envelope, me, peer.public ?? peer, { context: args[2] ?? 'data' }));
    break;
  }
  case 'vault-init':
    Vault.create(args[0], passphrase());
    console.log(`vault created at ${args[0]} (0600, ciphertext only)`);
    break;
  case 'vault-put': {
    const vault = Vault.unlock(args[0], passphrase());
    vault.put(args[1], stdin().toString('utf8'));
    vault.lock();
    console.log(`stored ${args[1]}`);
    break;
  }
  case 'vault-get': {
    const vault = Vault.unlock(args[0], passphrase());
    const value = vault.get(args[1]);
    vault.lock();
    if (value === undefined) { console.error('no such entry'); process.exit(1); }
    process.stdout.write(value);
    break;
  }
  case 'vault-list': {
    const vault = Vault.unlock(args[0], passphrase());
    console.log(vault.list().join('\n'));
    vault.lock();
    break;
  }
  case 'doctor':
    console.log(JSON.stringify({
      suite: SUITE,
      mlKem1024: { publicKeyBytes: 1568, ciphertextBytes: 1568, category: 5 },
      mlDsa87: { publicKeyBytes: 2592, signatureBytes: 4627, category: 5 },
      classical: 'X25519 hybrid (both components must fall)',
      bulk: 'XChaCha20-Poly1305, random 24-byte nonce, header as AAD',
      vaultKdf: 'scrypt N=131072 r=8 p=1',
      node: process.version,
    }, null, 2));
    break;
  default:
    console.error('usage: musebridge-pq keygen|fingerprint|export-public|seal|open|vault-init|vault-put|vault-get|vault-list|doctor');
    process.exit(2);
}
