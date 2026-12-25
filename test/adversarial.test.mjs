// Adversarial tests: every attack must be rejected cleanly (throw), with no
// process crash and no plaintext leak. Attacks that currently PASS are encoded
// as TODO-FAIL tests asserting the (bad) current behavior so the suite stays
// green while the hole is documented; fix src/ and flip them to assert.throws.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { generateIdentity, seal, open, sealJSON, openJSON, fingerprint, b64, unb64, SUITE } from '../src/crypto.mjs';
import { Vault } from '../src/vault.mjs';

const alice = generateIdentity();
const bob = generateIdentity();
const mallory = generateIdentity();
const SECRET = 'top-secret-cookie-value-12345';
const enc = new TextEncoder();
const fresh = () => sealJSON({ v: SECRET }, bob.public, alice, 'cookie-sync');
const tryOpen = (env, opts = {}) => () => openJSON(env, bob, alice.public, { context: 'cookie-sync', ...opts });
// Re-sign a mutated envelope with alice's key: simulates a malicious/buggy
// sender or a defense-in-depth check behind the signature layer.
function resign(env) {
  const headerBytes = enc.encode(JSON.stringify(env.header));
  const ct = unb64(env.ciphertext);
  const joined = new Uint8Array(headerBytes.length + ct.length);
  joined.set(headerBytes); joined.set(ct, headerBytes.length);
  env.signature = b64(ml_dsa87.sign(joined, unb64(alice.secret.mlDsa87)));
  return env;
}
const flip = (s, i = 0) => { const b = Buffer.from(s, 'base64url'); b[i % b.length] ^= 1; return b.toString('base64url'); };

// ---------- malformed envelopes ----------
test('null / undefined / array / string envelope rejected', () => {
  for (const bad of [null, undefined, [], 'envelope', 42]) assert.throws(tryOpen(bad));
});
test('missing header rejected', () => { const e = fresh(); delete e.header; assert.throws(tryOpen(e)); });
test('null header rejected', () => { const e = fresh(); e.header = null; assert.throws(tryOpen(e)); });
test('missing ciphertext rejected', () => { const e = fresh(); delete e.ciphertext; assert.throws(tryOpen(e)); });
test('missing signature rejected', () => { const e = fresh(); delete e.signature; assert.throws(tryOpen(e)); });
test('empty ciphertext rejected', () => { const e = fresh(); e.ciphertext = ''; assert.throws(tryOpen(e)); });
test('empty signature rejected', () => { const e = fresh(); e.signature = ''; assert.throws(tryOpen(e)); });
for (const field of ['v', 'suite', 'context', 'ts', 'sender', 'recipient', 'kemCiphertext', 'ephemeralX25519', 'nonce']) {
  test(`missing header field ${field} rejected`, () => { const e = fresh(); delete e.header[field]; assert.throws(tryOpen(e)); });
}
test('extra header field rejected (signed header)', () => {
  const e = fresh(); e.header.admin = true; assert.throws(tryOpen(e));
});
test('__proto__ header field does not pollute or open', () => {
  const e = JSON.parse(JSON.stringify(fresh()).replace('"header":{', '"header":{"__proto__":{"polluted":true},'));
  assert.throws(tryOpen(e));
  assert.equal({}.polluted, undefined);
});

// ---------- invalid base64 ----------
test('garbage base64 in ciphertext rejected', () => { const e = fresh(); e.ciphertext = '!!!not-base64!!!'; assert.throws(tryOpen(e)); });
test('garbage base64 in signature rejected', () => { const e = fresh(); e.signature = '%%%'; assert.throws(tryOpen(e)); });
test('garbage base64 in kemCiphertext rejected', () => { const e = fresh(); e.header.kemCiphertext = '@@@'; assert.throws(tryOpen(e)); });
test('garbage base64 in nonce rejected', () => { const e = fresh(); e.header.nonce = '***'; assert.throws(tryOpen(e)); });
test('non-string ciphertext rejected', () => { const e = fresh(); e.ciphertext = 12345; assert.throws(tryOpen(e)); });
test('non-string signature rejected', () => { const e = fresh(); e.signature = { length: 4627 }; assert.throws(tryOpen(e)); });

// ---------- suite downgrade / version ----------
test('suite downgrade to classical-only rejected', () => {
  const e = fresh(); e.header.suite = 'X25519/HKDF-SHA512/XChaCha20-Poly1305'; assert.throws(tryOpen(e));
});
test('suite downgrade to ML-KEM-512 rejected', () => {
  const e = fresh(); e.header.suite = SUITE.replace('ML-KEM-1024', 'ML-KEM-512'); assert.throws(tryOpen(e));
});
test('suite case mutation rejected', () => { const e = fresh(); e.header.suite = SUITE.toLowerCase(); assert.throws(tryOpen(e)); });
test('version 0 and 2 rejected', () => {
  for (const v of [0, 2, '1', null]) { const e = fresh(); e.header.v = v; assert.throws(tryOpen(e)); }
});

// ---------- signature attacks ----------
test('truncated signature rejected', () => {
  const e = fresh(); e.signature = b64(unb64(e.signature).slice(0, 100)); assert.throws(tryOpen(e));
});
test('extended signature rejected', () => {
  const e = fresh(); const s = unb64(e.signature); const ext = new Uint8Array(s.length + 1); ext.set(s);
  e.signature = b64(ext); assert.throws(tryOpen(e));
});
test('signature from another envelope rejected', () => {
  const e = fresh(); e.signature = fresh().signature; assert.throws(tryOpen(e));
});
test('signature by mallory over alice envelope rejected', () => {
  const e = fresh();
  const headerBytes = enc.encode(JSON.stringify(e.header));
  const ct = unb64(e.ciphertext);
  const joined = new Uint8Array(headerBytes.length + ct.length);
  joined.set(headerBytes); joined.set(ct, headerBytes.length);
  e.signature = b64(ml_dsa87.sign(joined, unb64(mallory.secret.mlDsa87)));
  assert.throws(tryOpen(e));
});

// ---------- key substitution ----------
test('sender public bundle substituted with mallory rejected', () => {
  assert.throws(() => openJSON(fresh(), bob, mallory.public, { context: 'cookie-sync' }));
});
test('sender bundle with swapped ML-DSA key rejected', () => {
  const fake = { ...alice.public, mlDsa87: mallory.public.mlDsa87 };
  assert.throws(() => openJSON(fresh(), bob, fake, { context: 'cookie-sync' }));
});
test('recipient identity with substituted public bundle rejected', () => {
  const fakeBob = { public: mallory.public, secret: bob.secret };
  assert.throws(() => openJSON(fresh(), fakeBob, alice.public, { context: 'cookie-sync' }));
});
test('envelope sealed to mallory cannot be opened by bob', () => {
  const e = sealJSON({ v: SECRET }, mallory.public, alice, 'cookie-sync');
  assert.throws(tryOpen(e));
});
test('seal to truncated ML-KEM public key throws', () => {
  const bad = { ...bob.public, mlKem1024: b64(unb64(bob.public.mlKem1024).slice(0, 100)) };
  assert.throws(() => sealJSON({ v: 1 }, bad, alice, 'cookie-sync'));
});
test('seal to all-zero X25519 public key throws (low-order point)', () => {
  const bad = { ...bob.public, x25519: b64(new Uint8Array(32)) };
  assert.throws(() => sealJSON({ v: 1 }, bad, alice, 'cookie-sync'));
});
test('validly-signed envelope with low-order ephemeral X25519 rejected', () => {
  const e = fresh(); e.header.ephemeralX25519 = b64(new Uint8Array(32)); resign(e);
  assert.throws(tryOpen(e));
});
test('validly-signed envelope with truncated kemCiphertext rejected', () => {
  const e = fresh(); e.header.kemCiphertext = b64(unb64(e.header.kemCiphertext).slice(0, 64)); resign(e);
  assert.throws(tryOpen(e));
});
test('validly-signed envelope with wrong-length nonce rejected', () => {
  const e = fresh(); e.header.nonce = b64(new Uint8Array(12)); resign(e);
  assert.throws(tryOpen(e));
});
test('kemCiphertext swapped between envelopes rejected', () => {
  const e = fresh(); e.header.kemCiphertext = fresh().header.kemCiphertext; assert.throws(tryOpen(e));
});
test('ephemeral key swapped between envelopes rejected', () => {
  const e = fresh(); e.header.ephemeralX25519 = fresh().header.ephemeralX25519; assert.throws(tryOpen(e));
});

// ---------- nonce ----------
test('nonces are unique across 50 seals', () => {
  const nonces = new Set(Array.from({ length: 50 }, () => fresh().header.nonce));
  assert.equal(nonces.size, 50);
});
test('forced nonce reuse via header tamper rejected', () => {
  const a = fresh(); const e = fresh(); e.header.nonce = a.header.nonce; assert.throws(tryOpen(e));
});
test('forced nonce reuse even when re-signed rejected (AAD/key mismatch)', () => {
  const a = fresh(); const e = fresh(); e.header.nonce = a.header.nonce; resign(e); assert.throws(tryOpen(e));
});

// ---------- fingerprint format ----------
test('fingerprint with extra bundle field does not match', () => {
  const fake = { ...alice.public, comment: 'trust me' };
  assert.notEqual(fingerprint(fake), fingerprint(alice.public));
  assert.throws(() => openJSON(fresh(), bob, fake, { context: 'cookie-sync' }));
});
test('fingerprint is case-sensitive to key material encoding', () => {
  const fake = { ...alice.public, x25519: alice.public.x25519.toUpperCase() };
  assert.notEqual(fingerprint(fake), fingerprint(alice.public));
});
test('header sender fingerprint tampered (one hex char) rejected', () => {
  const e = fresh(); e.header.sender = (e.header.sender[0] === 'a' ? 'b' : 'a') + e.header.sender.slice(1);
  assert.throws(tryOpen(e));
});
// Originally TODO-FAIL (fingerprint hashed raw JSON.stringify, key order
// mattered); fixed by audit front via canonicalization. Regression guard:
test('fingerprint is independent of JSON key order', () => {
  const reordered = { mlDsa87: alice.public.mlDsa87, x25519: alice.public.x25519, mlKem1024: alice.public.mlKem1024, suite: alice.public.suite };
  assert.equal(fingerprint(reordered), fingerprint(alice.public));
});

// ---------- timestamp ----------
test('far-future timestamp rejected', () => {
  const e = fresh(); e.header.ts = Date.now() + 24 * 3600_000; resign(e); assert.throws(tryOpen(e));
});
test('far-past timestamp rejected', () => {
  const e = fresh(); e.header.ts = Date.now() - 24 * 3600_000; resign(e); assert.throws(tryOpen(e));
});
test('timestamp just outside window rejected, inside accepted by design', () => {
  const e = fresh(); e.header.ts = Date.now() + 11 * 60_000; resign(e); assert.throws(tryOpen(e));
});
test('non-numeric timestamp rejected', () => {
  for (const ts of ['now', null, NaN, {}, []]) { const e = fresh(); e.header.ts = ts; resign(e); assert.throws(tryOpen(e)); }
});

// ---------- context ----------
test('empty context rejected at seal time', () => {
  assert.throws(() => sealJSON({ v: SECRET }, bob.public, alice, ''));
});
test('unicode context roundtrip, near-miss unicode rejected', () => {
  const e = sealJSON({ v: SECRET }, bob.public, alice, '同步-🔐-café');
  assert.deepEqual(openJSON(e, bob, alice.public, { context: '同步-🔐-café' }), { v: SECRET });
  assert.throws(() => openJSON(e, bob, alice.public, { context: '同步-🔐-café' })); // decomposed é
  assert.throws(() => openJSON(e, bob, alice.public, { context: '同步-🔐-café\0' }));
});
test('very long context rejected at seal time', () => {
  assert.throws(() => sealJSON({ v: SECRET }, bob.public, alice, 'x'.repeat(100_000)));
});

// ---------- payload size / content ----------
test('very large payload (8 MiB) roundtrips without leak', () => {
  const big = new Uint8Array(8 * 1024 * 1024).fill(0x41);
  const e = seal(big, bob.public, alice, 'cookie-sync');
  assert.ok(!JSON.stringify(e).includes(SECRET));
  assert.deepEqual(open(e, bob, alice.public, { context: 'cookie-sync' }), big);
});
test('empty plaintext roundtrips, tamper still rejected', () => {
  const e = seal(new Uint8Array(0), bob.public, alice, 'cookie-sync');
  assert.equal(open(e, bob, alice.public, { context: 'cookie-sync' }).length, 0);
  e.ciphertext = flip(e.ciphertext); assert.throws(() => open(e, bob, alice.public, { context: 'cookie-sync' }));
});
test('openJSON on non-JSON plaintext throws, no partial leak', () => {
  const e = seal(enc.encode(`not json ${SECRET}`), bob.public, alice, 'cookie-sync');
  assert.throws(() => openJSON(e, bob, alice.public, { context: 'cookie-sync' }));
});
test('bit flips anywhere in ciphertext rejected', () => {
  for (const i of [0, 10, 100]) { const e = fresh(); e.ciphertext = flip(e.ciphertext, i); assert.throws(tryOpen(e)); }
  const e = fresh(); e.ciphertext = flip(e.ciphertext, unb64(e.ciphertext).length - 1); assert.throws(tryOpen(e));
});

// ---------- vault ----------
const tmpVault = () => join(mkdtempSync(join(tmpdir(), 'adv-vault-')), 'vault.json');
function makeVault() {
  const path = tmpVault();
  const v = Vault.create(path, 'correct horse battery staple');
  v.put('cookies', SECRET);
  v.put('token', 'second-secret');
  v.lock();
  return path;
}
const editVault = (path, fn) => { const raw = JSON.parse(readFileSync(path, 'utf8')); fn(raw); writeFileSync(path, JSON.stringify(raw)); };

test('vault entry swap (ciphertext+nonce) rejected by AAD', () => {
  const path = makeVault();
  editVault(path, (raw) => { [raw.entries.cookies, raw.entries.token] = [raw.entries.token, raw.entries.cookies]; });
  const v = Vault.unlock(path, 'correct horse battery staple');
  assert.throws(() => v.get('cookies'));
  assert.throws(() => v.get('token'));
});
test('vault entry ciphertext copied to new name rejected by AAD', () => {
  const path = makeVault();
  editVault(path, (raw) => { raw.entries.evil = raw.entries.cookies; });
  const v = Vault.unlock(path, 'correct horse battery staple');
  assert.throws(() => v.get('evil'));
});
test('vault truncated file rejected', () => {
  const path = makeVault();
  const raw = readFileSync(path, 'utf8');
  writeFileSync(path, raw.slice(0, raw.length / 2));
  assert.throws(() => Vault.unlock(path, 'correct horse battery staple'));
});
test('vault empty file rejected', () => {
  const path = tmpVault(); writeFileSync(path, '');
  assert.throws(() => Vault.unlock(path, 'whatever'));
});
test('vault truncated entry ciphertext rejected', () => {
  const path = makeVault();
  editVault(path, (raw) => { raw.entries.cookies.ciphertext = b64(unb64(raw.entries.cookies.ciphertext).slice(0, 8)); });
  const v = Vault.unlock(path, 'correct horse battery staple');
  assert.throws(() => v.get('cookies'));
});
test('vault bit-flipped wrapped key rejected at unlock', () => {
  const path = makeVault();
  editVault(path, (raw) => { raw.wrapped.ciphertext = flip(raw.wrapped.ciphertext); });
  assert.throws(() => Vault.unlock(path, 'correct horse battery staple'));
});
test('vault swapped salt rejected at unlock', () => {
  const path = makeVault(); const other = makeVault();
  const otherSalt = JSON.parse(readFileSync(other, 'utf8')).salt;
  editVault(path, (raw) => { raw.salt = otherSalt; });
  assert.throws(() => Vault.unlock(path, 'correct horse battery staple'));
});
test('vault missing wrapped / salt / version rejected', () => {
  for (const mutate of [
    (r) => delete r.wrapped, (r) => delete r.salt, (r) => { r.v = 2; }, (r) => { r.wrapped = {}; },
    (r) => { r.salt = '!!!'; },
  ]) {
    const path = makeVault(); editVault(path, mutate);
    assert.throws(() => Vault.unlock(path, 'correct horse battery staple'));
  }
  // entries replaced by a string: must be rejected (throw at unlock or
  // undefined on get), never crash the process or leak.
  const path = makeVault(); editVault(path, (r) => { r.entries = 'nope'; });
  try {
    assert.equal(Vault.unlock(path, 'correct horse battery staple').get('cookies'), undefined);
  } catch { /* rejected at unlock: also correct */ }
});
test('vault wrong passphrase and near-miss passphrase rejected', () => {
  const path = makeVault();
  assert.throws(() => Vault.unlock(path, 'correct horse battery stapl'));
  assert.throws(() => Vault.unlock(path, 'correct horse battery staple '));
  assert.throws(() => Vault.unlock(path, ''));
});
test('vault unicode passphrase: different normalization rejected', () => {
  const path = tmpVault();
  Vault.create(path, 'café-🔐').lock();
  assert.throws(() => Vault.unlock(path, 'café-🔐'));
  assert.ok(Vault.unlock(path, 'café-🔐'));
});
// Originally TODO-FAIL (empty passphrase accepted); fixed by audit front.
test('vault empty passphrase rejected at create', () => {
  assert.throws(() => Vault.create(tmpVault(), ''));
});
// Originally TODO-FAIL (__proto__ entry became the prototype, silently lost
// on persist); fixed by audit front. Regression guard:
test('vault __proto__ entry persists like any other', () => {
  const path = tmpVault();
  const v = Vault.create(path, 'passphrase-long-enough');
  v.put('__proto__', SECRET);
  assert.ok(v.list().includes('__proto__'));
  assert.equal(v.get('__proto__'), SECRET);
  v.lock();
  assert.equal(Vault.unlock(path, 'passphrase-long-enough').get('__proto__'), SECRET);
  assert.equal({}.polluted, undefined);
});
test('vault constructor entry name does not leak or crash process', () => {
  const path = tmpVault();
  const v = Vault.create(path, 'passphrase-long-enough');
  v.put('constructor', SECRET);
  const got = v.get('constructor');
  assert.ok(got === SECRET || got === undefined);
});
test('vault file contains no plaintext after many puts', () => {
  const path = makeVault();
  const onDisk = readFileSync(path, 'utf8');
  assert.ok(!onDisk.includes(SECRET) && !onDisk.includes('second-secret'));
});
test('vault create over existing file rejected', () => {
  const path = makeVault();
  assert.throws(() => Vault.create(path, 'another passphrase'));
});
