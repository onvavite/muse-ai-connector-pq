import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { generateIdentity, sealJSON, openJSON, fingerprint } from '../src/crypto.mjs';
import { Vault } from '../src/vault.mjs';

const alice = generateIdentity();
const bob = generateIdentity();
const mallory = generateIdentity();
const secret = { cookies: [{ name: 'session', value: 'super-secret-value' }], account: 'a@example.com' };

test('hybrid PQ envelope roundtrip', () => {
  const env = sealJSON(secret, bob.public, alice, 'cookie-sync');
  assert.deepEqual(openJSON(env, bob, alice.public, { context: 'cookie-sync' }), secret);
});

test('ciphertext contains no plaintext', () => {
  const env = sealJSON(secret, bob.public, alice, 'cookie-sync');
  assert.ok(!JSON.stringify(env).includes('super-secret-value'));
  assert.ok(!JSON.stringify(env).includes('a@example.com'));
});

test('tampered ciphertext is rejected', () => {
  const env = sealJSON(secret, bob.public, alice, 'cookie-sync');
  const raw = Buffer.from(env.ciphertext, 'base64url');
  raw[0] ^= 1;
  env.ciphertext = raw.toString('base64url');
  assert.throws(() => openJSON(env, bob, alice.public, { context: 'cookie-sync' }));
});

test('tampered header is rejected (AAD + signature)', () => {
  const env = sealJSON(secret, bob.public, alice, 'cookie-sync');
  env.header.ts += 1000;
  assert.throws(() => openJSON(env, bob, alice.public, { context: 'cookie-sync' }));
});

test('wrong recipient cannot open', () => {
  const env = sealJSON(secret, bob.public, alice, 'cookie-sync');
  assert.throws(() => openJSON(env, mallory, alice.public, { context: 'cookie-sync' }));
});

test('forged sender is rejected even with a valid envelope', () => {
  const env = sealJSON(secret, bob.public, mallory, 'cookie-sync');
  assert.throws(() => openJSON(env, bob, alice.public, { context: 'cookie-sync' }));
});

test('context confusion is rejected', () => {
  const env = sealJSON(secret, bob.public, alice, 'cookie-sync');
  assert.throws(() => openJSON(env, bob, alice.public, { context: 'tool-call' }));
});

test('stale envelope is rejected (replay window)', () => {
  const env = sealJSON(secret, bob.public, alice, 'cookie-sync');
  assert.throws(() => openJSON(env, bob, alice.public, { context: 'cookie-sync', maxAgeMs: -1 }));
});

test('fingerprints differ per machine and are stable', () => {
  assert.notEqual(fingerprint(alice.public), fingerprint(bob.public));
  assert.equal(fingerprint(alice.public), fingerprint(structuredClone(alice.public)));
});

test('vault stores ciphertext only, 0600, wrong passphrase fails', () => {
  const path = join(mkdtempSync(join(tmpdir(), 'vault-')), 'vault.json');
  const vault = Vault.create(path, 'correct horse battery staple');
  vault.put('muse-cookies', JSON.stringify(secret));
  vault.lock();
  const onDisk = readFileSync(path, 'utf8');
  assert.ok(!onDisk.includes('super-secret-value'));
  assert.equal(statSync(path).mode & 0o777, 0o600);
  assert.throws(() => Vault.unlock(path, 'wrong passphrase'));
  const reopened = Vault.unlock(path, 'correct horse battery staple');
  assert.deepEqual(JSON.parse(reopened.get('muse-cookies')), secret);
  assert.deepEqual(reopened.list(), ['muse-cookies']);
  reopened.lock();
});
