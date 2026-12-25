import { test } from 'node:test';
import assert from 'node:assert/strict';
import { generateIdentity } from '../src/crypto.mjs';
import { createMemoryTransportPair } from '../src/bridge.mjs';
import { createService } from '../deploy/bridge-service.mjs';

test('sealed health-check roundtrip between two service instances, no plaintext on the wire', async () => {
  const alice = generateIdentity();
  const bob = generateIdentity();
  const [ta, tb] = createMemoryTransportPair();
  const svcA = createService({ identity: alice, peerPublic: bob.public, transport: ta });
  const svcB = createService({ identity: bob, peerPublic: alice.public, transport: tb });

  const marker = 'deploy-probe-secret-marker-12345';
  const { sessionId } = svcA.newSession();
  const reply = await svcA.prompt(sessionId, `ping ${marker}`);

  assert.match(reply.text, /^health ok host=\S+ uptime_s=\d+ ts=\S+ echo=ping /);
  assert.ok(reply.text.includes(marker), 'truncated echo carries the prompt back inside the seal');
  assert.equal(svcB.remoteSessions().length, 1);
  assert.equal(svcB.remoteSessions()[0].prompts, 1);
  assert.equal(svcA.stats.rejected + svcB.stats.rejected, 0);

  const wire = [...ta.frames, ...tb.frames].join('\n');
  assert.ok(!wire.includes(marker), 'prompt plaintext must never cross the wire');
  assert.ok(!wire.includes('health ok'), 'reply plaintext must never cross the wire');
  for (const frame of [...ta.frames, ...tb.frames]) {
    const msg = JSON.parse(frame);
    assert.equal(msg.method, 'envelope');
    assert.equal(msg.params.envelope.header.context, 'chat');
  }
});

test('service rejects a prompt from an unpinned third party', async () => {
  const alice = generateIdentity();
  const bob = generateIdentity();
  const mallory = generateIdentity();
  const [tm, tb] = createMemoryTransportPair();
  const svcM = createService({ identity: mallory, peerPublic: bob.public, transport: tm, timeoutMs: 2000 });
  const svcB = createService({ identity: bob, peerPublic: alice.public, transport: tb });

  const { sessionId } = svcM.newSession();
  await assert.rejects(() => svcM.prompt(sessionId, 'let me in'), /rejected by peer/);
  assert.equal(svcB.stats.rejected, 1);
  assert.equal(svcB.remoteSessions().length, 0);
});
