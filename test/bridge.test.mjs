import { test } from 'node:test';
import assert from 'node:assert/strict';
import { generateIdentity } from '../src/crypto.mjs';
import { createBridge, createMemoryTransportPair } from '../src/bridge.mjs';

const alice = generateIdentity();
const bob = generateIdentity();
const mallory = generateIdentity();

function pair({ onPrompt, onToolResult, onCookieSync, timeoutMs = 5_000 } = {}) {
  const [ta, tb] = createMemoryTransportPair();
  const a = createBridge({ identity: alice, peerPublic: bob.public, transport: ta, timeoutMs });
  const b = createBridge({
    identity: bob, peerPublic: alice.public, transport: tb, timeoutMs,
    onPrompt, onToolResult, onCookieSync,
  });
  return { a, b, ta, tb };
}

test('sealed prompt roundtrip between two in-memory bridges', async () => {
  const { a } = pair({ onPrompt: async ({ prompt }) => `reply to: ${prompt}` });
  const created = await a.handleLocal({ jsonrpc: '2.0', id: 1, method: 'session/new' });
  const sessionId = created.result.sessionId;
  assert.ok(sessionId);
  const res = await a.handleLocal({
    jsonrpc: '2.0', id: 2, method: 'session/prompt',
    params: { sessionId, prompt: 'hello sealed world' },
  });
  assert.equal(res.result.sessionId, sessionId);
  assert.equal(res.result.text, 'reply to: hello sealed world');
});

test('no plaintext in transported frames (prompt, reply, cookies)', async () => {
  let receivedCookies = null;
  const { a, ta, tb } = pair({
    onPrompt: async () => 'the answer is hunter2',
    onCookieSync: async (cookies) => { receivedCookies = cookies; },
  });
  const { sessionId } = a.newSession();
  await a.prompt(sessionId, 'what is the password hunter2');
  await a.cookieSync([{ name: 'session', value: 'cookie-secret-value' }]);
  assert.deepEqual(receivedCookies, [{ name: 'session', value: 'cookie-secret-value' }]);
  const wire = [...ta.frames, ...tb.frames].join('\n');
  for (const needle of ['hunter2', 'cookie-secret-value', 'what is the password', 'the answer is']) {
    assert.ok(!wire.includes(needle), `plaintext leaked on wire: ${needle}`);
  }
  for (const frame of [...ta.frames, ...tb.frames]) {
    const msg = JSON.parse(frame);
    assert.ok(['envelope', 'envelope/rejected'].includes(msg.method));
    if (msg.method === 'envelope') {
      assert.ok(['chat', 'tool-call', 'cookie-sync'].includes(msg.params.envelope.header.context));
    }
  }
});

test('unpinned peer is rejected and its call fails fast', async () => {
  const { b, tb } = pair({ onPrompt: async () => 'should never run' });
  // Mallory seals correctly for Bob, but Bob pinned Alice, not Mallory.
  const malloryTransport = {
    frames: [],
    handler: null,
    send(frame) {
      this.frames.push(frame);
      queueMicrotask(() => tb.handler?.(frame));
    },
    onMessage(handler) { this.handler = handler; },
  };
  // Bob's replies go to Alice's transport in this harness; reroute the
  // rejection notice back to Mallory by tapping Bob's transport send.
  const originalSend = tb.send.bind(tb);
  tb.send = (frame) => {
    const msg = JSON.parse(frame);
    if (msg.method === 'envelope/rejected') {
      tb.frames.push(frame);
      queueMicrotask(() => malloryTransport.handler?.(frame));
    } else {
      originalSend(frame);
    }
  };
  const m = createBridge({
    identity: mallory, peerPublic: bob.public, transport: malloryTransport, timeoutMs: 5_000,
  });
  const { sessionId } = m.newSession();
  await assert.rejects(
    () => m.prompt(sessionId, 'let me in'),
    /rejected by peer: unpinned-or-invalid/,
  );
  assert.equal(b.stats.rejected, 1);
  assert.equal(b.remoteSessions().length, 0);
});

test('session isolation: concurrent prompts and tool results do not cross', async () => {
  const toolResults = [];
  const { a, b } = pair({
    onPrompt: async ({ sessionId, prompt }) => `${sessionId.slice(0, 8)}:${prompt}`,
    onToolResult: async (entry) => { toolResults.push(entry); },
  });
  const s1 = a.newSession().sessionId;
  const s2 = a.newSession().sessionId;
  const [r1, r2] = await Promise.all([
    a.prompt(s1, 'first'),
    a.prompt(s2, 'second'),
  ]);
  assert.equal(r1.sessionId, s1);
  assert.equal(r2.sessionId, s2);
  assert.ok(r1.text.endsWith(':first'));
  assert.ok(r2.text.endsWith(':second'));
  assert.notEqual(r1.text.split(':')[0], r2.text.split(':')[0]);

  a.toolResult(s1, 'call-1', { ok: true });
  await new Promise((resolve) => setTimeout(resolve, 50));
  assert.equal(toolResults.length, 1);
  assert.equal(toolResults[0].sessionId, s1);
  const remote = Object.fromEntries(b.remoteSessions().map((s) => [s.id, s]));
  assert.equal(remote[s1].toolResults, 1);
  assert.equal(remote[s2].toolResults, 0);
  assert.equal(remote[s1].prompts, 1);
  assert.equal(remote[s2].prompts, 1);
});

test('unknown session and unknown method return JSON-RPC errors', async () => {
  const { a } = pair();
  const badSession = await a.handleLocal({
    jsonrpc: '2.0', id: 7, method: 'session/prompt',
    params: { sessionId: 'nope', prompt: 'x' },
  });
  assert.equal(badSession.error.code, -32602);
  const badMethod = await a.handleLocal({ jsonrpc: '2.0', id: 8, method: 'nope/nope' });
  assert.equal(badMethod.error.code, -32601);
  const parse = await a.handleLocal('{not json');
  assert.equal(parse.error.code, -32700);
});
