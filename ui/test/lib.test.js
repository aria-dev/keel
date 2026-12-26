// Run with: node --test ui/test/*.test.js
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { autoLockMinutes } from '../src/lib/auto-lock.js';
import { decodeBase64, decodeWithLoop } from '../src/lib/base64.js';
import { ACK_STEP, acknowledger } from '../src/lib/flow.js';
import { needsPassphrase } from '../src/lib/key-text.js';

test('both decoders return every byte value', () => {
  const bytes = Uint8Array.from({ length: 70_000 }, (_, i) => i % 256);
  const encoded = Buffer.from(bytes).toString('base64');
  assert.deepEqual(decodeBase64(encoded), bytes);
  assert.deepEqual(decodeWithLoop(encoded), bytes);
});

test('a corrupt auto-lock value does not turn locking off', () => {
  assert.equal(autoLockMinutes('0'), 0);
  assert.equal(autoLockMinutes('60'), 60);
  for (const stored of [null, '', 'abc', 'NaN', '-5', '1e9']) assert.equal(autoLockMinutes(stored), 15);
});

const openssh = (cipher) => {
  const body = Buffer.from(`openssh-key-v1\0\0\0\0${String.fromCharCode(cipher.length)}${cipher}`, 'latin1');
  return `-----BEGIN OPENSSH PRIVATE KEY-----\n${body.toString('base64')}\n-----END OPENSSH PRIVATE KEY-----\n`;
};

test('only a locked private key asks for a passphrase', () => {
  assert.ok(needsPassphrase(openssh('aes256-ctr')));
  assert.ok(needsPassphrase('-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\n'));
  assert.ok(needsPassphrase('-----BEGIN ENCRYPTED PRIVATE KEY-----\n'));
  assert.ok(!needsPassphrase(openssh('none')));
  assert.ok(!needsPassphrase('API_TOKEN=secret'));
  assert.ok(needsPassphrase('PuTTY-User-Key-File-3: ssh-ed25519\r\nEncryption: aes256-cbc\r\n'));
  assert.ok(!needsPassphrase('PuTTY-User-Key-File-3: ssh-ed25519\r\nEncryption: none\r\n'));
});

test('output is acknowledged in steps, as a running total', () => {
  const sent = [];
  const flow = acknowledger();
  flow.attach((total) => sent.push(total));
  flow.consumed(ACK_STEP - 1);
  assert.deepEqual(sent, []);
  flow.consumed(1);
  flow.consumed(3 * ACK_STEP);
  flow.consumed(1);
  assert.deepEqual(sent, [ACK_STEP, 4 * ACK_STEP]);
});

test('output processed before the session is known is acknowledged once it is', () => {
  const sent = [];
  const flow = acknowledger();
  flow.consumed(10 * ACK_STEP);
  flow.attach((total) => sent.push(total));
  assert.deepEqual(sent, [10 * ACK_STEP]);
});
