import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, sign } from 'node:crypto';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { execFileSync } from 'node:child_process';
import { focusTopic, sha256 } from './reader.mjs';

const temporary = await mkdtemp(join(tmpdir(), 'topic-lenses-'));
after(() => rm(temporary, { recursive: true, force: true }));
const keys = generateKeyPairSync('ed25519');
const publicKey = await crypto.subtle.importKey('spki', keys.publicKey.export({ type: 'spki', format: 'der' }),
  'Ed25519', false, ['verify']);
const sourceBytes = await readFile(new URL('./example/leaflet.xml', import.meta.url));
const template = JSON.parse(await readFile(new URL('./example/manifest.json', import.meta.url)));
const now = Date.now();
const manifest = { ...template, issuedAt: now, expiresAt: now + 60000 };
await writeFile(join(temporary, 'manifest.json'), JSON.stringify(manifest));
await writeFile(join(temporary, 'key.pem'), keys.privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
const envelopeBytes = execFileSync(process.execPath, ['reviewed-lenses/sign.mjs', join(temporary, 'manifest.json'), join(temporary, 'key.pem')]);
const input = { envelopeBytes, packageId: await sha256(envelopeBytes), publicKey, sourceBytes, scope: template.scope,
  anchors: ['storage'], topic: 'storage', status: 'current', now };

test('signed synthetic storage lens points to the exact rendered section', async () => {
  assert.equal(await focusTopic(input), 'storage');
});
for (const [label, change] of Object.entries({
  'another publisher': { scope: { ...input.scope, publisher: 'other' } },
  'wrong revision': { scope: { ...input.scope, revision: 'v2' } },
  'wrong language': { scope: { ...input.scope, language: 'fr' } },
  'wrong market': { scope: { ...input.scope, market: 'FR' } },
  'unknown batch scope': { scope: { ...input.scope, batch: 'unknown' } },
  'withdrawn package assignment': { packageId: null },
  'recalled pack': { status: 'recalled' },
  'stale package': { now: manifest.expiresAt },
  'not yet valid': { now: now - 1 },
  'wrong source': { sourceBytes: Buffer.from('new revision') },
  'missing topic': { topic: 'other' },
  'missing anchor': { anchors: [] },
  'duplicate anchor': { anchors: ['storage', 'storage'] },
})) test(label, async () => assert.equal(await focusTopic({ ...input, ...change }), null));

test('rejects altered signature even if object digest is supplied', async () => {
  const bytes = Buffer.from(JSON.stringify({ ...JSON.parse(envelopeBytes), signature: Buffer.alloc(64).toString('base64') }));
  assert.equal(await focusTopic({ ...input, envelopeBytes: bytes, packageId: await sha256(bytes) }), null);
});
test('rejects signed executable fields and duplicate topics', async () => {
  for (const topics of [[{ ...manifest.topics[0], script: 'extra' }], [...manifest.topics, ...manifest.topics]]) {
    const payload = JSON.stringify({ ...manifest, topics });
    const signature = sign(null, Buffer.from(payload), keys.privateKey).toString('base64');
    const bytes = Buffer.from(JSON.stringify({ payload, signature }));
    assert.equal(await focusTopic({ ...input, envelopeBytes: bytes, packageId: await sha256(bytes) }), null);
  }
});
