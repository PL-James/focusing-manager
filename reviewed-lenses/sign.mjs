import { readFile } from 'node:fs/promises';
import { createPrivateKey, sign } from 'node:crypto';
import { validManifest } from './reader.mjs';

try {
  const [manifestPath, keyPath] = process.argv.slice(2);
  if (!manifestPath || !keyPath || process.argv.length !== 4)
    throw new Error('Usage: node reviewed-lenses/sign.mjs manifest.json private-key.pem');
  const manifest = JSON.parse(await readFile(manifestPath, 'utf8'));
  if (!validManifest(manifest)) throw new Error('Invalid reviewed lens manifest');
  const key = createPrivateKey(await readFile(keyPath));
  if (key.asymmetricKeyType !== 'ed25519') throw new Error('Expected an Ed25519 signing key');
  const payload = JSON.stringify(manifest);
  const signature = sign(null, Buffer.from(payload), key).toString('base64');
  const bytes = JSON.stringify({ payload, signature });
  if (Buffer.byteLength(bytes) > 65536) throw new Error('Package exceeds 64 KiB');
  process.stdout.write(bytes);
} catch (error) {
  console.error(error.message);
  process.exitCode = 1;
}
