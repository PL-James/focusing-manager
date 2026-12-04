// The caller supplies the publisher's pinned key and the current PTP resolution.
const fields = ['publisher', 'document', 'revision', 'market', 'language', 'batch'];
const encoder = new TextEncoder();
const anchorId = /^[A-Za-z][A-Za-z0-9._:-]{0,127}$/;
const topicId = /^[a-z][a-z0-9-]{0,63}$/;

export async function sha256(bytes) {
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));
  return Array.from(digest, value => value.toString(16).padStart(2, '0')).join('');
}

function hasFields(value, names) {
  return value !== null && typeof value === 'object' && !Array.isArray(value) &&
    Object.keys(value).length === names.length && names.every(name => Object.hasOwn(value, name));
}

export function validManifest(m) {
  if (!hasFields(m, ['schema', 'scope', 'sourceDigest', 'review', 'issuedAt', 'expiresAt', 'topics']) ||
      m.schema !== 'ptp-topic-lens/1' || !hasFields(m.scope, fields)) return false;
  const text = value => typeof value === 'string' && value.trim().length > 0 && value.length <= 256;
  if (!fields.every(key => (key === 'batch' && m.scope[key] === null) || text(m.scope[key])) ||
      !text(m.review) || !text(m.sourceDigest) || !/^[0-9a-f]{64}$/.test(m.sourceDigest)) return false;
  if (![m.issuedAt, m.expiresAt].every(Number.isSafeInteger) ||
      m.issuedAt < 0 || m.expiresAt <= m.issuedAt) return false;
  if (!Array.isArray(m.topics) || !m.topics.length || m.topics.length > 100) return false;
  const seen = new Set();
  for (const topic of m.topics) {
    if (!hasFields(topic, ['id', 'anchor']) || !text(topic.id) || !topicId.test(topic.id) ||
        !text(topic.anchor) || !anchorId.test(topic.anchor) || seen.has(topic.id)) return false;
    seen.add(topic.id);
  }
  return true;
}

/**
 * Return a local target or null. Read status/scope from the current verified leaflet,
 * sourceBytes from the exact published file, and anchors from that rendered leaflet.
 * packageId must come from the publisher's currently active assignment.
 */
export async function focusTopic({ envelopeBytes, packageId, publicKey, sourceBytes, scope,
                                  anchors, topic, status, now = Date.now() }) {
  try {
    if (status !== 'current' || !Number.isSafeInteger(now) || !scope || !Array.isArray(anchors) ||
        !(envelopeBytes instanceof Uint8Array) || envelopeBytes.byteLength > 65536 ||
        await sha256(envelopeBytes) !== packageId) return null;
    const decoder = new TextDecoder('utf-8', { fatal: true });
    const envelope = JSON.parse(decoder.decode(envelopeBytes));
    if (!hasFields(envelope, ['payload', 'signature']) || typeof envelope.payload !== 'string' ||
        typeof envelope.signature !== 'string' || publicKey.algorithm.name !== 'Ed25519') return null;
    const signature = Uint8Array.from(atob(envelope.signature), ch => ch.charCodeAt(0));
    const valid = await crypto.subtle.verify('Ed25519', publicKey, signature, encoder.encode(envelope.payload));
    if (!valid) return null;
    const m = JSON.parse(envelope.payload);
    if (!validManifest(m) || now < m.issuedAt || now >= m.expiresAt ||
        !fields.every(key => scope[key] === m.scope[key]) ||
        await sha256(sourceBytes) !== m.sourceDigest) return null;
    const match = m.topics.find(entry => entry.id === topic);
    if (!match || anchors.filter(anchor => anchor === match.anchor).length !== 1) return null;
    return match.anchor;
  } catch {
    // All parsing, crypto and compatibility failures fall back to the full leaflet.
    return null;
  }
}
