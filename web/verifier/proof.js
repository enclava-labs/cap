import { verify_bundle, verify_bundle_v2 } from './pkg/enclava_verifier_wasm.js';

const v1 = 'application/vnd.enclava.proof-bundle.v1';
const v2 = 'application/vnd.enclava.proof-bundle.v2';
const materialLabels = ['tls_leaf_sha256', 'amd_endorsements_sha256', 'static_material_sha256'];

// Fetches fresh evidence bound to `nonce`. A proxy without v2 ignores Accept
// and answers v1, so the response media type decides the version.
export async function fetchProof(origin, nonce, fetchFn = fetch) {
  const response = await fetchFn(`${origin}/.well-known/confidential/proof-bundle?nonce=${base64url(nonce)}`, {
    headers: { Accept: `${v2}, ${v1}` }, credentials: 'omit', cache: 'no-store', redirect: 'error'
  });
  const mediaType = response.headers.get('content-type');
  if (!response.ok || (mediaType !== v1 && mediaType !== v2)) throw new Error(`Proof endpoint returned ${response.status}.`);
  const bundle = await body(response);
  if (mediaType === v1) return { mediaType, bundle, material: [] };
  // The verifier checks each blob against the digest the bundle names, so
  // these bytes need no trust and may come from the HTTP cache.
  const material = await Promise.all(materialLabels.map(async (label) => {
    const blob = await fetchFn(`${origin}/.well-known/confidential/proof-material/${hex(field(bundle, label))}`,
      { credentials: 'omit', redirect: 'error' });
    if (!blob.ok) throw new Error(`Proof material endpoint returned ${blob.status}.`);
    return body(blob);
  }));
  return { mediaType, bundle, material };
}

export function appraise(proof, policy, context) {
  const contextJson = JSON.stringify(context);
  return JSON.parse(proof.mediaType === v2
    ? verify_bundle_v2(proof.bundle, ...proof.material, policy, contextJson)
    : verify_bundle(proof.bundle, policy, contextJson));
}

export function hex(bytes) { return [...bytes].map((byte) => byte.toString(16).padStart(2, '0')).join(''); }

// Stops at the limit instead of buffering first: the target is untrusted
// and chooses how much it sends.
async function body(response) {
  if (!response.body) return new Uint8Array();
  const reader = response.body.getReader();
  const chunks = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > 1048576) {
      await reader.cancel();
      throw new Error('Proof endpoint response exceeds the size limit.');
    }
    chunks.push(value);
  }
  const bytes = new Uint8Array(size);
  let offset = 0;
  for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.byteLength; }
  return bytes;
}

// CE-v1 records: u16 label length, label, u32 value length, value.
export function* records(bytes) {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  for (let offset = 0; offset < bytes.length;) {
    const start = offset;
    const labelEnd = offset + 2 + view.getUint16(offset);
    const valueStart = labelEnd + 4;
    offset = valueStart + view.getUint32(labelEnd);
    yield { label: new TextDecoder().decode(bytes.subarray(start + 2, labelEnd)), start, value: bytes.subarray(valueStart, offset) };
  }
}

function field(bytes, wanted) {
  for (const record of records(bytes)) if (record.label === wanted) return record.value;
  throw new Error(`Proof bundle has no ${wanted} field.`);
}

function base64url(bytes) {
  let binary = ''; for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replaceAll('+', '-').replaceAll('/', '_').replaceAll('=', '');
}
