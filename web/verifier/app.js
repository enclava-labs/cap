import init from './pkg/enclava_verifier_wasm.js';
import { appraise, fetchProof, hex } from './proof.js';

const form = document.querySelector('#verify-form');
const status = document.querySelector('#status');
const resultSection = document.querySelector('#result');
let lastProof;

await init();

form.addEventListener('submit', async (event) => {
  event.preventDefault();
  resultSection.hidden = true;
  status.textContent = 'Fetching fresh evidence…';
  try {
    const target = new URL(document.querySelector('#target').value);
    if (target.protocol !== 'https:' || target.origin + '/' !== target.href) throw new Error('Enter a bare HTTPS origin.');
    const nonce = crypto.getRandomValues(new Uint8Array(32));
    lastProof = await fetchProof(target.origin, nonce);
    const policy = new Uint8Array(await document.querySelector('#policy').files[0].arrayBuffer());
    const appraisal = appraise(lastProof, policy, {
      challenge_nonce: hex(nonce), expected_target_origin: target.origin,
      now_unix_seconds: Math.floor(Date.now() / 1000), observed_channel_spki_sha256: null
    });
    render(appraisal);
    status.textContent = 'Verification complete.';
  } catch (error) {
    status.textContent = `Verification could not complete: ${error.message}`;
  }
});

document.querySelector('#download').addEventListener('click', () => {
  if (!lastProof) return;
  const link = document.createElement('a');
  link.href = URL.createObjectURL(new Blob([lastProof.bundle], { type: lastProof.mediaType }));
  link.download = `enclava-proof-${Date.now()}.ce`;
  link.click();
  URL.revokeObjectURL(link.href);
});

function render(appraisal) {
  document.querySelector('#verdict').textContent = appraisal.verdict;
  document.querySelector('#verdict').dataset.verdict = appraisal.verdict;
  const checks = document.querySelector('#checks');
  checks.replaceChildren(...appraisal.checks.map((check) => {
    const row = document.createElement('tr');
    for (const value of [check.id, check.outcome, check.reason_code]) {
      const cell = document.createElement('td'); cell.textContent = value; row.append(cell);
    }
    return row;
  }));
  document.querySelector('#channel-warning').hidden = !appraisal.checks.some((check) =>
    check.id === 'transport.tls_channel_spki' && check.outcome === 'SKIPPED');
  resultSection.hidden = false;
}
