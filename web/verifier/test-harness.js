
  import init, { verify_bundle_sha256 } from './pkg/enclava_verifier_wasm.js';
  import { appraise, fetchProof, hex } from './proof.js';

  const params = new URLSearchParams(location.search);
  const target = params.get('target');
  const expectedVerdict = params.get('expected') || 'PASS';
  const expectedReason = params.get('reason');
  const requests = [];
  const trackedFetch = (input, options) => {
    const url = new URL(input, location.href);
    requests.push(url);
    return fetch(url, options);
  };

  function rejectMeasurement(policy) {
    const text = new TextDecoder().decode(policy);
    const rejected = text.replace(
      /(\"allowed_measurements\"\s*:\s*\[\s*\")[0-9a-f]{96}(\")/i,
      `$1${'00'.repeat(48)}$2`
    );
    if (rejected === text) throw new Error('policy has no accepted 48-byte measurement');
    return new TextEncoder().encode(rejected);
  }

  // CE-v1 records: u16 label length, label, u32 value length, value.
  function* records(bytes) {
    for (let offset = 0; offset < bytes.length;) {
      const start = offset;
      const labelLength = (bytes[offset] << 8) | bytes[offset + 1];
      offset += 2;
      const label = new TextDecoder().decode(bytes.subarray(offset, offset + labelLength));
      offset += labelLength;
      const valueLength = new DataView(bytes.buffer, bytes.byteOffset + offset, 4).getUint32(0);
      offset += 4;
      yield { label, start, value: bytes.subarray(offset, offset + valueLength) };
      offset += valueLength;
    }
  }

  function mutateRecord(bytes, wanted) {
    const mutated = bytes.slice();
    for (const record of records(mutated)) {
      if (record.label === wanted) {
        record.value[0] ^= 1;
        return mutated;
      }
    }
    throw new Error(`bundle has no ${wanted} record`);
  }

  // Serves the v2 twin of a v1 bundle: the same evidence, with its static
  // material moved behind the material route. The fixture's quote binds the
  // v1 report data, so the twin verifies up to exactly that check.
  async function twinFetch(bundle) {
    const fields = {};
    let staticStart;
    for (const record of records(bundle)) {
      fields[record.label] = record.value;
      if (record.label === 'cc_init_data_toml') staticStart = record.start;
    }
    const blobs = [fields.tls_leaf_der, fields.amd_endorsements, bundle.subarray(staticStart)];
    const digests = await Promise.all(blobs.map(async blob => new Uint8Array(await crypto.subtle.digest('SHA-256', blob))));
    const text = value => new TextEncoder().encode(value);
    const response = [
      ['purpose', text('enclava-proof-bundle')], ['schema_version', text('2')],
      ['target_origin', fields.target_origin], ['challenge_nonce', fields.challenge_nonce],
      ['created_at_unix_seconds', fields.created_at_unix_seconds], ['snp_report', fields.snp_report],
      ['nonce_tree_size', text('1')], ['nonce_leaf_index', text('0')], ['nonce_inclusion_path', new Uint8Array()],
      ['proxy_receipt_public_key', fields.proxy_receipt_public_key],
      ['tls_leaf_sha256', digests[0]], ['amd_endorsements_sha256', digests[1]], ['static_material_sha256', digests[2]]
    ].flatMap(([label, value]) => {
      const head = new DataView(new ArrayBuffer(2 + label.length + 4));
      head.setUint16(0, label.length);
      new Uint8Array(head.buffer).set(text(label), 2);
      head.setUint32(2 + label.length, value.length);
      return [head, value];
    });
    return async input => {
      const path = new URL(input).pathname;
      if (path === '/.well-known/confidential/proof-bundle') {
        return new Response(new Blob(response), { headers: { 'content-type': 'application/vnd.enclava.proof-bundle.v2' } });
      }
      const blob = blobs[digests.findIndex(digest => path === `/.well-known/confidential/proof-material/${hex(digest)}`)];
      return blob ? new Response(blob) : new Response(null, { status: 404 });
    };
  }

  // An endless response is refused once it passes the size limit, not after
  // the browser has buffered all it can.
  async function refusesOversized() {
    let sent = 0;
    const endless = new ReadableStream({
      pull(controller) { sent += 65536; controller.enqueue(new Uint8Array(65536)); }
    });
    const oversized = async () => new Response(endless, { headers: { 'content-type': 'application/vnd.enclava.proof-bundle.v2' } });
    try { await fetchProof('https://oversized.invalid', new Uint8Array(32), oversized); } catch { return sent <= 2 * 1048576; }
    return false;
  }

  async function loadCase() {
    if (!target) {
      const encoded = (await (await trackedFetch('../../crates/enclava-verifier/tests/fixtures/prove-it-live.bundle.b64')).text())
        .replaceAll(/\s/g, '');
      const bundle = Uint8Array.from(atob(encoded), byte => byte.charCodeAt(0));
      const fixtureOrigin = 'https://prove-it-independent-dev.e72a13df.dev.enclava.work';
      return {
        proof: params.get('v2')
          ? await fetchProof(fixtureOrigin, new Uint8Array(32).fill(1), await twinFetch(bundle))
          : { mediaType: 'application/vnd.enclava.proof-bundle.v1', bundle, material: [] },
        policy: new Uint8Array(await (await trackedFetch('../../crates/enclava-verifier/tests/fixtures/prove-it-live.policy.json')).arrayBuffer()),
        context: {
          challenge_nonce: '01'.repeat(32),
          expected_target_origin: fixtureOrigin,
          now_unix_seconds: 1785844800,
          observed_channel_spki_sha256: null
        }
      };
    }

    const origin = new URL(target);
    if (origin.protocol !== 'https:' || origin.origin + '/' !== origin.href) throw new Error('target must be a bare HTTPS origin');
    const nonce = crypto.getRandomValues(new Uint8Array(32));
    const proof = await fetchProof(origin.origin, nonce, trackedFetch);
    const policyUrl = params.get('policy') || '/policy.json';
    const policy = new Uint8Array(await (await trackedFetch(policyUrl)).arrayBuffer());
    const external = requests.filter(url => url.origin !== location.origin);
    if (external.length !== 1 + proof.material.length || external.some(url =>
      url.origin !== origin.origin || !url.pathname.startsWith('/.well-known/confidential/proof-'))) {
      throw new Error('unexpected external verifier request');
    }
    return {
      proof, policy,
      context: {
        challenge_nonce: hex(nonce),
        expected_target_origin: origin.origin,
        now_unix_seconds: Math.floor(Date.now() / 1000),
        observed_channel_spki_sha256: null
      }
    };
  }

  try {
    await init();
    const testCase = await loadCase();
    if (params.get('reject') === 'measurement') testCase.policy = rejectMeasurement(testCase.policy);
    if (params.get('mutate')) testCase.proof.bundle = mutateRecord(testCase.proof.bundle, params.get('mutate'));
    const result = appraise(testCase.proof, testCase.policy, testCase.context);
    // The canonical result hash is pinned for v1; a v2 result is named by its response bytes.
    const v2 = testCase.proof.material.length > 0;
    const hash = v2 ? result.bundle_sha256
      : verify_bundle_sha256(testCase.proof.bundle, testCase.policy, JSON.stringify(testCase.context));
    let expectedResult = result.verdict === expectedVerdict &&
      (!expectedReason || result.checks.some(check => check.reason_code === expectedReason));
    if (expectedVerdict === 'PASS') {
      const rejected = appraise(testCase.proof, rejectMeasurement(testCase.policy), testCase.context);
      expectedResult = expectedResult && rejected.verdict === 'FAIL' &&
        rejected.checks.some(check => check.reason_code === 'SNP_MEASUREMENT_REJECTED');
    }
    if (params.get('v2')) {
      expectedResult = expectedResult && result.checks.filter(check => check.outcome === 'FAIL').length === 1 &&
        await refusesOversized();
    }
    const fixtureHash = ({
      measurement: '237db3c80fba0247300bd3f1c7a0c8dcb5eab466abed7f4ef77ac3d800a57171',
      snp_report: '126aebf601addab6ba59042e0af6876d620a8fe45712409cbea4a8c5c719aec2',
      sigstore_material: 'acd3c866d7a105219321e411c4659fed864489591f14e990c5b2e325995de019',
      provenance_oci_material: 'c274cb36a5a1a500e4663379e4f3c582afd48a0db42bac0486b66fb61af17a2a'
    })[params.get('mutate') || params.get('reject')] ||
      'fe3c90979a1997c7488fb4276f1c86d6840060683e3fb3cec436cb79dbec44dc';
    const fixtureHashMatches = target || v2 || hash === fixtureHash;
    document.querySelector('#result').textContent =
      expectedResult && fixtureHashMatches
        ? `PASS ${hash}` : `FAIL ${result.verdict} ${hash}`;
  } catch (error) {
    document.querySelector('#result').textContent = `ERROR ${error}`;
  }
