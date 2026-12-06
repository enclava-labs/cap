
  import init, { verify_bundle, verify_bundle_sha256 } from './pkg/enclava_verifier_wasm.js';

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

  function mutateRecord(bytes, wanted) {
    const mutated = bytes.slice();
    for (let offset = 0; offset < mutated.length;) {
      const labelLength = (mutated[offset] << 8) | mutated[offset + 1];
      offset += 2;
      const label = new TextDecoder().decode(mutated.subarray(offset, offset + labelLength));
      offset += labelLength;
      const valueLength = new DataView(mutated.buffer, mutated.byteOffset + offset, 4).getUint32(0);
      offset += 4;
      if (label === wanted) {
        mutated[offset] ^= 1;
        return mutated;
      }
      offset += valueLength;
    }
    throw new Error(`bundle has no ${wanted} record`);
  }

  async function loadCase() {
    if (!target) {
      const encoded = (await (await trackedFetch('../../crates/enclava-verifier/tests/fixtures/prove-it-live.bundle.b64')).text())
        .replaceAll(/\s/g, '');
      return {
        bundle: Uint8Array.from(atob(encoded), byte => byte.charCodeAt(0)),
        policy: new Uint8Array(await (await trackedFetch('../../crates/enclava-verifier/tests/fixtures/prove-it-live.policy.json')).arrayBuffer()),
        context: {
          challenge_nonce: '01'.repeat(32),
          expected_target_origin: 'https://prove-it-independent-dev.e72a13df.dev.enclava.work',
          now_unix_seconds: 1785844800,
          observed_channel_spki_sha256: null
        }
      };
    }

    const origin = new URL(target);
    if (origin.protocol !== 'https:' || origin.origin + '/' !== origin.href) throw new Error('target must be a bare HTTPS origin');
    const nonce = crypto.getRandomValues(new Uint8Array(32));
    const encodedNonce = btoa(String.fromCharCode(...nonce)).replaceAll('+', '-').replaceAll('/', '_').replaceAll('=', '');
    const proofUrl = `${origin.origin}/.well-known/confidential/proof-bundle?nonce=${encodedNonce}`;
    const response = await trackedFetch(proofUrl, {
      headers: { Accept: 'application/vnd.enclava.proof-bundle.v1' },
      credentials: 'omit', cache: 'no-store', redirect: 'error'
    });
    if (!response.ok || response.headers.get('content-type') !== 'application/vnd.enclava.proof-bundle.v1') {
      throw new Error(`proof endpoint returned ${response.status}`);
    }
    const policyUrl = params.get('policy') || '/policy.json';
    const policy = new Uint8Array(await (await trackedFetch(policyUrl)).arrayBuffer());
    const external = requests.filter(url => url.origin !== location.origin);
    if (external.length !== 1 || external[0].href !== proofUrl) throw new Error('unexpected external verifier request');
    return {
      bundle: new Uint8Array(await response.arrayBuffer()), policy,
      context: {
        challenge_nonce: [...nonce].map(byte => byte.toString(16).padStart(2, '0')).join(''),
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
    if (params.get('mutate')) testCase.bundle = mutateRecord(testCase.bundle, params.get('mutate'));
    const context = JSON.stringify(testCase.context);
    const result = JSON.parse(verify_bundle(testCase.bundle, testCase.policy, context));
    const hash = verify_bundle_sha256(testCase.bundle, testCase.policy, context);
    let expectedResult = result.verdict === expectedVerdict &&
      (!expectedReason || result.checks.some(check => check.reason_code === expectedReason));
    if (expectedVerdict === 'PASS') {
      const rejected = JSON.parse(verify_bundle(testCase.bundle, rejectMeasurement(testCase.policy), context));
      expectedResult = expectedResult && rejected.verdict === 'FAIL' &&
        rejected.checks.some(check => check.reason_code === 'SNP_MEASUREMENT_REJECTED');
    }
    const fixtureHash = ({
      measurement: '237db3c80fba0247300bd3f1c7a0c8dcb5eab466abed7f4ef77ac3d800a57171',
      snp_report: '126aebf601addab6ba59042e0af6876d620a8fe45712409cbea4a8c5c719aec2',
      sigstore_material: 'acd3c866d7a105219321e411c4659fed864489591f14e990c5b2e325995de019',
      provenance_oci_material: 'c274cb36a5a1a500e4663379e4f3c582afd48a0db42bac0486b66fb61af17a2a'
    })[params.get('mutate') || params.get('reject')] ||
      'fe3c90979a1997c7488fb4276f1c86d6840060683e3fb3cec436cb79dbec44dc';
    const fixtureHashMatches = target || hash === fixtureHash;
    document.querySelector('#result').textContent =
      expectedResult && fixtureHashMatches
        ? `PASS ${hash}` : `FAIL ${result.verdict} ${hash}`;
  } catch (error) {
    document.querySelector('#result').textContent = `ERROR ${error}`;
  }
