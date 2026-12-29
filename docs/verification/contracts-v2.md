# Independent verification contracts v2

Version 2 of the proof bundle (issue #459) removes the per-request
re-send of ~330 KB of static verification material: the response
carries only what is specific to the quote and the client (~2 KB), and
the static material is fetched once per digest and verified exactly as
in v1. **Every v1 contract, wire byte, and check keeps its meaning**
(`contracts-v1.md` is unchanged and still authoritative for v1); this
document only adds the v2 surface.

## Negotiation and fallback

The client sends `Accept: application/vnd.enclava.proof-bundle.v2,
application/vnd.enclava.proof-bundle.v1`. The proxy branches only on
the **presence** of the v2 media type in `Accept` (no q-values): a v1
proxy ignores `Accept` entirely and answers v1, so a v2 client falls
back with no extra round trip, and the client's dispatch is on the
response `Content-Type` alone.

| | v1 proxy | v2 proxy |
|---|---|---|
| v1 client | today's behavior, unchanged | v1 (byte-identical) |
| v2 client | v1 answer; the client falls back | v2 (~2 KB + inclusion proof) |

A v1 parser rejects a v2 shape by construction (13 records against the
expected 14 → `FieldCount`) and the v2 parser rejects a v1 shape
symmetrically; no byte sequence is ever interpreted as both versions.

## The v2 response

`GET /.well-known/confidential/proof-bundle?nonce=<base64url-no-pad-32-bytes>`
with the v2 media type in `Accept` returns
`application/vnd.enclava.proof-bundle.v2`, `Cache-Control: no-store`,
credential-free CORS, and CE-v1 fields exactly once in this order:

| Label | Maximum bytes |
|---|---:|
| `purpose` (`enclava-proof-bundle`) | 64 |
| `schema_version` (`2`) | 16 |
| `target_origin` | 2,048 |
| `challenge_nonce` | 32 exactly |
| `created_at_unix_seconds` | 20 |
| `snp_report` | 4,096 |
| `nonce_tree_size` (decimal, 1 to 16,384) | 5 |
| `nonce_leaf_index` (decimal, strictly below the tree size) | 5 |
| `nonce_inclusion_path` (32-byte hashes, at most 14) | 448 |
| `proxy_receipt_public_key` | 4,096 |
| `tls_leaf_sha256` | 32 exactly |
| `amd_endorsements_sha256` | 32 exactly |
| `static_material_sha256` | 32 exactly |

Every decimal field is canonical (ASCII digits only — no sign or `+`
prefix, no leading zeros; `tree_size` 1 to 16,384; `leaf_index`
strictly below `tree_size`).

## The nonce tree and report data v2

Per request the proxy computes the **v1 transcript hash, unchanged**:

```
t = SHA-256(CE-v1[ purpose = "enclava-tee-tls-v1", domain, nonce, leaf_spki_sha256 ])
```

A batch of `n` transcript hashes, in arrival order, forms an RFC 6962
Merkle tree (leaf hash `SHA-256(0x00 || t)`, node hash
`SHA-256(0x01 || left || right)`); the verifier's
`rfc6962_inclusion_root` (the shared core also used for Rekor proofs)
walks the client's audit path. The quote's report data is a NEW CE-v1
purpose, coexisting with v1:

```
report_data = hex( SHA-256(CE-v1[
                 purpose               = "enclava-tee-report-data-v2",
                 nonce_tree_size       = decimal n,
                 nonce_root            = root,
                 receipt_pubkey_sha256 ]) )
```

Every report_data reader compares bytes, so an unknown purpose is a
plain mismatch (reject) at every reader — v1 and v2 coexist on one
deployment; each quote carries exactly one report_data and the route
chooses which is produced. The tree size is bound so a proof cannot be
reinterpreted against a different tree shape. The inclusion walk, the
leaf rule, and the report-data construction are pinned by the
reference-tree tests in `crates/enclava-verifier`.

## The material route

`GET /.well-known/confidential/proof-material/<sha256-hex>` returns the
named blob as `application/octet-stream` with `Cache-Control: public,
max-age=31536000, immutable` and credential-free CORS, or `404`. The
three blobs are the v1 values: `tls_leaf_der`, `amd_endorsements`, and
the five static fields as ONE blob (the CE-v1 encoding of the v1 static
tail: `cc_init_data_toml`, `workload_artifacts_json`,
`trustee_policy_json`, `sigstore_material`, `provenance_oci_material`,
in bundle order). A blob is verified against its digest and then
through the UNCHANGED v1 checks; a blob that does not match its digest
is rejected. The proxy keeps serving a hash for a while after it stops
referencing it (the last-2 keep window), so a response issued just
before a certificate renewal or CRL refresh can still be completed. A
`404` for a digest that a response named means the proxy no longer
holds the blob: it left the keep window, or the proxy restarted and has
not issued a quote since (the endorsements blob exists only after a
quote). The client requests a new bundle; it does not retry the digest.

## Verification

A v2 verification (`enclava_verifier::verify_v2`) runs, in order:

1. parse the 13-field response (the table's exact order and limits);
2. fetch the three blobs, check each `SHA-256` against its digest field
   (`material.*_sha256` checks), and decode the static blob with the v1
   static field specs;
3. compute the transcript hash (v1 bytes), leaf-hash it, and walk the
   audit path with `rfc6962_inclusion_root` (`binding.nonce_inclusion`);
   the derived root is bound through the v2 report-data construction
   against the quote (`binding.report_data`);
4. reassemble the fields into the v1 bundle shape and run EVERY other
   v1 check unchanged — the SNP report signature, the AMD chain,
   revocation freshness, measurement, TCB, guest policy, artifacts,
   supply chain, and `binding.challenge_nonce`.

`bundle_sha256` in the result is SHA-256 of the v2 response bytes,
which commit to the three blobs by hash.

A client that verifies repeatedly keeps check outcomes in a
`VerificationCache` and calls `enclava_verifier::verify_v2_cached`,
which returns the same result as `verify_v2`. Each kept outcome is
keyed by the digests of every input it was computed from:

- the certificate chain and the clock-independent revocation facts (CRL
  signature, revoked serials, validity and update times), by
  `(amd_endorsements_sha256, policy_sha256)`;
- the report signature and VCEK binding, by
  `(SHA-256 of snp_report, amd_endorsements_sha256)`;
- the artifact, platform and supply-chain checks, by
  `(static_material_sha256, policy_sha256)` plus the report's
  `host_data` and `measurement`.

The `material.*_sha256` digests, the nonce, origin, channel and
inclusion bindings, `policy.target_origin`, and the time-dependent
checks (revocation freshness, certificate validity) run on every call.
A new quote therefore costs the three blob hashes, one inclusion proof
and one P-384 signature check; a further nonce under the same quote
skips the signature check.

Check identifiers, the trust policy schema, and `VerificationContext`
do not change; the v2-only check ids are `material.*_sha256`,
`material.static_material_structure`, and `binding.nonce_inclusion`.
Reason codes: `MATERIAL_DIGEST_MISMATCH`, `MATERIAL_TOO_LARGE` (a blob
beyond the v1 field limit, rejected before any parsing),
`MATERIAL_MALFORMED`, `NONCE_INCLUSION_INVALID` (plus
`REPORT_DATA_MISMATCH` as in v1).

## Consumers

- **CLI**: `enclava verify <origin>` negotiates v2-first and dispatches
  on the response media type. With `--save-bundle` it advertises v1
  ONLY, so the saved file is a standalone record; a v2 response is not,
  because appraising it again needs the material route. `enclava verify
  --bundle` still accepts a saved v2 response (one saved by CLI
  `v0.1.23` or by the browser verifier) and re-verifies it by
  re-fetching its material from the bundle's own origin (that fetch
  reveals the operator's interest in that origin to that origin's
  server — the digest is content-addressed, so nothing else leaks; a
  no-network historical mode for v2 is a consumer decision, not a
  contract change).
  `--describe` advertises v1 ONLY (a v2 proxy answers v1
  byte-identically, so describe keeps working across a proxy upgrade)
  and names a v2 answer explicitly if one arrives anyway. One process
  appraises once, so it does not keep a `VerificationCache`.
- **Appraiser** (`/v1/appraise`): the request gains an OPTIONAL
  `material_base64` object (`tls_leaf_der_base64`,
  `amd_endorsements_base64`, `static_material_base64`), required when
  (and only when) the bundle parses as the 13-field v2 shape; the
  appraiser itself stays I/O-free — the caller fetches the blobs. The
  process keeps one `VerificationCache` and appraises v2 through
  `verify_v2_cached`. A repeated appraisal of the same deployment skips
  the checks whose inputs have not changed; the verdict is unchanged.
- **Wasm verifier**: `verify_bundle_v2(bundle_v2, tls_leaf_der,
  amd_endorsements, static_material, policy, context_json)`; the JS
  host fetches the material route. The module keeps one
  `VerificationCache` for its lifetime, so a later call on the same page
  hits it.
- **Browser verifier** (`web/verifier`): the page negotiates v2-first
  like the CLI and fetches the three blobs from the target's material
  route; its download button saves the response bytes of whichever
  version the target answered.
- **Hosted console relay**: stays on v1. It hands a visitor one
  self-contained bundle for offline appraisal, and a v2 response is not
  self-contained.

## Bounds (the v2 route is admission-light)

No per-source window and no per-minute cap: the bounds are the
16,384-leaf batch (`429 batch_full`, `Retry-After: 1`) and the existing
20 s generation timeout. Quote pacing is one pacer per guest VM
(T = 100 ms, at most one quote in flight, at most one start per
interval, idle bypass, turn alternation, both existing routes joining);
for multi-replica deployments the deployment's budget multiplies by
replica count — a documented bound, not a bug. Host-level limits stay
out of scope, as in the issue.

A v2 request whose batch is not given a quote turn within 5 s is refused
with `429 quote_busy` (no `Retry-After`), the backstop the v1 route also
has. Among single-quote requests the attestation route (which CAP's
unlock and teardown paths call) takes its turn before the v1
proof-bundle route, first in, first out within each. The priority is
strict: under sustained attestation load a v1 proof-bundle request waits
behind every attestation request, and the 5 s `quote_busy` refusal is
what bounds that wait.

## Measured capacity

Measured on the development cluster on 14 and 15 December 2026: one
SNP host, one deployment replica, an idle tenant application, clients
outside the cluster. These are measurements, not a service level.

The in-pod ingress sets the rate, not the proxy or the quote pacer. It
spends its CPU limit on proof requests and on the application's own
traffic alike, and that limit follows the application's CPU limit:

| Application CPU limit | Ingress CPU limit | v2 responses per second |
|---|---|---:|
| above 500m and at most 1 | 1 | about 4,950 |
| any other | 500m | about 2,460 |

The first row is a ten-minute run at 1,024 connections: 2,972,033
responses, each one verified `PASS`, no refusal and no error. Across
all runs, at request rates from 539 to 7,210 per second, the deployment
produced between 9.3 and 9.9 quotes per second. A second deployment on
the same host kept its v1 verification time during the load (p95 242 ms
idle, 246 ms under load).

What a client needs for a given rate:

- **Connections.** A client that waits for each answer before it sends
  the next request gets about one answer per connection per pacer turn.
  N verifications per second need at least N/10 connections.
- **CPU.** With `verify_v2_cached` one core spends 0.94 ms on a
  verification under a new quote and 0.26 ms on a further nonce under
  the same quote; without the cache, 6.9 ms.
- **Bytes.** A response was 1,720 bytes against 327,463 for v1; the
  three blobs were 997, 5,701 and 319,250 bytes, fetched once.

Not measured: a busy application in the same VM; more than 1,536
connections; about 1,000 clients starting at once, which produced
request errors in two runs for a reason not yet found; and the host
figures quoted in the issue (190 and 218 quotes per second).

The checked-in tests pin every construction against the live v1
fixture's real material and the reference trees, so they stop at
`REPORT_DATA_MISMATCH`. Full-`PASS` v2 verifications are the acceptance
run above.
