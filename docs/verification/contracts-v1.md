# Independent verification contracts v1

These contracts separate observed evidence from independently selected policy. A target or
appraiser-provided policy is never selected automatically, and no result may be `PASS` without an
explicit policy whose required security checks all pass.

## Proof endpoint

`GET /.well-known/confidential/proof-bundle?nonce=<base64url-no-pad-32-bytes>` with
`Accept: application/vnd.enclava.proof-bundle.v1` returns that same media type, `Cache-Control:
no-store`, and `Access-Control-Allow-Origin: *`. The endpoint supports GET and credential-free CORS
preflight only.

The body is CE-v1: `label_len:u16be || label || value_len:u32be || value`. It contains these fields
exactly once and in this order:

| Label | Maximum bytes |
|---|---:|
| `purpose` (`enclava-proof-bundle`) | 64 |
| `schema_version` (`1`) | 16 |
| `target_origin` | 2,048 |
| `challenge_nonce` | 32 exactly |
| `created_at_unix_seconds` | 20 |
| `snp_report` | 4,096 |
| `tls_leaf_der` | 16,384 |
| `proxy_receipt_public_key` | 4,096 |
| `amd_endorsements` | 131,072 |
| `cc_init_data_toml` | 196,608 |
| `workload_artifacts_json` | 196,608 |
| `trustee_policy_json` | 49,152 |
| `sigstore_material` | 196,608 |
| `provenance_oci_material` | 311,296 |

The whole bundle is limited to 1,048,576 bytes. The last five fields including CE framing are the
static verification-material blob and are limited to 716,800 bytes. Unknown, missing, duplicated,
reordered, oversized, truncated, unsupported-version, or trailing input is invalid. `bundle_id` is
SHA-256 of the exact response bytes. The creation time is informational and never establishes
freshness.

### Portable provenance (both bundle versions)

The `provenance_oci_material` field uses CE-v1 framing. Keep the complete
`enclava-provenance-oci-material-v1` transcript when it fits. If its declared
size including framing exceeds 311,296 bytes, the API can instead emit
`enclava-provenance-oci-material-v2` under the **same** limit. This changes
only the inner `purpose`, not the proof bundle version or signed image.

The compact transcript contains `purpose`, `image_digest`, `image_manifest`
(the original index), then every index-bound `provenance_manifest` in index
order, each followed by its `provenance_blob` records in layer order. Preserve
the exact manifest bytes. Omit only layers with media type
`application/vnd.in-toto+json` and `in-toto.io/predicate-type` equal to
`https://spdx.dev/Document` when the same manifest has an in-toto layer
annotated `https://slsa.dev/provenance/v1`. All other layers are mandatory.
Verify manifest and retained blob digests against their parent descriptors;
reject extra records. An omitted SBOM is not verified. Annotations select
bytes, not trust: signature, statement, policy and platform subject checks
still apply. The compact rule never applies to signatures or v1 material.

### Proof-bundle admission

The proof endpoint admits a bounded number of bundle requests per proxy deployment: at most
**120 per minute for each publicly-routable client source address**, and at most **600 per minute
in total**. Both windows are 60 seconds wide. A request that exceeds either limit is refused with
`429 {"error": "rate_limited"}` and a `Retry-After` header holding the whole seconds until the
refusing window has room again, rounded up and never less than 1; the header is exposed to
cross-origin verifier pages. A client that honors `Retry-After` and resends is admitted at that
boundary.

Requests that arrive through an intermediary whose address is not publicly routable — a
passthrough edge proxy that does not forward the client address, so the serving process reports
the proxy's cluster-internal address for every client — count only against the global window and
never as one source. Such a shared address therefore cannot lock every client behind it out of
the per-source window.

An admitted request that reaches the endpoint while another bundle is being generated waits up
to **5 seconds** for the single generation slot. A waiter holds no proof material while it waits,
and the global window bounds how many requests can be waiting at once. A request that is still
waiting when those 5 seconds elapse is refused with `429 {"error": "quote_busy"}` and **no
`Retry-After` header**: the slot frees when the in-flight generation finishes, which is not known
in advance, and this request has already waited the bounded time.

Bundle generation itself is bounded at **20 seconds**. A generation that does not finish within
that time fails with `504 {"error": "proof_generation_timeout"}`; a client may retry such a
request subject to the same admission windows above.

## Trust policy

Policy is separately supplied JSON with `schema_version: "enclava-trust-policy-v1"`, optional
display-only `label`, and explicit `required_checks`. Version 1 policy constraints cover trusted AMD
roots and TCB/SNP policy/48-byte measurements; Sigstore/Fulcio/Rekor roots and transparency;
source, workflow, issuer, builder and ref; platform, organization and policy-signing roots; target
origin/deployment identity; image digests; runtime/sidecar/artifact relationships; nonce, receipt,
clock-skew and signed revocation-freshness requirements; and whether
`transport.tls_channel_spki` is required. Exact policy bytes are hashed as supplied.

The policy's `amd.measurement` values are always the complete 48-byte SNP launch measurement. A
legacy signed deployment descriptor may carry and compare only its historical 32-byte prefix so
old descriptor signatures remain valid during migration; that compatibility check cannot replace
the full-width policy check required for an independent `PASS`.

`appraiser.keys` independently pins each accepted Ed25519 key by identifier, public key, validity
interval, and revocation status. Receipt lifetime and clock-skew bounds are policy inputs. A
response-carried key is informational and must exactly match an independent pin.

### Optional exact-deployment admission (`target.deployment_ids`)

`target.deployment_ids` is an optional allowlist of CAP deployment UUIDs. When present, the
`deployment.identity` check additionally requires the signed deployment descriptor's `deploy_id`
to equal one entry, compared as the canonical hyphenated lowercase UUID string. An explicitly
empty list rejects every deployment and is never a wildcard; malformed or unmatched entries fail
closed. The present-field contract is array-only: an explicit `null`, like any other non-array
value or non-string entry, is malformed policy (`policy.structure` fails with
`MALFORMED_POLICY`) and never silently widens admission. When the field is absent,
`deployment.identity` keeps the broader organization/application identity contract, so existing
policies are unaffected.

Release-admission policies set exactly one CAP deployment UUID in `target.deployment_ids` and
`transport.require_tls_channel_spki: true`, pinning the appraised bundle to the retained
deployment and the observed TLS channel. Policies carrying `target.deployment_ids` are rejected
by older verifiers (their strict `deny_unknown_fields` parsing refuses the unknown field), which
is the intended fail-closed behavior: every consumer that appraises such policies must be
updated to this verifier version or newer before the field is distributed.

## Appraisal result

The JSON result fields are `verdict`, `bundle_sha256`, `policy_sha256`, `target_origin`,
`challenge_nonce`, `verified_at`, `verifier_version`, ordered `checks`, and ordered `warnings`.
Checks contain `id`, `outcome`, optional `observed`/`expected`, and `reason_code`. Canonical result
hashing uses CE-v1 records in that field order, followed by repeated `check` records (whose values
are CE-v1 check records with explicit presence bits for both optional fields), then repeated
`warning` records.

`PASS` requires every policy-required check to pass. A required mismatch or invalid evidence is
`FAIL`; no policy, insufficient policy, or an unavailable required context fact is `INCONCLUSIVE`.
`transport.tls_channel_spki` is `SKIPPED` with `CHANNEL_SPKI_UNAVAILABLE` when the verifier did not
observe the live TLS connection. A policy requiring it cannot pass in that context.

`amd.revocation.freshness` carries its verified evidence deadline: on `PASS`, `observed` is the
earliest expiry (unix seconds, string) among the verified inputs — the CRL `nextUpdate`, the
ARK/ASK/VCEK certificate `notAfter` values, and `thisUpdate` plus the policy's revocation maximum
age — and `expected` is the verification instant plus that same maximum age, so `observed <=
expected` on every `PASS`. On `FAIL` both fields are null and `reason_code` names the rejection.
Clients bound any cache of the verdict by `min(configured_ttl, observed - now - skew)` and refuse
to cache below their own skew allowance; when the client's clock reads later than the verifier's
(`observed - now` would go negative), the subtraction saturates at zero and the same
refuse-to-cache rule applies — it is never a negative TTL. The TLS-leaf binding is key-binding (SPKI), not a
validity-window check.

Machine-readable appraiser/result schemas are in `schema/`; stable codes are listed in
`reason-codes-v1.md`. The canonical Rust receipt verifier is `verify_appraisal_response`.

## Policy-signing-service authority fields

The policy-signing-service bootstrap/rotate responses carry an
`owner_pubkey_fingerprint` field. Despite the name, **it is `hex(raw 32-byte
owner Ed25519 public key)`, not a SHA-256 digest**. Every in-repo
"fingerprint" is a digest (`owner_key_fingerprint` in
`enclava-api/src/routes/orgs.rs`, keyring fingerprints in
`enclava-cli/src/keyring.rs`); this field is the sole exception because the
encoding is owned by the policy-signing-service. Consumers byte-compare it
against `hex::encode(<pubkey>)`; if the service ever emits a real digest those
consistency checks fail closed (bootstrap/rotation refuses). Changing the
encoding is a coordinated contract change (AGENTS.md blocking rules apply).
