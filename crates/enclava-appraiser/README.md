# enclava-appraiser

Stateless HTTP service that wraps `enclava-verifier` so external callers can appraise Enclava
proof bundles (v1 and v2) and optionally receive Ed25519-signed appraisal receipts.

## Endpoints

| Method & Path | Purpose |
| --- | --- |
| `GET /healthz` | Liveness probe (`204 No Content`) |
| `POST /v1/appraise` | Verify a proof bundle against an inline or configured policy |

### `POST /v1/appraise`

- Request `Content-Type`: `application/vnd.enclava.appraisal-request.v1+json`
- Response `Content-Type`: `application/vnd.enclava.appraisal-response.v1+json`
- Max request body: `1,600,000` bytes

Provide exactly one of `policy_base64` (inline trust policy JSON, standard base64) or
`policy_id` (pre-configured via `ENCLAVA_APPRAISER_POLICIES_JSON`). For v2 proof bundles,
also include `material_base64` with the three content-addressed blobs.

## Configuration

| Environment variable | Default | Purpose |
| --- | --- | --- |
| `ENCLAVA_APPRAISER_BIND` | `0.0.0.0:8080` | Listen address |
| `ENCLAVA_APPRAISER_POLICIES_JSON` | `{}` | JSON map of `policy_id` -> base64 policy bytes |
| `ENCLAVA_APPRAISER_SIGNING_KEY_BASE64` | unset | Optional 32-byte Ed25519 seed for signed receipts |
| `ENCLAVA_APPRAISER_KEY_ID` | required with signing key | Non-empty key identifier embedded in receipts |
| `ENCLAVA_APPRAISER_RECEIPT_LIFETIME_SECONDS` | `300` | Receipt validity window in seconds (`>= 1`) |

## Run locally

```bash
cargo run -p enclava-appraiser
curl -i http://127.0.0.1:8080/healthz
```

See [docs/verification/appraiser-api-v1.md](../../docs/verification/appraiser-api-v1.md) for the
full API contract.
