# enclava-verifier

Deterministic, I/O-free Rust crate that verifies Enclava confidential-workload proof bundles
against an independently supplied trust policy. The same crate powers native callers, the
stateless HTTP appraiser (`crates/enclava-appraiser`), and the browser WASM verifier
(`crates/enclava-verifier-wasm` / `web/verifier`).

## Try it offline in 10 seconds

Verify the bundled real AMD SEV-SNP proof fixture (no Kubernetes cluster, Postgres, or SEV-SNP
hardware required):

```bash
cargo run -p enclava-verifier --example verify_fixture
```

You can also pass your own captured bundle and trust policy:

```bash
cargo run -p enclava-verifier --example verify_fixture -- \
  --bundle path/to/bundle.bin \
  --policy path/to/policy.json \
  --origin https://app.example.com \
  --nonce-hex <64-hex-chars> \
  --now <unix-seconds>
```

## What it checks

- **Proof bundle structure** (v1 monolithic bundles and v2 content-addressed bundles).
- **Challenge & origin binding** — challenge nonce, target origin, and SNP `report_data`
  binding to the attested TLS leaf SPKI hash.
- **AMD SEV-SNP hardware chain** — ARK -> ASK -> VCEK certificate chain, CRL revocation
  evidence, VCEK-to-report binding, TCB version, and ECDSA P-384 report signature.
- **Workload & supply chain** — Kata `cc_init_data` measurement, Trustee policy, workload
  artifacts, and Sigstore/OCI provenance against the caller's `TrustPolicy`.

## Further reading

- [Proof bundle & policy contracts v1](../../docs/verification/contracts-v1.md)
- [Proof bundle contracts v2](../../docs/verification/contracts-v2.md)
- [Reason codes](../../docs/verification/reason-codes-v1.md)
- [Browser WASM verifier](../../web/verifier/README.md)
