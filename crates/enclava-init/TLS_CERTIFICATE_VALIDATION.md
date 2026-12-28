# Static TLS certificate validation (enclava-init)

`src/tls_certificate.rs` provisions the tenant-ingress TLS certificate through
the workload-attested broker and validates retained state on the encrypted
`tls-state` volume before reuse.

## Trust model

- Every chain — retained on disk or freshly delivered by the broker — is
  validated with `rustls-webpki` `EndEntityCert::verify_for_usage` for
  `serverAuth` against the independently trusted public root store
  (`webpki-roots`, the Mozilla CA certificate programme). Path building
  enforces per-certificate signatures, issuer validity windows, CA basic
  constraints/path lengths, name constraints, and the serverAuth EKU.
- Certificates carried inside a chain never extend the trust store. A
  trailing self-signed root, a root sent in the same broker response, a
  leaf-only chain, or a chain rooted at an untrusted CA all fail closed.
- The leaf must cover every configured hostname, and a signature probe
  verifies the leaf was issued for exactly the retained/generated private key.
- The public root store deliberately does not contain the Let's Encrypt
  **staging** roots, so staging-issued chains are rejected by default.
- A deployment whose tenant ACME issuer is not publicly trusted (the
  Let's Encrypt staging directory, a private PKI) pins its reviewed trust
  anchors through the platform instead: `TLS_CERTIFICATE_TRUST_ANCHORS_PEM`
  (operator configuration, reviewed in the platform's GitOps surface) is
  rendered as `tls_certificate_trust_anchors_pem` into the **signed
  cc_init_data** and into the workload ConfigMap, and the init
  cross-checks the ConfigMap value against the signed claim before any
  value is used (a host-swapped bundle is refused). The configured
  anchors **replace** the public store for every chain check —
  provisioning, renewal, and the served-certificate probe. The anchors
  are never inferred from URLs, chain contents, or broker responses; a
  present-but-empty or malformed bundle fails closed and never falls
  back to the public store.

## Retained-state policy

- Reuse is only permitted when `certificates/tls.crt` and
  `certificates/tls.key` are regular files (no symlinks, including dangling
  ones; no directories or other non-regular inodes; stat errors fail) and the
  full anchored validation passes. Repeated valid reuse performs zero broker
  calls.
- Invalid retained state aborts init without ordering a replacement
  certificate and without replacing the retained private key. This covers
  malformed, untrusted, and key-mismatched state, and certificates that are
  expired but were *not* otherwise valid within their own window (see
  renewal below). Recovery is explicit operator removal of the stale
  `tls.crt`.
- One coverage exception: a retained chain that is otherwise trustworthy
  (regular files, key binding, anchored path — re-checked with the
  hostname test removed) but does not cover the configured hostname set is
  re-ordered with the retained key instead of aborting: the configured set
  can legitimately grow after the first deploy (a custom domain verified
  on an already-deployed app). An un-parseable *configured* hostname is
  NOT a coverage miss and still aborts.
- Only an actually missing certificate (`ENOENT`) starts FIRST issuance
  — distinct from the re-ordering paths above (coverage miss, renewal),
  which run with `tls.crt` present. A certificate-less retained key is
  kept and reused for the new CSR, so an interrupted first issuance
  retries with the same key.
- Fresh broker responses are validated with the same anchored checks before
  `tls.crt` is written.

`notBefore` tolerates at most 300 s of clock skew (validation is retried at
the certificate's own `notBefore`); expiry is strict at the current time.

## Renewal

A retained certificate is **due** when it is expired but otherwise valid —
the full anchored validation passes when evaluated at the start of the
leaf's own validity window — or when it is valid but its remaining lifetime
is under one third of its total validity (`notAfter − notBefore`, ~30 days
for a 90-day Let's Encrypt certificate).

- Due certificates are renewed through the same broker path as first
  issuance. The CSR is built from the *retained* private key and the
  configured hostnames, so the ACME order carries the exact same identifier
  set and the CA counts it as a renewal rather than a new certificate. The
  retained key is never rotated or regenerated while a certificate exists.
- The renewed chain is validated with the identical anchored checks before
  `tls.crt` is replaced atomically (`writes::atomic_write`).
- If renewal fails while the retained certificate is still unexpired, it
  keeps serving: the failure is logged as a warning and the next check
  retries. If the retained certificate is expired, a failed renewal is the
  terminal provisioning error.
- Checks run at every boot and, in broker mode, every 15 minutes inside
  the enclava-init stay-alive loop (the same persisted ACME cooldown
  marker and per-attempt attestation token apply). Each check is a cheap
  local validation: the broker is contacted only when the certificate is
  due and no persisted cooldown deadline is still pending, so a deferred
  rate-limited renewal retries within 15 minutes of the cooldown ending.
  Only the boot check waits out a rate limit, and only while the
  remaining cooldown fits a single honored wait (four hours): a pending
  persisted deadline beyond that defers too — the persisted deadline is
  honored policy-independently out to eight days (covering the provider's
  weekly windows), so a runtime-deferred cooldown also suppresses a new
  order when a restart takes the boot path. The runtime renewal never
  sleeps on an ACME cooldown — a still-pending persisted deadline returns
  before any broker request, and a fresh `acme_rate_limited` response
  persists the broker's deadline and defers to a later check, so a long
  provider cooldown neither parks the loop nor triggers a re-order inside
  the limit. A successful renewal is
  mirrored into the caddy runtime handoff atomically — `tls.crt` only,
  since renewals reuse the retained key and the runtime `tls.key` never
  changes; tenant-ingress watches `tls.crt` and, on a change, restarts caddy
  (the generated Caddyfile runs with `admin off`). When the line directly
  after the signed agent policy's volume layout marker (which stays first) is
  `# enclava-cap-tenant-ingress: reload-v1`, the wrapper instead runs a copy of
  the Caddyfile with the admin API on a Unix socket in the container's `/tmp`
  and reloads it, so the listener stays up. The reload script is used only for
  the restricted profile; other profiles keep restart pickup. A renewal counts only once the
  listener serves the new leaf. A rejected replacement is retried with backoff;
  a valid one still unserved after three reloads, or while the served leaf
  expires within a day, is picked up by restart. If the copy cannot be made or
  caddy does not start with the socket, the wrapper falls back to restart
  pickup. It never starts caddy with an admin endpoint other than that socket
  or disabled. Its messages go to
  the container's stderr, which the guest discards; the served-TLS readiness
  check above is what shows an expired leaf. The signing service mirrors the script
  text byte for byte. The variant belongs to the signed artifact: to check a
  submitted one, CAP asks the signing service to regenerate the variant its
  policy carries (`tenant_ingress_reload`), so the service's
  `TENANT_INGRESS_RELOAD_MARKER` only decides new policies and can be switched
  at any time. Rollout order: every signing-service and CAP instance on a
  release with that field first (rendering the reload script is not enough),
  then the setting. A CAP build without marker support breaks
  re-renders of marked deployments, so rollback builds must keep it.
- In broker mode readiness is re-evaluated continuously from the
  certificate tenant-ingress actually serves, not any file: a dedicated
  served-TLS readiness watch thread (spawned by the stay-alive loop, so a
  slow broker renewal request can never delay it) runs a full validating
  TLS handshake against `127.0.0.1:10443` (SNI = first configured
  hostname) — chain anchored to the same public root store, hostname,
  and validity windows — bounded by an absolute deadline. The watch
  never writes `init-ready` (that file is also the startup gate
  enclava-wait-exec blocks caddy on); instead a probe failure — refused
  connection, timeout, TLS alert, untrusted chain, expired or
  not-yet-valid leaf, or wrong name — writes `/run/enclava/tls-unusable`
  atomically and success removes it. Boot creates the marker in broker
  mode (readiness stays closed until the first successful probe clears
  it) and clears any stale one in non-broker mode, where nothing would
  ever remove it. `--probe-ready` reports ready only when `init-ready`
  says `ready` and the marker is absent, so readiness withdrawal lands
  in about 45 s (≤10 s check cadence + 5 s handshake deadline + the
  Kubernetes probe's 30 s threshold) while a failed probe retries every
  5 s, letting a not-yet-listening caddy at boot recover within seconds.

### Failed re-order backoff

When a *coverage re-order* — the retained certificate is still valid but
the configured hostname set grew — fails for a non-waitable reason (broker
5xx, ACME rejection, delegation CNAME removed after verify), init persists
a 30-minute backoff deadline in the same `certificates/acme-retry.json`
marker the rate-limit cooldown uses, keyed by the same request
fingerprint. Until the deadline passes, every later attempt — pod restart
*or* renewal tick — defers instead of re-ordering, logging
`coverage re-order failed; bounding re-orders with a persisted backoff`
with the `retry_after` deadline: the workload keeps booting and serving on
the retained certificate. The backoff costs at most one broker order per
30-minute window per app. Any change to the hostname set changes the
fingerprint and bypasses the marker immediately, and the first successful
order clears it; a failed marker write is only a warning — it never masks
the broker failure.
