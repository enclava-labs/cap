# Deploying CAP API

This guide covers the CAP API service in this repository. It is intended for
operators packaging CAP for a Kubernetes environment, not for hosted Enclava
console users.

For local development, see [README.md](README.md) and [DEV.md](DEV.md). If
you are deploying CAP outside Enclava's own environments, start with
[docs/self-hosting.md](docs/self-hosting.md): the published binaries and images
trust Enclava's installations only, so an independent deployment builds from a
fork.

Installation and configuration come first. Upgrade, recovery, and rollout
notes for existing installations are grouped at the end.

## Local API

The repository includes a development-only Compose stack:

```bash
docker compose up --build
curl http://localhost:3000/health
```

This mode starts PostgreSQL and the API with `ALLOW_EPHEMERAL_KEYS=1`. Do not
use it for any persistent environment: API signing and session keys are rotated
on restart. Compose also sets `CAP_DISABLE_EDGE_RECONCILIATION=true` because it
does not run Kubernetes or tenant HAProxy, and keeps deployment dispatch
disabled. Startup rejects combining the opt-out with enabled dispatch, and
release builds reject the opt-out entirely.

## Production Model

CAP API is a stateless HTTP service backed by PostgreSQL. At startup it:

- installs the rustls crypto provider;
- refuses debug-only flags in release builds;
- connects to PostgreSQL and runs migrations;
- loads API signing, session, and API-key HMAC material;
- verifies the signed platform release when policy-read mode is enabled;
- verifies digest-pinned platform sidecar images with cosign;
- configures DNS, Trustee/KBS, policy signing, registry access, and tenant TEE
  clients.

The API can start without every optional integration, but real confidential
workload deploys require the platform services below.

## Required Services

Production deploys need:

- PostgreSQL for API state.
- A Kubernetes cluster with the confidential runtime class expected by
  `enclava-engine`.
- Trustee KBS reachable by guest attestation and CAP callback paths.
- Policy signing service for generated agent policy and signed policy
  artifacts.
- Digest-pinned `attestation-proxy`, `caddy-ingress`, and `enclava-init`
  images.
- A signed platform release, or environment values that exactly match the
  signed release values.
- DNS credentials when CAP manages tenant hostnames.

## Required Environment

These variables are required for every persistent API process:

| Variable | Purpose |
| --- | --- |
| `DATABASE_URL` | PostgreSQL connection string. Migrations run on startup. |
| `API_SIGNING_KEY_PATH` or `API_SIGNING_KEY_PKCS8_BASE64` | Ed25519 PKCS#8 private key for config JWTs and deployment metadata. |
| `SESSION_HMAC_KEY_PATH` or `SESSION_HMAC_KEY_BASE64` | 32-byte HMAC key for session JWTs and signer-rotation tokens. |

Release builds also require:

| Variable | Purpose |
| --- | --- |
| `API_KEY_HMAC_PEPPER` or `API_KEY_HMAC_PEPPER_BASE64` | Pepper for HMAC-format API keys. Must be at least 32 bytes. |
| `TRUSTEE_POLICY_READ_AVAILABLE=true` | Enables the supported signed-policy and in-TEE verification path. |
| `ENCLAVA_PLATFORM_RELEASE_PROFILE` | Required API runtime profile: `dev`, `preprod`, or `production`. Must match the `API_URL` origin. |

`CAP_MANAGEMENT_MODE=paas_managed` also requires the following. Startup is
refused without them, and `/internal/paas/*` answers 503 if a running config
lacks any of them:

| Variable | Purpose |
| --- | --- |
| `CAP_INTERNAL_SERVICE_TOKEN` | Bearer token PaaS presents on `/internal/paas/*`. `CAP_INTERNAL_SERVICE_TOKEN_NEXT` is also accepted during rotation. |
| `CAP_INTERNAL_ALLOWED_CLIENT_SANS` | Comma-separated client certificate SANs the mTLS proxy may assert in `x-enclava-internal-client-san`. |
| `CAP_INTERNAL_TRUSTED_PROXY_SECRET` | Secret the mTLS proxy injects as `x-enclava-internal-proxy-secret`. Without it, anyone holding the bearer token could assert an allowed SAN. |

For production deploys with policy-read mode enabled:

| Variable | Purpose |
| --- | --- |
| `ATTESTATION_PROXY_IMAGE` | Digest-pinned attestation-proxy image, unless supplied by the platform release. |
| `CADDY_INGRESS_IMAGE` | Digest-pinned tenant ingress image, unless supplied by the platform release. |
| `TRUSTEE_KBS_URL` | HTTPS Trustee KBS URL. Release builds reject `http://` KBS URLs. |
| `TRUSTEE_KBS_CA_CERT_PEM` or `TRUSTEE_KBS_CA_CERT_PATH` | Root certificate for private Trustee KBS TLS. |
| `WORKLOAD_ARTIFACTS_URL` | Workload-attested CAP artifact endpoint used by `enclava-init`. |
| `TRUSTEE_POLICY_URL` | Workload-attested active Trustee policy endpoint used by `enclava-init`. |
| `TRUSTEE_ATTESTATION_VERIFY_URL` | Trustee callback endpoint used by CAP workload artifact and TLS broker routes. Must be an `https://` URL: release builds reject `http://` verify URLs at startup (the verify bearer token must never transit cleartext), and the trustee client refuses cleartext requests in all builds. |
| `TRUSTEE_ATTESTATION_VERIFY_BEARER_TOKEN` | Bearer token CAP sends to the Trustee verification endpoint. Required when `TRUSTEE_ATTESTATION_VERIFY_URL` is set. |
| `PLATFORM_SIGNING_SERVICE_URL` | Policy signing service endpoint, unless supplied by the platform release. |
| `PLATFORM_TRUSTEE_POLICY_PUBKEY_HEX` | Ed25519 public key of the platform trustee policy authority (in-TEE policy verification), unless supplied by the platform release. |
| `SIGNING_SERVICE_PUBKEY_HEX` | Ed25519 public key of the off-cluster signing service that produces signed policy artifacts (`/sign`); policy acceptance verifies against this key. Distinct from `PLATFORM_TRUSTEE_POLICY_PUBKEY_HEX`: they are two trust domains, and setting both to the same key fails startup. Never load the trustee policy private key into the signing service — that would collapse the two domains again. |

## Optional Integrations

| Variable | Purpose |
| --- | --- |
| `DNS_MANAGEMENT_REQUIRED=1` | Fail startup unless CAP-managed DNS is configured. |
| `CLOUDFLARE_API_TOKEN` | Cloudflare API token for tenant DNS records. |
| `CLOUDFLARE_ZONE_NAME` | Managed DNS zone name. Defaults to `enclava.dev`. |
| `CLOUDFLARE_ZONE_ID` | Optional zone ID to skip zone lookup. |
| `TENANT_DNS_TARGET` | A/AAAA target for tenant DNS records. |
| `TLS_CERTIFICATE_BROKER_URL` | Required when `TENANT_CADDY_TLS_MODE=dns01-broker`. |
| `ACME_DIRECTORY_URL` | ACME directory for DNS-01 broker certificates. |
| `ACME_ACCOUNT_CREDENTIALS_PATH` | Optional persisted ACME account credentials path. Account registration is single-flight per process and the credentials file is written atomically with 0600 permissions, so concurrent first issuances register one account; Let's Encrypt allows only 10 new accounts per IP per 3 hours. |
| `ACME_DNS_PROPAGATION_SECONDS` | DNS propagation wait for the certificate broker. Defaults to `30`. |
| `ACME_DNS_LOOKUP_PREFER_SYSTEM` | Broker TXT resolver preference: exactly `true` or `false` (default). `true` tries the pod system resolver first. A lookup error still falls back to the other resolver. Propagation also accepts the current challenge from the other resolver when the preferred one returns a successful non-matching TXT. If both miss, an HTTPS read of the TXT row this issuance just created (the same already-allowed Cloudflare API — not port 53 to a public or authoritative resolver) means that deletion is not absence. The read is not fulfillment. The broker waits a 30s settle (capped by `ACME_DNS_PROPAGATION_SECONDS`) before telling the CA to validate, and a short budget still lets that settle finish (at most one settle past the setting). A resolver still serving the previous challenge's TXT is not overridden by the settle; the broker keeps waiting until that answer expires or the budget ends. |
| `ACME_DNS_LOOKUP_TIMEOUT_SECONDS` | Optional positive integer timeout for each complete broker TXT resolver lookup, including fallback (two attempts can consume twice this budget). Invalid/zero values fail startup. Unset preserves native resolver budgets; the historical unmerged branch's ten-second default is deliberately not introduced. No DNS egress policy changes are required. |
| `CAP_ALLOW_PRODUCTION_ACME=true` | Required in release builds when `ACME_DIRECTORY_URL` or `TENANT_CADDY_ACME_CA` points at Let's Encrypt production. |
| `CAP_EGRESS_ALLOW_INTERNAL_HOSTS=true` | Operator opt-out: tenant `egress_allowlist` hosts matching internal hostname patterns are accepted instead of rejected; each accepted host is audit-logged. Matched patterns include `localhost`/`*.localhost`, `*.svc`/`*.svc.cluster.local`, `*.cluster.local`, `*.internal`, `*.local`/`*.localdomain`, `metadata.*`, and rebinding helpers (`*.nip.io`, `*.sslip.io`, `*.localtest.me`, `*.lvh.me`) — see `egress_allowlist_host_audit_reasons` for the full set; this is a hostname-pattern check, not a DNS resolution check. When any allowlisted host on an app matches such a pattern, the app's generated Cilium policy shrinks its `egressDeny` CIDR list to metadata/link-local only for every allowlisted name on that app — all other non-public space (RFC1918, loopback, CGNAT, ULA) becomes reachable via any allowlisted FQDN, while metadata (169.254.0.0/16, fd00:ec2::254) and link-local stay denied. |
| `CAP_ALLOW_PRODUCTION_INTERNAL_EGRESS=true` | Required in release builds when `CAP_EGRESS_ALLOW_INTERNAL_HOSTS` is enabled: an explicit second acknowledgment that tenant egress to internal endpoints is intended in production. Release builds without it refuse to start (and the runtime check stays disarmed even if startup gating is bypassed); debug builds ignore it. |
| `GHCR_USERNAME` and `GHCR_TOKEN` | Optional credentials used to create tenant namespace image-pull secrets for private GHCR images. Requires `TENANT_IMAGE_PULL_ALLOWED_REPOSITORIES` — startup is refused without it (issue #225). |
| `TENANT_IMAGE_PULL_SECRET_NAME` | Tenant image-pull secret name. Defaults to `enclava-registry-auth` when GHCR credentials are configured. |
| `TENANT_IMAGE_PULL_CREDENTIAL_GENERATION` | Monotonically increasing unsigned rotation epoch (defaults to 0). Bump it whenever `GHCR_USERNAME`/`GHCR_TOKEN` changes; newer replicas annotate refreshed Secrets with this epoch and older replicas skip refresh when the Secret carries a higher epoch. Without a bump, mixed replicas cannot distinguish old credentials from new. |
| `TENANT_IMAGE_PULL_SCOPE_GENERATION` | Monotonically increasing unsigned repository-scope rollout epoch (defaults to 0). After all replicas run a version with scope fencing, bump this on every repository-scope change — expansion AND narrowing. A newer replica stamps managed Secrets; older replicas refuse to delete/refresh higher-epoch Secrets and keep their workload admission closed until they are upgraded or retired, even when their inventory mutation generation is current. Do not change the scope while pre-fence replicas remain: those binaries cannot honor the marker. Narrowing is additionally fenced outside the deletable Secret: every sweep and deploy records the epoch it acted under in the shared `tenant_pull_secret_scope_fences` table, so after a narrowing rollout deletes a Secret, an older replica running the broader configuration defers (requeueable) instead of recreating the platform PAT on the next deployment — its workload admission likewise stays closed until it is upgraded or retired. A rollout-wide authority (`tenant_pull_secret_rollout_authority`, round-3 review) extends the same contract to namespaces the newer rollout has not swept yet (including brand-new namespaces with no fence row and namespaces without a live Secret to carry the credential epoch): once ANY replica records a newer scope or credential epoch, every older replica defers all tenant pull-secret work fleet-wide until upgraded. |
| `TENANT_IMAGE_PULL_ALLOWED_REPOSITORIES` | Required comma-separated scope for the tenant pull secret when GHCR credentials are set (startup is refused otherwise). Use `registry/repository` for exact matches or `registry/repository/*` for subrepositories — only a single trailing `/*` is a wildcard, and any other `*` (including repeated suffixes like `registry/repository/*/*`) is rejected instead of being widened. Entries must use the workload-image reference grammar (`registry` = dotted host or `host:port`, no scheme; repository path components cannot be empty, `.`, `..`, or carry `:tag`/`@digest` suffixes) and must live under the literal `ghcr.io` host — the generated secret's only auth entry is `ghcr.io` (made from `GHCR_USERNAME`/`GHCR_TOKEN`), so a scope at any other registry would expose the platform token to workloads that can never use it. A scope such as `ghcr.io/org/private:latest` or `https://ghcr.io/org/private` can never match a digest-pinned workload image and is rejected at startup instead of silently withholding the pull secret from affected workloads. Every entry must parse; an invalid entry refuses startup and the error names the offending entries instead of being silently dropped. The secret is only attached when every container image in a workload matches the scope — it is never attached to arbitrary tenant namespaces. Managed pull secrets are removed from single-app namespaces on out-of-scope deploys; shared namespaces use the namespace-wide sweep so one app cannot erase another's credentials — and the sweep decides per app: when a shared namespace's apps split across the scope boundary, the Secret stays for the still-matching apps while the no-longer-matching apps' `imagePullSecrets` attachments are cleared (with durable repair intent, so a later broadening re-attaches them without waiting for a redeploy). Cleanup is name-independent — every secret carrying the `cap.enclava.dev/tenant-image-pull-secret=true` label is discovered under any name, so changing or removing `TENANT_IMAGE_PULL_SECRET_NAME` cannot strand an old platform PAT (a renamed secret stays only while a generated ServiceAccount still references it, i.e. until that workload redeploys), and stale `imagePullSecrets` references are cleared from the generated ServiceAccounts alongside the delete. Only CAP-generated secrets are ever deleted and only their references are cleared — secrets carrying the dedicated `cap.enclava.dev/tenant-image-pull-secret=true` label (the cleanup's discovery/deletion selector; it also carries the generic `managed-by: enclava-platform` marker), or pre-label legacy secrets whose embedded credentials match the configured GHCR pair; a tenant-owned look-alike under the same name is never deleted and its ServiceAccount references keep working. Discovery selects the dedicated label only, so no other managed Secret can ever enter the sweep. Kept legacy secrets are adopted (labeled) as soon as they are seen in a still-in-scope namespace, so the ownership proof survives the GHCR token rotation; upgrade and rotate in this order: upgrade to this version while the old token is still configured (so the sweep can prove and label pre-label secrets), then rotate the token — rotating first leaves unlabeled legacy secrets unverifiable and therefore in place. After a rotation, kept configured-name secrets in still-in-scope namespaces are refreshed to the current `GHCR_USERNAME`/`GHCR_TOKEN` by the sweep (the write is pinned to the live object's resourceVersion and ownership-proven, so tenant look-alikes are never touched) — pods pull with the new credential without waiting for a redeploy. Reference clears carry durable repair intent on the ServiceAccount (`cap.enclava.dev/pending-pull-secret-reference-repairs`), so a transiently failed restoration after a mid-cleanup replacement is completed by the next sweep instead of silently converging with the ServiceAccount detached. Until the first sweep converges (e.g. during a Kubernetes outage at startup), workload admission stays closed (`deploy_blocked`) and a background reconciler retries with bounded backoff, opening admission and the deployment dispatcher together as soon as a sweep converges — a transient failure no longer requires a restart. |
| `COSIGN_REGISTRY_ALLOWED_HOSTS` | Required when `COSIGN_REGISTRY_BEARER_TOKEN` or `COSIGN_REGISTRY_USERNAME`/`COSIGN_REGISTRY_PASSWORD` is set (startup is refused otherwise). Comma-separated patterns: `host[:port]`, `*.host[:port]`, or `*`; invalid patterns refuse startup. Matching is case-insensitive, against the OCI-resolved registry and token-realm authority. Bare hosts match only the scheme's default port (443 for HTTPS, 80 for opted-in HTTP); explicit default ports match implicit ones. Wildcards match the base and one-label subdomains, never other ports. Docker Hub `docker.io` and `index.docker.io` are equivalent credential scopes; guarded Hub prechecks use `registry-1.docker.io`. Basic credentials are exchanged for a pull-scoped bearer token by CAP, with the actual token destination checked against this list and token redirects disabled. List token hosts too (e.g. `auth.docker.io`). Token realms require HTTPS unless `COSIGN_ALLOW_HTTP_REGISTRY=true` is explicitly enabled, even with `*`. Raw Basic credentials are never given to OCI; missing/non-Bearer challenges, rejected realms, and failed exchanges fail verification explicitly, not anonymously. Basic-only registries are not supported by this hardened path. Legacy `GHCR_TOKEN` credentials retain an implicit HTTPS/default-port `ghcr.io` realm scope without requiring this list. Bare `*` authorizes every host (see the production acknowledgment below). |
| `COSIGN_REGISTRY_ALLOW_ALL_HOSTS=true` | Required in release builds when `COSIGN_REGISTRY_ALLOWED_HOSTS` contains a bare `*` AND a platform cosign registry credential (`COSIGN_REGISTRY_BEARER_TOKEN` or a complete `COSIGN_REGISTRY_USERNAME`/`COSIGN_REGISTRY_PASSWORD` pair) is configured: an explicit second acknowledgment that forwarding the platform cosign registry credentials to every tenant-chosen registry host is intended in production (the same bar as `CAP_ALLOW_PRODUCTION_INTERNAL_EGRESS`). With no credential configured the wildcard is inert — nothing can be forwarded — so staging the allowlist before enabling credentials is not startup-fatal. Release builds without it refuse to start; debug builds warn only. Setting only one of `COSIGN_REGISTRY_USERNAME`/`COSIGN_REGISTRY_PASSWORD` is always a startup error: an incomplete pair attaches no credential and every private-registry verification would silently run anonymously. |
| `KBS_POLICY_MANAGEMENT_REQUIRED=1` | Fail deploys unless CAP can update the Trustee KBS policy ConfigMap and restart the KBS deployment. |
| `KBS_POLICY_MANAGEMENT_ENABLED=1` | Enable KBS policy management without making it startup-fatal. |
| `KBS_POLICY_NAMESPACE` | Trustee KBS namespace. Defaults to `trustee-operator-system`. |
| `KBS_POLICY_CONFIGMAP` | Trustee policy ConfigMap. Defaults to `resource-policy`. |
| `KBS_POLICY_KEY` | Policy key inside the ConfigMap. Defaults to `policy.rego`. |
| `KBS_POLICY_DEPLOYMENT` | KBS deployment to restart after policy updates. Defaults to `trustee-deployment`. |
| `KBS_SIGNED_POLICY_RETENTION` | Number of signed policy artifacts to retain per app. |
| `KBS_SIGNED_POLICY_MAX_BYTES` | Maximum serialized signed policy artifact set bytes written to the shared KBS policy ConfigMap. Defaults to 900 KiB, below Kubernetes' 1 MiB ConfigMap data limit. |
| `KBS_POLICY_PUBLISH_QUIESCENCE_SECS` | Opt-in burst-coalescing window: a changed signed-policy body is held this many seconds before the ConfigMap write, so an add-then-withdraw burst (one tenant op flipping an artifact in and out) lands as one publication — fewer Trustee pod rolls while the Trustee image lacks reload instrumentation. Unset or `0` disables the window and keeps today's inline publication latency. Invalid values fail startup. Staging recommendation: 60. Trade-off: every body-changing publish waits at least one window inline (a deploy/delete/rotate that changes the policy), bounded at four windows per convergence. |

Rollout coordination: the registry-credential scope gates (`TENANT_IMAGE_PULL_ALLOWED_REPOSITORIES`, `COSIGN_REGISTRY_ALLOWED_HOSTS`) are startup-fatal whenever the corresponding `GHCR_*`/`COSIGN_REGISTRY_*` credentials are set. Land these variables in the environment manifests (e.g. `enclava-ops-manifests`) before or together with this image — an existing environment that carries the credentials without the scopes will crash-loop on this version (AGENTS.md cross-project dependency schema).

Apply `0088_tenant_pull_secret_scope_fences.sql` before starting this API,
including on a fresh database. The API requires both fence tables; it does not
fall back to annotation-only scoping. Drain pre-fence API writers before the
cutover: those binaries cannot honor the database authority. Scope epochs are
monotonic; never lower them to permit an older writer. The shared mutation guard
disables `idle_in_transaction_session_timeout` for its own transaction only.
Created pull Secrets must retain the dedicated managed label and its field
ownership. Missing evidence triggers UID/resourceVersion-conditional deletion;
admission stays closed until removal is observed as 404. A tenant replacement
at the configured name never satisfies platform-credential convergence.

## Common Defaults

| Variable | Default | Purpose |
| --- | --- | --- |
| `BIND_ADDR` | `0.0.0.0:3000` | API listen address. |
| `API_URL` | `http://localhost:3000` | Public API base URL embedded in deployment metadata. |
| `ENCLAVA_DASHBOARD_URL` | unset | Optional hosted-console URL for CLI device-login approval. |
| `PLATFORM_DOMAIN` | `enclava.dev` | Public app hostname suffix. |
| `TEE_DOMAIN_SUFFIX` | `tee.<PLATFORM_DOMAIN>` | TEE/attestation hostname suffix. |
| `TENANT_CADDY_TLS_MODE` | `acme` | Tenant TLS mode: `acme`, `dns01-broker`, or `internal`. Release builds reject `internal`. |
| `TENANT_CADDY_ACME_CA` | engine default ACME directory | ACME directory used by tenant Caddy. |
| `CAP_MAX_CONCURRENT_APPLIES` | `1` | Per-process deployment apply concurrency. |
| `CORS_ALLOWED_ORIGINS` | empty in release, localhost in debug | Browser origins allowed by CORS. |
| `TRUSTED_PROXY_CIDRS` | empty | CIDRs trusted for rate-limit client IP extraction. |
| `REGISTRY_ALLOWLIST` | built-in registry allowlist | Registry hosts CAP may contact for image metadata. |
| `OUTBOUND_HTTP_BODY_LIMIT_BYTES` | code default | Body-size limit for guarded outbound HTTP responses. |
| `CAP_PUBLIC_INTERNET_EGRESS_EXCLUDED_CIDRS` | unset | Public-internet egress CIDRs excluded from generated tenant egress policy. |

The long-lived `enclava-init` sidecar requests `50m` CPU and is limited to
`500m`; its memory request/limit remain `64Mi`/`512Mi`. The CPU limit is
initialization headroom, not an increase to the workload's plan allowance or
scheduler CPU request. Tenant quota totals include this limit and RuntimeClass
overhead. Keep the signing service's pod resource rendering aligned. Existing
pods are not resized in place.

Kata sizes each confidential VM statically from the pod's CPU limits: a
baseline (`default_vcpus`, one by default) plus the summed container limits,
rounded up. Every vCPU is part of the SNP launch measurement, so each VM size
needs its own approved measurement in Trustee and in the signed platform
release. CAP renders two sizes, chosen by the application's CPU limit:

| | Standard VM, 4 vCPUs | Large VM, 8 vCPUs |
| --- | --- | --- |
| Application CPU limit | up to `1500m` | above `1500m`, up to `4` |
| `tenant-ingress` limits | `500m`, or `1` where the VM has a core free; `256Mi` | `2`; `512Mi` |
| Approved | always | when the release envelope carries `large_vm` |

- A pod whose limits would boot fewer vCPUs than its size is padded: it carries
  `io.katacontainers.config.hypervisor.default_vcpus` so baseline plus limits
  totals half a vCPU less than the size (3.5 or 7.5), which Kata rounds up. The
  limit still applies inside the guest. The application CPU request follows a
  limit below `250m` down.
- A limit without an approved size is rejected at admission with
  `400 unsupported_cpu_shape`; `max_cpu` names the highest limit accepted.
  Without the rejection such a workload attests successfully and is then denied
  every key release by the KBS resource policy.
- Apps with less than `512Mi` of memory bind the small RuntimeClass, which runs
  on the standard VM only.

To approve the large VM on an installation, in this order:

1. Compute its launch measurement from the installed guest firmware, kernel and
   kernel command line, for example with `sev-snp-measure --mode snp --vcpus 8
   --vcpu-type EPYC-v4`. Run it with `--vcpus 4` first: that must print the
   measurement already approved.
2. Add the result to Trustee's `snp_launch_measurement` reference values, next
   to the existing one.
3. Deploy a signing service that renders the large VM's `default_vcpus`
   annotation.
4. Roll out an API that knows the size, and let every older API pod stop: an
   older one can pick up a large app's apply job and fails it for good.
5. Sign the platform release with `--large-vm-measurement` (see
   `crates/enclava-cli/examples/platform-release.rs`) and roll it out.

The approval is a signed field of the envelope next to the payload, and is valid
for that payload only. CLIs older than it ignore it and keep deploying apps that
fit the standard VM; a larger app needs a CLI that knows the approval. A changed
guest firmware, kernel or command line changes both measurements.

The Kata handler must allow-list the `default_vcpus` annotation, and the
signing service must render the same annotation into the pod it generates the
agent policy from: the policy rejects annotations it did not see. Changing a
sidecar CPU limit moves these thresholds.

Image verification uses the upstream Sigstore verifier with the guarded OCI
transport and the existing pinned trust root. Legacy `.sig` layers require a
verified Rekor SET; DSSE image signatures require the cosign sign-v1 predicate,
a certificate, and one log entry with a SET and Merkle proof. Identity policies
require Fulcio CA trust. P-256 key-pin policies instead require the exact key
and Rekor evidence; certificate identities enter the audit record only after
independent CA validation.

## Additional Variables

The API also reads the variables below. The tables in this guide are not an
exhaustive reference: the source of truth is the startup code in
`crates/enclava-api/src/main.rs` and the modules it calls.

| Variable | Default | Purpose |
| --- | --- | --- |
| `CAP_DEPLOYMENT_DISPATCH_ENABLED` | `false` | Enables the deployment dispatcher. Must be exactly `true` or `false`. While `false`, every write is rejected with HTTP 503 `deploy_blocked` (reason `deployment_dispatch_disabled`) and is not queued, except sign-up, login, API-key creation and deletion, organization creation, invitations, member removal, app deletion, and the `/internal/paas` organization, entitlement, and member synchronization writes. Public-key registration and organization keyring changes are among the rejected writes. The allow-list is `is_workload_authority_mutation` in `crates/enclava-api/src/lib.rs`. |
| `ENCLAVA_INIT_IMAGE` | none | Digest-pinned `enclava-init` image rendered into every workload. Required in release builds, which panic at render time if it is unset or lacks `@sha256:`. The signed platform release does not supply it. |
| `ATTESTATION_PROXY_SIGNER_SUBJECT` and `ATTESTATION_PROXY_SIGNER_ISSUER`, or `ATTESTATION_PROXY_SIGNER_PUBLIC_KEY_PEM` | none | Keyless identity, or a pinned public key, that the API verifies the `attestation-proxy` image signature against. Required whenever that image is configured. |
| `CADDY_INGRESS_SIGNER_SUBJECT` and `CADDY_INGRESS_SIGNER_ISSUER`, or `CADDY_INGRESS_SIGNER_PUBLIC_KEY_PEM` | none | The same for the `caddy-ingress` image. |
| `DATABASE_MIGRATION_MODE` | `apply` | `apply` runs pending migrations at API startup. `verify` only checks that the schema is current, so migrations must be applied first with the `cap-migrate` binary shipped in the API image (it needs only `DATABASE_URL`). |
| `ENCLAVA_USE_PLATFORM_RELEASE` | unset | Loads the signed platform release even when `TRUSTEE_POLICY_READ_AVAILABLE` is not set. |
| `ENCLAVA_LUKS2_HEADER_SEAL` | unset | Optional restatement of the signed release's `luks2_header_seal` value. Startup is refused if it disagrees with the release. |
| `ENCLAVA_LOG_SPOOL_STORAGE` | unset | Enables the `log_spool_storage` claim; see the two-phase enablement under [Platform Release](#platform-release). |
| `API_KEY_HMAC_PEPPER_PREVIOUS` | unset | Comma-separated hex peppers (at least 32 bytes each) still accepted for existing API keys during pepper rotation. |
| `PLATFORM_SIGNING_SERVICE_TOKEN` | unset | Bearer token the API sends to the policy signing service. |
| `PLATFORM_SIGNING_SERVICE_TIMEOUT_SECONDS` | `120` | Request timeout for the policy signing service. |
| `REQUIRE_CUSTOMER_SIGNED_POLICY_ARTIFACT` | unset | Requires customer-signed policy artifacts on deploy even when no signing service is configured. |
| `SIGSTORE_TUF_ROOT_PATH` | unset | Path to the pinned Sigstore trusted root. Release images ship it at `/etc/enclava/sigstore/trusted_root.json`; an empty value fails closed. |
| `TENANT_HAPROXY_NAMESPACE` | `tenant-envoy` | Namespace of the tenant edge HAProxy that CAP reconciles. |
| `TENANT_HAPROXY_CONFIGMAP` | `haproxy-tenant` | ConfigMap holding the tenant edge HAProxy configuration. |
| `TENANT_HAPROXY_DAEMONSET` | `haproxy-tenant` | DaemonSet whose top-level `config.enclava.dev/haproxy-sha256` annotation CAP merge-patches after each tenant-edge config publication. The pod template is static: config changes reach the running HAProxy as in-place reloads driven by the in-pod watcher sidecar (see the haproxy-tenant substrate role in enclava-infra). **Upgrade order is forced:** see [Tenant edge HAProxy upgrade order](#tenant-edge-haproxy-upgrade-order) - the substrate before this CAP image. The RBAC keeps `update` alongside `patch` for the rollback window - an image-only rollback to a pre-patch CAP leaves the old binary PUTting (update) the DaemonSet, and without the verb its route writes would fail; it may be dropped once operators no longer support rollback to a pre-patch image. |
| `TENANT_INGRESS_PROXY_PROTOCOL_FROM` | unset | Comma-separated CIDRs the tenant edge connects to workloads from, which turns on the client address for tenant apps, or `withdraw` to turn it off again. See [Client address for tenant apps](#client-address-for-tenant-apps). |
| `TENANT_TEE_CA_CERT_PEM` or `TENANT_TEE_CA_CERT_PATH` | unset | Additional root certificates for the API's tenant TEE client. |
| `TLS_CERTIFICATE_TRUST_ANCHORS_PEM` | unset | Fallback TLS trust anchors rendered into `cc_init_data` when the signed release installs none. Absent, the guest uses the public WebPKI roots. |
| `CLUSTER_POD_CIDR`, `CLUSTER_SERVICE_CIDR` | unset | Comma-separated CIDRs added to the outbound-request blocklist, so tenant-chosen registry hosts cannot resolve into the cluster. |
| `CLOUDFLARE_API_BASE_URL` | `https://api.cloudflare.com/client/v4` | Cloudflare API endpoint. |
| `CAP_CREATION_LEDGER_ACTIVATED_AT` | unset | Legacy-resource trust cutoff; see [docs/creation-ledger-rollout.md](docs/creation-ledger-rollout.md) before setting it. |

## Release-Build Safety Gates

Release builds refuse to start when dangerous development settings are enabled:

```text
SKIP_COSIGN_VERIFY
COSIGN_ALLOW_HTTP_REGISTRY
ALLOW_EPHEMERAL_KEYS
CAP_DISABLE_EDGE_RECONCILIATION
TENANT_TEE_ACCEPT_INVALID_CERTS
ENCLAVA_TEE_ACCEPT_INVALID_CERTS
LEGACY_BOOTSTRAP_SCRIPT
TENANT_TEE_TLS_MODE=staging|insecure
TENANT_CADDY_TLS_MODE=internal
TRUSTEE_KBS_URL=http://...
TRUSTEE_ATTESTATION_VERIFY_URL=http://...
CAP_EGRESS_ALLOW_INTERNAL_HOSTS (without CAP_ALLOW_PRODUCTION_INTERNAL_EGRESS=true)
```

Release builds also require `API_KEY_HMAC_PEPPER` or
`API_KEY_HMAC_PEPPER_BASE64`, and `TRUSTEE_POLICY_READ_AVAILABLE=true`.

## Platform Release

API and CLI images embed the same
`crates/enclava-common/platform-release-profiles.json` bundle. It contains
exactly `dev`, `preprod`, and `production`, each with `api_origins`,
`root_pubkey_hex`, and a signed `baseline` envelope. The CLI selects the profile
from the configured API origin, never from a server-supplied root. The API
requires `ENCLAVA_PLATFORM_RELEASE_PROFILE` and a matching `API_URL`.

### Compact portable provenance

Publish verifier clients (native and WASM) that understand the
[compact provenance transcript](docs/verification/contracts-v1.md#portable-provenance-both-bundle-versions)
before the API writer. Older readers reject compact proofs. Existing proofs
and images whose full material fits keep the v1 format; no re-signing or
sidecar change is needed. If rolling the API back, keep compatible readers
for deployments that already carry compact proofs.

### Tenant edge HAProxy upgrade order

The tenant edge HAProxy (`TENANT_HAPROXY_DAEMONSET`) runs with a static pod
template: config changes reach the running HAProxy as in-place reloads
driven by the in-pod watcher container `haproxy-config-watcher` (the
enclava-infra haproxy-tenant substrate role; its init container is
`haproxy-config-init`). **Upgrade order is forced:** the enclava-infra
haproxy-tenant substrate change (init + watcher sidecar + RBAC) must be
applied BEFORE this CAP image rolls - the in-pod watcher is what writes the
per-pod `config.enclava.dev/haproxy-sha256-applied` stamps this CAP's
rollout wait polls. The reverse order makes every route write time out.

When the watcher is missing, CAP's startup refuses in one of two shapes:

- `HAProxy DaemonSet rollout did not converge within 5 minutes` - the
  rollout wait ran its full 300 s. The line ends with ` (per-pod: [...])`,
  one observation per pod that lacked the expected stamp (`<pod>: no
  applied stamp`, `<pod>: applied <generation>`, `<pod>: reload-error:
  <error>`), or with ` (no per-pod observation was collected)` when a hung
  poll was cancelled.
- `no tenant HAProxy pod runs the reload watcher (container haproxy-config-watcher)`
  - every owned pod is Ready on a settled DaemonSet and none runs the
  container named above: the stamps are never written, so startup fails
  fast within one poll instead of waiting out the timeout.

`CAP_DISABLE_EDGE_RECONCILIATION` starts the API without the edge
reconciliation at all - the emergency bypass when the substrate cannot be
applied first. Its consequence: route writes do not converge.

After a refused start, the next start's edge_config mutation fence is
reclaimable about 9 minutes after the refusal (LEASE_SECONDS 180 s +
RECLAIM_QUARANTINE_SECONDS 360 s = 540 s from the holder's last renewal).
While it waits, startup logs one INFO line and names the holder at WARN at
most every 30 s.

The edge closes an app connection after 1860 s without a byte in either
direction (`timeout tunnel`, written by CAP into every app backend). This is
an inactivity limit, not a guaranteed request time. TEE backends keep the base
config's 60 s. The base config (`global` and `defaults`, from enclava-infra)
needs two settings BEFORE this CAP image rolls:

- `timeout client-fin 30s` in `defaults`: without it a client that never
  closes its side holds a `maxconn` slot for the 1860 s.
- `hard-stop-after`, if set, at 1860 s or more: a route change reloads
  HAProxy, and connections open at that time end when it expires. HAProxy
  also ends them after 50 further reloads (`mworker-max-reloads`).

Unknown origins, missing/unknown production profiles, and credential-bearing
URLs fail closed.

`ENCLAVA_PLATFORM_RELEASE_PATH` still selects an environment-owned signed runtime
envelope. Without it, the selected profile's baseline is loaded. The committed
bundle uses public test keys; release builds and publication reject it.

Release verification checks:

- envelope signature against the selected profile's compiled root;
- signing-service key and Trustee CA equal the selected baseline's installation
  identity, including when environments share a release root;
- `platform_trustee_policy_pubkey_hex` is present and distinct from
  `signing_service_pubkey_hex` (the in-TEE policy authority and the
  off-cluster signing service are separate trust domains);
- digest pins for platform sidecar images;
- HTTPS Trustee KBS URL;
- HTTPS tenant Caddy ACME CA URL;
- genpolicy version;
- policy template hash;
- runtime class expected by the engine;
- API envelopes and CLI file overrides must not predate the selected profile's
  baseline; equal timestamps with different signed payloads are rejected.

The API compares overrides only with its compiled bundle. Accepting a newer
override does not change that minimum: a previous signed override can be
restored if it still passes validation and is not older than the bundle.
Removing the override selects the bundle again. This check adds no database
migration, persistent release state, or replica-termination watchdog.
Existing database-schema compatibility and CLI per-API release-history checks
still apply; this is not a guarantee that any older API image or client will
accept a rollback.

API-served CLI releases may predate the compiled baseline for that installation;
the existing persisted per-API history remains their rollback floor. Updating
one environment's runtime envelope does not change another profile's floor.
Changing a signing-service key or Trustee CA requires a reviewed common profile
bundle and new common artifacts; another environment's signed envelope is not
an authorized identity rotation.

When the signed release supplies a value, an explicit environment override must
match it exactly or startup fails.

### Upgrading across the policy-key split (cap#118)

Signed deployment artifacts pin the exact hash of their rendered
`cc_init_data`, which includes the policy-key claims. Artifacts signed
before the platform trustee policy key was split from the signing-service
key were rendered with the collapsed layout (trustee slot = signing-service
key). Such artifacts — rollback targets, unlock transitions, queued-job
replays — still validate after the upgrade: when only the collapsed render
matches the signed hash, the API pins the artifact to that layout and every
consumer (statefulset, enclava-init ConfigMap, KBS policy/TLS bindings)
renders the exact signed bytes, so the workload boots exactly as it did
before the upgrade. No workload-artifact re-signing is required before
rollout; re-deploying (re-signing) an app moves it to the split layout. The
same render-pin mechanism covers artifacts signed before the
`log_encryption_json` claim existed (`omit_log_encryption_claim`), before
the `luks2_header_seal` claim existed (`omit_luks2_header_seal_claim`), and
before the `log_spool_storage` claim existed (`omit_log_spool_bind_claim`).
The production platform-release envelope is the exception: the new
`platform_trustee_policy_pubkey_hex` field is required with no default, so
re-sign the production envelope with a distinct trustee key before
deploying this binary — an old envelope will not load.

The `log_spool_storage` claim is gated by the API deployment, not the
signed release (cap#290 review), and enablement is two-phase — never flip
the gate in the same step that first ships the bind-capable init:

1. Deploy the API with the new `ENCLAVA_INIT_IMAGE` pin and
   `ENCLAVA_LOG_SPOOL_STORAGE` **unset**. Renders stay claim-less.
2. Redeploy a workload and verify the bind-capable init digest is the one
   actually running in its live manifest/pod (`imageID`), per the
   init-first rule above.
3. Only then set `ENCLAVA_LOG_SPOOL_STORAGE="state-bind-v1"` on
   enclava-api and restart it. From that point the API reports the
   capability in deployment-context, signers render the claim, and every
   workload the API renders carries the verified init pin.

Until phase 3, claim-bearing artifacts are rejected for re-signing.

### Enabling pod supplemental groups (policy-templates#23, contract v1)

`pod_supplemental_groups` is gated by the API deployment, not the signed
release (the same two-phase pattern as `log_spool_storage` above), and
enablement is init-first — never flip the gate in the same step that
first ships the field-tolerant init:

1. Deploy the signing service with the discovery R1 (the
   `supports_pod_supplemental_groups` / `pod_supplemental_groups` wire
   contract), then deploy enclava-api with the init image from the same
   cap tag (its `parse_descriptor` tolerates the field) and
   `ENCLAVA_POD_SUPPLEMENTAL_GROUPS_SUPPORTED` **unset**. The relay
   never asks the service for discovery, admission rejects
   group-bearing descriptors, and every signer stays on the legacy
   single-call flow.
2. Verify the field-tolerant init digest is the one actually running in
   a live workload's manifest/pod (`imageID`), per the init-first rule
   above.
3. Only then set `ENCLAVA_POD_SUPPLEMENTAL_GROUPS_SUPPORTED=1` on
   enclava-api and restart it. From that point the API reports the
   capability in deployment-context, signers discover and declare the
   groups, and the engine renders them into the pod-level
   `securityContext.supplementalGroups` of every new deployment.

Until phase 3, the API fails group-bearing descriptors closed at both
admission entrances (the agent-policy preflight and the apply path), so
a descriptor can never reach a pre-change init that would reject it.

The hosted relay (enclava-paas) ships the same contract — the request
flag `supports_pod_supplemental_groups` and the typed 4xx relay
(enclava-labs/enclava-paas#443, merged) — and must be live before
`ENCLAVA_POD_SUPPLEMENTAL_GROUPS_SUPPORTED` is enabled. With an older
PaaS, hosted signers stay on the legacy flow and typed signing errors
surface as the generic 502.

### Rotating the production root

The committed profile bundle uses a well-known public fixture root. Publishing
requires one approved bundle containing all three installations' public roots,
signed baselines and API origins. Existing installations keep their authorities;
do not generate new keys merely to adopt shared images. For an explicitly
approved root rotation:

1. Generate the production root offline:
   `openssl genpkey -algorithm ed25519 -out root.pem`
   (`openssl pkey -in root.pem -noout -text` shows the seed and pubkey hex.)
2. Prepare `payload.json`: a copy of the current release payload with the
   fields you are rotating. It MUST include a `platform_trustee_policy_pubkey_hex`
   distinct from `signing_service_pubkey_hex` — releases that omit the field or
   collapse the two keys onto one key are rejected (the in-TEE policy authority
   and the signing service are separate trust domains). The committed payload
   pins the public dev-fixture trustee key: REPLACE that pin with a freshly
   generated trustee key — keeping the committed value is rejected at signing
   and verification time (its seed is public, so anyone with the repo could
   forge policy envelopes). Generate the trustee policy keypair with its own
   offline seed, never reused as the signing-service or root key.
3. Sign the payload with the repository's canonical encoding. Keep the seed
   in a protected file and redirect it into the helper — it never appears in
   argv or shell history:
   `cargo run --locked -p enclava-cli --example platform-release -- sign \
   payload.json < root-seed.hex > platform-release.json`
4. Sanity-check it: `cargo run --locked -p enclava-cli --example \
   platform-release -- verify platform-release.json <root-pubkey-hex>`
5. Update the affected profile's public root and signed baseline in the common
   bundle, retaining the other two profiles. Verify every profile:

   ```console
   cargo run --locked -p enclava-cli --example platform-release -- \
     verify-profiles crates/enclava-common/platform-release-profiles.json
   ```

6. Set the single repository secret `ENCLAVA_PLATFORM_RELEASE_PROFILES_JSON`
   to that complete public bundle. It must contain no private keys.

Release workflows materialize this same bundle before building API, migration
and CLI artifacts. The helper verifies every baseline's canonical signature;
`prod-strict` rejects missing profiles, malformed roots and the fixture root.
Promote the resulting digest unchanged between environments. Runtime profile,
domains, measurements, signed overrides and credentials remain deployment data.
This supports the three managed environments, not arbitrary-domain installation.

## Images

The GitHub workflow [`.github/workflows/api-image.yml`](.github/workflows/api-image.yml)
builds `ghcr.io/enclava-labs/enclava-api` for pushes to `main`, version tags,
and manual dispatches. For non-PR events it also uploads an
`enclava-api-release-manifest` artifact containing:

- `enclava-api-image.txt` with the digest-pinned image reference;
- `enclava-api-deploy.yaml` rendered from `deploy/api`.

Deploy the digest reference from that artifact, not a mutable tag.

## Kubernetes

The checked-in `deploy/api` overlay is the reference API deployment. It carries
values for Enclava's own installation and is incomplete on its own;
[deploy/api/README.md](deploy/api/README.md) lists each value to replace and
what the overlay leaves out.

```bash
kubectl apply -k deploy/api/
kubectl -n enclava-platform rollout status deploy/enclava-api
```

Before applying it to any cluster:

- replace placeholder secret references with your secret-management system;
- pin the API image digest in `deploy/api/kustomization.yaml`;
- add the required production environment variables;
- configure service account/RBAC for only the tenant resources CAP owns;
  Pod readiness and volume-initialization checks use name-scoped pod lists;
  keep individual pod GET and `pods/log` access denied.
- configure network policy for PostgreSQL, Trustee/KBS, policy signing,
  registry metadata, DNS, and tenant TEE callbacks;
- decide whether CAP-managed DNS and KBS policy management are required.

## Smoke Checks

After rollout:

```bash
kubectl -n enclava-platform get deploy enclava-api
kubectl -n enclava-platform exec deploy/enclava-api -- wget -q -O- http://127.0.0.1:3000/health
```

## Upgrade, Recovery, and Rollout Notes

The remaining sections describe behavior that matters when upgrading an
existing installation, recovering from a partial failure, or sequencing a
rollout. A first installation can skip them.

## CLI and Runtime Behavior Notes

### Encrypted log spool recovery

For an encrypted-state-backed spool, restart recovery removes an incomplete EOF
from the writer's bounded spool before appending new frames, preserving complete
retained records. Abrupt guest loss can still lose unflushed newest logs.
Already malformed, newline-terminated records are not silently discarded;
preserve diagnostic evidence rather than clearing the spool or its PVC.

### CLI tag resolution

CLI tag resolution uses direct HTTPS requests with TLS verification and no
redirects or system HTTP proxies. Registry and permitted bearer-auth endpoints
cannot resolve to loopback, private, link-local, metadata, or CGNAT addresses,
including IPv4-compatible and IPv4-mapped IPv6 addresses. `CLUSTER_POD_CIDR` and
`CLUSTER_SERVICE_CIDR` add comma-separated IPv4/IPv6 CIDRs to the blocklist.
Literal IP destinations are checked against the same ranges. Digest-pinned
references skip the CLI registry lookup, including when registry access requires
an HTTP proxy. Bearer-auth failures do not print realm URLs or query credentials.

### Template rollout retries

An interrupted first template deployment can be retried with the same command.
For CAP's single-replica automatic rollouts, applying changed init data replaces
only an unready Pod owned by a ledger-recorded StatefulSet and still using the
old init data. Deletion checks the live StatefulSet generation and the Pod UID
and resource version, retains PVCs, and uses normal graceful termination.
The CLI requires the signed deployment's attested launch identity both while
waiting for bootstrap and on the client that submits the ownership claim.

### Routes during teardown

Apps awaiting required confidential teardown retain their public routes even if
every deployment has failed or a failed delete restored the app's prior status.
Routes are removed after teardown completes; deleting a failed app does not
bypass its storage or ownership checks.

### Namespace mutation fence after a failed delete

If an app delete errors after its namespace deletion begins, the app's
namespace mutation fence stays armed instead of risking name reuse. The
periodic fence reconciler releases it automatically once Kubernetes reports
the namespace gone — no manual lease edits — while a live or still-Terminating
namespace keeps it fenced. Other stranded `kubernetes_namespace` fences
remain an operator path; see
[runbooks/kubernetes-mutation-fence-recovery.md](runbooks/kubernetes-mutation-fence-recovery.md).

## Client address for tenant apps

On requests forwarded to the app, the tenant ingress sets `X-Forwarded-For` and
`X-Real-IP` to the same single address and removes `Forwarded`, whatever the
caller sent. (If the caller names `X-Real-IP` in `Connection`, the app receives
no `X-Real-IP`.) An app gets this behaviour at its next deployment, or verification
of a new or changed custom domain. Without the setting below, the address is the
one the connection to the ingress comes from, which is not the caller's.

With `TENANT_INGRESS_PROXY_PROTOCOL_FROM` set, apps receive the caller's address
in `X-Forwarded-For`, carried from the edge by the PROXY protocol.

**Before setting it, check the edge.** Withdrawing the header relies on each
edge pod's reload confirmation being reliable across a restart of its reload
sidecar. The installation's edge (`haproxy-tenant` role in enclava-infra) must
run a release whose reload sidecar guarantees this. Confirm it in the release
notes of the infrastructure repository before you set the variable.

### What the ranges mean

The listed ranges are the addresses a tenant ingress trusts to name the client.
The edge proxy runs with host networking, so the address the ingress sees for it
may be a node address that other host-network processes on that node also use.
Before choosing ranges, measure the source address the ingress actually sees for
edge traffic from the same node and from another node (with the setting unset, an
app behind the ingress shows it in `X-Forwarded-For`). List only those.

The ingress uses no address from any other peer, and always discards a
caller-supplied `X-Forwarded-For`. The value is the edge's claim, not an attested
fact: the edge is outside the TEE. Use it for rate limiting and abuse handling,
never as input to anything confidentiality or attestation depends on.

### Turning it on and off

- A deployment applies the setting as it is when the deployment is applied, also
  for queued or held deployments. The accepting ingress configuration has its own
  ConfigMap (`<app>-tenant-ingress-proxy`); the edge adds `send-proxy-v2` to an
  app's backend only while the StatefulSet template and the ingress container of
  every pod the app's Service selects mount it. Apps that were not deployed since
  are unchanged. TEE hostnames never get the header.
- To turn it off again, set the variable to `withdraw`. **Do not just remove
  it.** Unset means CAP reads and writes nothing about the feature, which is
  right only for an installation that never set ranges.
- With `withdraw`, the next deployment of an app that had the accepting
  configuration first takes the header off the edge. Until every edge pod
  confirms, or while the StatefulSet cannot be read, the deployment is requeued
  with backoff and holds no lock; like other transient conditions it fails only
  once the retry window is exhausted.
- Setting `withdraw` and restarting CAP removes `send-proxy-v2` from every
  backend at startup. It does **not** yet revoke trust inside running guests:
  each app keeps trusting the old ranges until its next deployment (or
  custom-domain change). Keep `withdraw` set until every such app has been
  deployed again.
- A custom-domain change does not switch an app between the two configurations;
  only a deployment does.
- If CAP cannot read an app's StatefulSet, Service or pods, that app is routed without the header
  until a later reconcile pass succeeds.
- A CAP image from before migration `0098` does not start against a database
  that has it: the startup migration check refuses a version it does not know.
  Rolling CAP back therefore needs an image that includes `0098`, whether or not
  the setting was ever used.
- After rolling CAP back to an image that includes `0098` but not this setting,
  redeploy apps that accept the header before changing their custom domains:
  that release does not write the ConfigMap those pods mount.

## Owner Rotation Recovery

Owner-rotation state spans five append-only migrations:

| Migration | Purpose |
| --- | --- |
| `0062_org_rotation_directives.sql` | Consume-once ledger of accepted rotation-directive digests. |
| `0063_org_keyrings_created_at_clock.sql` | `org_keyrings.created_at` defaults to `clock_timestamp()` so freshness bounds measure real insertion time, not transaction start. |
| `0064_org_rotation_intents.sql` | Presentation record for each authenticated, signature-verified directive; proof of presentation only, never of upstream success. |
| `0065_org_keyrings_created_at_watermark.sql` | Floors directive version-recency checks for pre-0063 rows with legacy `created_at` semantics. |
| `0066_org_rotation_upstream_receipts.sql` | Receipts binding a validated signing-service `rotate-owner` response (owner version, `rotated_at`) to the exact directive and normalized keyring digests. |

Note on `0064`'s in-file comment: the SQL comment inside
`0064_org_rotation_intents.sql` is historical and byte-frozen (sqlx
checksums applied migration bytes, and this file's checksum is already
recorded in databases), and it describes the earlier intent-row waiver that
`0066` superseded. Do not read it as current semantics. An intent row is
proof of presentation only: it never grants an authority or freshness waiver.
New distinct presentations are capped at 50 per org per rolling hour (HTTP
429); exact replays of recorded directive/keyring digests remain exempt, so
the quota does not block retrying an already-recorded recovery. The
expired-retry waiver is granted exclusively by a matching
`org_rotation_upstream_receipts` row (see `expired_rotation_waived_by_receipt`
in `routes/orgs.rs`); a captured or unactioned presentation is inert.

Recovery semantics: a rotation directive is first-use bounded by its
`signed_at` max-age. An expired retry of a new-version rotation is accepted
only when a committed upstream receipt proves that this exact request's
`rotate-owner` RPC succeeded and the signing service's current owner
(replacement pubkey, version, `last_changed_at`) still matches the receipt.
Rotations whose upstream response was lost before this deployment -- or any
drift without a matching receipt -- are not waived; the owner must sign and
present a fresh directive.
If the initiator loses owner access after the upstream RPC, another current
org owner can finish the exact receipt-bound request while the replacement
key still has an active registration. The removed owner remains denied;
fresh rotations still require the caller's own active signing-key
registration.

Directive byte contract v2 (issue #188): `owner_rotation_directive_bytes`
(purpose `enclava-recovery-v2`) now covers the superseded keyring version
and its creation witness (`base_keyring_version`,
`base_keyring_created_at` = the stored `org_keyrings.created_at`) alongside
the existing fields. `signed_at` is signer-chosen and cannot prove when a
directive was created; the creation witness is server-assigned at version
insertion, so a directive covering it provably post-dates the version it
supersedes, and the insert-new-version lane path rejects any directive not
bound to the exact latest version it would supersede. The witness alone is
a low-entropy timestamp, so the argument also rests on the per-org
presentation rate cap (50 distinct directives per rolling hour): a
pre-signed directive over a guessed witness can only match on an exact
microsecond guess, and the guesser gets a handful of tries. Keep the rate
cap in place when touching this area. CROSS-REPO CONTRACTS (deploy in
lockstep; until all three land, owner rotations fail closed at the first
unupdated party):

1. `policy-templates/signing-service` re-derives these bytes verbatim to
   verify `rotate-owner` `signature_b64`: update it to re-derive over the
   new `RotateOwnerRequest` fields `base_keyring_version` /
   `base_keyring_created_at`.
2. `enclava-paas`'s hosted CLI proxy allowlist must forward the two fields
   (enclava-labs/enclava-paas#366); without it the proxy silently strips
   them and hosted owner rotations fail with a misleading "upgrade
   enclava-cli" error.
3. `enclava-cli` produces the bytes and sends the pair; a pre-binding CLI
   is rejected before anything persists with an actionable
   `base_keyring_version` / `base_keyring_created_at are required` error.

Retry-path semantics after the change: the same-version idempotent replay
path and expired exact retries remain free of freshness and binding checks
(as before). Receipt-bound recovery on the insert path does pass the
`signed_at` floor and the binding equality before its recovery waiver is
recomputed; it succeeds because an honest recovery implies the latest
version is unchanged, so the binding naturally holds — there is no blanket
exemption for it.

Successor-version keyring writes are fenced on the live owner authority:
after an org has a configured signing service or any recorded rotation
history, a `PUT` keyring request for a new version requires the service to
be reachable and to report either no owner (`not_configured`) or exactly the
current pinned owner. An unreachable, malformed, or owner-mismatched
authority rejects the write (502/409), and an org with rotation history but
no service configuration rejects with 503 until the configuration is
restored. New keyring versions therefore depend on signing-service
availability once owner rotation is in play; exact same-version replays and
rotation receipt retries are unaffected.

Cutover notes for `0066`:

- Migrations run at API startup. During rollout, old API pods never mint
  receipts; drain old pods cleanly (let in-flight requests finish before
  terminating them) rather than leaving a mixed fleet serving rotations.
- Never backfill `org_rotation_upstream_receipts`: presentation alone is
  not proof of upstream success.
- Keep historical intent/directive/keyring rows and applied migration files
  unchanged; do not repair recovery by rewriting ledgers or checksums.

## Quarantined Org Reinitialization

Migration `0061_org_keyring_payload_shape.sql` archives removed keyrings in
`org_keyring_repairs`. If the CURRENT keyring is malformed, it removes every
keyring version of that org; a clean current version that survives retains
its authority. Migration `0085_org_keyring_shape_recoveries.sql` records orgs
that lost all versions in the durable `org_keyring_shape_recoveries` table,
including the highest quarantined version needed to resolve the displaced
signer. The archive is provenance, not the recovery gate: removing archive
rows does not remove the marker or make the org a fresh initialization.

For a marked org, `PUT .../keyring` with version 1 must pass the fenced
recovery path under the org signing-authority lane:

- When a live signing-service owner exists, the replacement keyring signer
  must match that owner. A different signer receives HTTP `409`.
- With no live owner registration, or with no configured service and no
  rotation history, the signer must match the highest quarantined version's
  signing key, resolved through `org_keyring_repairs.signing_key_id` and
  `user_signing_keys`. A mismatch receives `409`; unavailable provenance
  receives `503`.
- A configured but unreachable or malformed service fails closed rather
  than falling back to the archive. Rotation history without a configured
  service also fails closed (`503`); restore the service configuration first.
- The caller must still be an active org owner, and the replacement envelope
  must be validly signed by an active signing key registered to that caller.

The accepted recovery deletes the **marker**, not the archive, in the same
transaction immediately before inserting the replacement version 1. A failed
insert rolls the marker deletion back. Migration `0085` installs the database
`BEFORE INSERT` fence `org_keyrings_fence_quarantine_recovery`, which rejects
any keyring insertion while the marker remains. Older binaries cannot bypass
recovery by uploading an unrestricted first version after the migration.

`0085` checks both remaining markers and live/archive version collisions,
regardless of whether the earlier divergent `0061` marker table exists. It
removes every live generation of an affected org and restores or retains its
marker from the original archive. Marker absence is not proof of authorization:
earlier successor handlers could consume a marker after an unfenced version-1
capture. Even legitimate recoveries with archive-colliding versions must repeat
the fenced upload, because this migration cannot distinguish them from those
captures. Clean survivors without a marker or archive collision remain intact.
Inspect migration notices and expect affected orgs to need a fresh fenced
version-1 upload.
Drain old API replicas before resuming writes; the database fence is a
fail-closed guard, not support for mixed-version operation or reader rollback.

Preserve the archive, marker, signing-key provenance, and applied migration
bytes. Do not manually delete recovery state or disable the trigger to force
initialization. If the required signing key is lost or no active caller-owned
registration is available, normal reinitialization cannot proceed. Escalate
for operator-assisted recovery based on verified out-of-band owner intent;
there is no supported archive-deletion bypass.

## Internal Keyring API Deferred Responses

The internal keyring endpoints (`PUT /internal/paas/orgs/{org}/keyring`,
`POST /internal/paas/orgs/{org}/keyring/rotate-owner`) now defer a
publication-pending failure instead of failing the request outright. When
the keyring mutation is committed but KBS policy reconciliation cannot be
confirmed (503 `keyring_policy_reconciliation_pending`), the request's
idempotency record is checkpointed and the caller receives
409 `idempotency_request_in_progress` with `retryable: true`,
`disposition: retry_same_key`, `idempotency_disposition: "deferred"` and
`cause: keyring_policy_reconciliation_pending`. A retry with the same
idempotency key resumes the deferred request -- the checkpoint keeps that
pending code out of the fail-closed disposition -- and re-confirms publication
instead of repeating the mutation. An unrelated 5xx on that reclaim is not
rewritten as publication-pending. Authority mismatches and uncertain upstream
writes terminalize as `idempotency_recovery_required`
(`reconcile_then_retry_with_new_key`) so the same key cannot re-issue the
mutation. The checkpointed lease is the short (~5 s) retry interval, not a
terminal outcome.

Cross-project rollout gate (AGENTS.md): the CAP internal API response shape
changed, so update and test enclava-paas against this response **before**
deploying CAP API. The shape change is not limited to the deferred-keyring
endpoints above: `GET /internal/paas/orgs/{org}/keyring` (the internal
keyring read, routes/internal.rs get_paas_keyring) and the keyring upload's
response (`PUT /internal/paas/orgs/{org}/keyring`, routes/internal.rs
put_paas_keyring) both now carry the `created_at` creation witness in the
forwarded org-keyring response — the PaaS proxy must pass that field
through untouched and the hosted CLI keyring read must tolerate its
absence against older CAP pods (enclava-cli decodes it as optional).
Retries must keep the original idempotency key:
enclava-paas forwards a caller-supplied `Idempotency-Key` deterministically
(namespaced `paas:{org}:sha256(key)`), but when the caller sends none it
derives a per-attempt random key (`cli_cap_idempotency_key`), so a plain
retry would open a new CAP idempotency record instead of resuming the
deferred one. Hosted keyring flows must therefore carry a stable
`Idempotency-Key` (caller-supplied, or a PaaS-derived deterministic key as
the template config-token retry already does) before CAP API with this
change is deployed.

## Noninteractive CLI ownership claims

Agents and CI can use `enclava deploy --storage-password-file PATH`,
`enclava template deploy --storage-password-file PATH`, or
`enclava claim --password-file PATH` without terminal stdin or stderr.
Without a password file, password prompts require both streams to be terminals.

Keep `ENCLAVA_STATE_DIR` on persistent private storage. Before claiming, the CLI
validates the protected recovery-mnemonic destination; after claiming, it stores
the mnemonic atomically with owner-only permissions and filesystem syncs. It
never prints the mnemonic. `--no-store-mnemonic` remains invalid for claims.
Export an encrypted backup with `enclava key backup` and retain it off-machine.

The TEE still returns the recovery mnemonic only once. A lost claim response or
failed mnemonic write exits nonzero and halts dependent actions; when ownership
is known to have committed, the error is
`ownership_committed_recovery_backup_incomplete`. Ownership is not rolled back.
Do not blindly retry a claim or treat this as a completed backup. A terminal
does not provide response-loss recovery either.

## Customer-config roll holds

Internal PaaS redeploys may request `customer_config_roll_hold_seconds`
(30–7200 seconds). CAP freezes setup only when a settled live TEE exists;
a missing or scaled-down workload starts recovery without a hold. An
unreadable or converging workload fails closed with a retryable conflict.

The CLI stores customer config directly in the TEE, then PaaS proxies
`POST /internal/paas/orgs/{org}/deployments/{id}/customer-config-released`.
While an unreleased hold is active, another deploy or rollback cannot
supersede its delivery. Release or expiry permits the next operation;
explicit deletion remains available. Expiry never applies the replacement
and preserves the running workload's signed or legacy KBS authority.

CLI 0.1.1 allows each config key up to 240 seconds for retryable first-boot
initialization, matching template deployment. Terminal bootstrap errors still
fail immediately; a ready config store adds no delay.

Deploy the PaaS response contract first: every held response, including a
replay, must carry a fresh CAP database-clock
`customer_config_hold_remaining_ms`. The CLI anchors it before sending
the create request and rejects held responses without it. The absolute
`customer_config_hold_until` is diagnostic, not client clock authority.

Apply migrations `0060_customer_config_roll_hold.sql` and
`0071_deployment_apply_committed_at.sql` before the API cutover. Drain old
workers with the existing `Recreate` deployment strategy: the old-worker
claim fence does not make mixed-binary policy writers safe. Public
login, config delivery, release, replacement HTTPS, and persistence must
pass on the explicitly selected environment before rollout acceptance.

## Rollout Compatibility: signed unlock evidence

`GET /apps/{name}/unlock/endpoint` (and its PaaS-internal variant) relays
`org_keyring`, `signed_deployments` and `signed_evidence_unavailable`. A CLI
that binds the TEE to an org-signed deployment refuses to send an ownership
secret without them, so sequence the rollout:

1. Update and test enclava-paas for the response shape (it forwards the
   body unchanged; its OpenAPI file and CLI API test carry the fields).
2. Deploy this API.
3. Release the CLI.

A newer CLI against an older API fails closed: `enclava unlock`, `claim`,
`recover`, `change-password` and `auto-unlock disable` send nothing. On a
machine with the org owner key pinned they stop with "the platform relayed
no organization keyring"; on a machine without the pin they stop earlier,
with the instruction to pin it. An older CLI against a newer API ignores
the fields.

## Rollout Compatibility: initdata uid/gid claims

`cc_init_data` uid/gid claims (`app_uid`, `app_gid`, `caddy_uid`,
`caddy_gid`, `managed_config_gid`, `managed_config_dir_mode`) are rendered
as quoted TOML strings, matching kata-agent's requirement that every
`[data]` value be a string. On Kata installations enforcing that format,
the old integer form fails pod creation with `FailedCreatePodSandBox`.

Quoting changes the rendered bytes, and a signed descriptor's
`expected_cc_init_data_hash` covers exactly those bytes. Descriptors signed
with the old integer renderer therefore cannot be replayed against a fixed
API: unlock and rollback validation re-render with the corrected encoder
and reject them with HTTP 400 `signed_artifact_mismatch`
(`expected_cc_init_data_hash`); deployment jobs fail with
`artifact_invalid` on the same mismatch. This is deliberate fail-closed
behavior — the API holds no deployer signing key and cannot re-sign
stored artifacts, and preserving the old render would keep initdata that
Kata rejects anyway. No compatibility fallback exists.

Roll out and recover as follows:

1. Deploy an API image built from a tree containing this change
   (see [Images](#images)).
2. Upgrade the `enclava` CLI to a build from the same tree. The CLI renders
   `expected_cc_init_data_hash` locally when signing and the API re-renders
   and compares it at deploy, so a mixed old/new CLI+API pair is rejected
   at deploy time. Upgrade both before signing new deployments.
3. Re-deploy each app signed before the change, from its app directory
   (the one containing `enclava.toml`):

   ```bash
   enclava deploy --image <image>@sha256:<digest>
   ```

   The CLI signs a fresh descriptor with the deployer key and the API
   verifies the re-rendered hash before applying a new workload rollout.
   Use the existing app configuration, signing identity, and persistent
   volumes; do not delete the app or reset its storage to recover.
   Roll forward with a fresh deploy rather than rolling back — rollback to
   a pre-change deployment artifact hits the same hash rejection.
4. Verify the public boot, claim/unlock, HTTPS, and persistence flow before
   treating the rollout as accepted. CI alone does not establish runtime
   compatibility.


## Rollout Compatibility: health checks

The database migration that adds the stored check is the rollback boundary: the
previous API build does not start against it in verification mode. Have every
API replica and deployment worker on this build before enabling job dispatch,
and before releasing (tagging) any CLI that asks for a check.

A check is stored only when a create request opts in (`health_check_enabled`),
which older CLIs do not send, so their creates behave as before. A deployment
of an app with a stored check uses job payload version 3 and, when the CLI
signed it, `cc_init_data` with the `app_health_json` claim; the previous build
can neither claim that job, roll back to it nor re-render it. An older API
omits the stored check from the app lookup, and the CLI then signs without it:
the app has no check, and nothing fails.

## Rollout Compatibility: client address headers

Deployments accepted by this build use job payload version 4. A job accepted
earlier keeps its version and renders the earlier ingress configuration. The
previous build does not claim a version 4 job or roll back to it, so during an
upgrade such jobs wait for a new worker.

Before rolling CAP back to a build without this change, wait until no deployment
is in setup or cleanup. A version 4 job stranded in setup or cleanup after any
customer-config hold has been released stays pending until this build or a later
one runs again, and while it is pending that app accepts no other deployment or
rollback. While the previous build runs, verifying a new or changed custom
domain on an app deployed by this build writes the earlier ingress configuration
for it; the app gets these headers back at its next deployment on this build.

## Rollout Compatibility: certificate pickup by reload

A signed agent policy either selects the tenant-ingress reload script or the
restart script (see `crates/enclava-init/TLS_CERTIFICATE_VALIDATION.md`). When
CAP has a submitted artifact's policy regenerated, it states that artifact's
variant to the signing service in `tenant_ingress_reload`.

Requests and policies with no reload marker involved are unchanged, with two
exceptions after a mismatch:

- A descriptor submitted without an artifact whose regenerated policy does not
  match the signed hash is asked for once more, stating the other variant.
- A `/sign` refused on the descriptor's policy hash is retried once, stating the
  variant CAP accepted (`false` for an unmarked one).

- New CAP, older signing service: the field is ignored. With
  `TENANT_INGRESS_RELOAD_MARKER` unset there, behaviour is unchanged.
- Older CAP, new signing service: the field is absent and the service uses its
  own setting, as before.

Before setting `TENANT_INGRESS_RELOAD_MARKER=1`, **every CAP instance** must run
a release that states the artifact's variant to the signing service. A release
that only renders the reload script is not enough: it asks for no variant, so it
rejects artifacts signed with the other setting. Order: first all signing-service
and all CAP instances, then the setting. After that it can be switched at any
time, and rollback builds must keep both behaviours.

## TEE Teardown Authentication

The TEE leaf is self-signed and boot-scoped. Before minting a teardown bearer
token, the API verifies fresh nonce-bound SNP evidence under pinned AMD roots,
binding the TLS SPKI and receipt-key hash to the app's admitted init-data and
firmware identity. Its app-scoped KBS authority includes rollback and prior
healthy deployments, but excludes held, withdrawn, and removed-signer artifacts.

Normal deletion requires teardown whenever deployments or owner bindings show
that a seed may exist, even if the app row is no longer `running`. An unreachable
TEE fails closed; skipping erasure requires explicit `--abandon-teardown` and
leaves the existing same-name recreation guard in force.

### Workload namespace already deleted

For a teardown-required app whose workload namespace is already gone, the destroy
is refused and retrying never converges: the workload is not coming back, so its
teardown endpoint cannot be reached. The vanished-namespace admission (PR #477)
has landed: the live-pod probe admits a vanished namespace (its 404 reads as
the absent-pod case), so the refusal surfaces at the teardown POST itself
(`app_delete_teardown_unavailable`: the transport failure after admission), not
at the probe's unreadable-cluster code. The supported recovery is `enclava
destroy --app NAME --abandon-teardown`: because this teardown cannot
complete, the flag records a KBS owner-seed waiver on the app's owner
binding, stamps the teardown completed, and enqueues a signed-policy
revocation when one is active — while the same-name recreation guard stays
in force until an operator erases the possibly-surviving owner seed and
clears the recorded waiver. When the workload teardown does complete
normally the flag records no waiver, and a completed teardown clears any
waiver recorded by an earlier abandoned attempt.

`AMD_KDS_BASE_URL` includes `/vcek/v1`; its default is
`https://kdsintf.amd.com/vcek/v1`. An internal HTTP collateral relay is supported
without relaxing AMD certificate-chain, HWID/TCB, or debug-policy checks.
Ordinary teardown attestation does not add CRL freshness checking; unlock
transition verification remains separate.

## Keyring Revocation Completion

In signed-policy mode, keyring uploads and owner rotations confirm success only
after the filtered KBS policy has converged. A `503` response with code
`keyring_policy_reconciliation_pending` means the keyring change committed, but
policy publication is still unconfirmed. It does not mean the keyring rolled back.

Confidential teardown admission uses the same signer eligibility as policy
publication: only owner/admin/deployer keys in the latest org keyring qualify,
withdrawn artifacts stay excluded, and unreleased customer-config holds add no
authority. Deletion does not restore revoked signer authority. Its projected
required policy must fit the shared byte budget unless deletion leaves that
policy the same size or smaller.

Retry the same request after restoring KBS availability. Internal PaaS callers
must retain the same idempotency key when the response is stamped `deferred`.
For CLI owner-rotation recovery, reuse the encrypted replacement backup:

```bash
enclava key rotate-owner --backup-out ./owner-replacement.json \
  --passphrase-file ./backup.pass --yes
```

Preserve both the replacement backup and the previous backup until a
fresh login and deployment succeed. Use the updated API and CLI together; drain
old API replicas before relying on these completion semantics.

`enclava key setup` and owner rotation confirm the accepted keyring's
publication before finalizing local state, so they require the acting owner's
keyring write authority and a reachable policy publication path. `enclava key
restore` is read-and-verify: it validates the signed remote keyring and works
for any active member whose derived key is still Owner in that keyring,
without requiring keyring write permission or KBS availability.

Setup also attempts signing-service bootstrap after confirming an existing
keyring, using the accepted envelope's signing owner even when the caller owns
a different authorized key. Bootstrap failures stop setup before local authority
is stored, except for the existing optional-service HTTP `503` compatibility
case. Successful key setup therefore does not certify signing-service readiness.

## Signer Rotation Completion

In signed-policy mode, missing KBS publication configuration rejects a signer
rotation before changing the app or consuming its single-use token. This check
runs under the app authority locks and serializes with signed-mode activation.
Restore the configuration and retry the same request.

After a rotation commits, a public API publication failure returns HTTP `503`
with `signer_rotation_publication_pending`. Internal PaaS callers receive a `deferred`
disposition and must retry with the same idempotency key and request body. CAP
retains the committed response and retries publication only; it does not consume
the rotation token or apply the mutation again. Unrelated, uncertain failures
remain fail-closed and require recovery rather than automatic mutation replay.

CAP checks the committed signer and its database-maintained generation under
authority lanes before and after publication. The generation is captured inside
the authority transaction and stored only as private checkpoint metadata, never
in the successful app response. A later rotation, including a rotation away and
back to the same identity, app deletion, or deletion in progress terminates a
still-pending operation with HTTP `409` and `signer_rotation_superseded`. Internal
callers receive a terminal `completed` disposition; repeating that key returns
the same conflict without another token consumption. Already completed receipts
continue to replay their recorded historical result.

Older or malformed publication checkpoints without a verifiable generation fail closed with
a terminal `idempotency_recovery_required` / `reconcile_then_retry_with_new_key`
disposition. Repeating that key replays the same terminal result; it does not
re-execute the mutation or retry indefinitely. Reconcile the app's current signer
and policy publication before choosing a recovery request with a new key.

The database withdrawal trigger tracks every identity update that commits.
A separate deferred constraint trigger rejects a non-initial identity change
unless the same transaction inserted the rotation token's jti into
`consumed_signer_rotation_tokens`. Older replicas verify the JWT and update
`apps` without that insert, so their rotation fails closed instead of
consuming the token off-ledger. Drain old API replicas before relying on
these semantics: older checkpoint readers do not understand the new
generation, so mixed-version operation and reader rollback are unsupported.

A currently authorized org owner may confirm an already committed signer
identity without a new rotation token. The stateless public endpoint confirms
the current identity, not the historical event behind an earlier request;
event-attributed retries require the internal idempotency checkpoint. A
confirmation cannot change the signer or consume another token. A real identity
transition still requires a fresh, bound, single-use token.

A withdrawn legacy TLS binding stays withdrawn even if a newer artifact has the
same image and init-data measurements. Those measurements do not bind the old
entry to the new workload instance. Fresh deployments must authorize through
signed-policy candidates instead of readmitting the old legacy binding.

Legacy Rego publication is confirmed only when the Trustee pod template carries
the token for the configured ConfigMap namespace, name, policy key, content hash,
and publication event, and that rollout is ready. A content update atomically
persists a new event token in the ConfigMap's publication-token annotation.
Retries reuse it after a crash, including when an intervening policy write must
be repaired back to identical bytes. An unmarked legacy install needs one
adoption rollout; converged retries write neither the ConfigMap nor the Deployment.
Changes to labels, unrelated data keys, or resourceVersion alone do not restart
Trustee when the policy content and publication event are unchanged.
A failed Deployment update is retried. If the template token was already
stored, retries wait for that rollout without creating another generation.
Both legacy and signed publication wait for old replicas to leave and all
updated replicas to become available. Changed policy content or a signed-authority
handoff during confirmation must be reconciled before success is returned.
