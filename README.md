# Enclava CAP

Enclava CAP is the open-source control plane core for running OCI images as confidential workloads on Kubernetes. It targets Kata confidential containers with AMD SEV-SNP and combines a user CLI, an API service, Kubernetes manifest generation, and an in-TEE init sidecar.


## What Is Included

| Path | Purpose |
| --- | --- |
| `crates/enclava-cli` | `enclava` CLI for login, app setup, deploys, config, ownership, and recovery |
| `crates/enclava-api` | Axum API service for auth, apps, deployments, domains, workload artifacts, and deploy orchestration |
| `crates/enclava-engine` | Kubernetes manifest rendering, apply, watch, cleanup, and validation logic |
| `crates/enclava-init` | In-TEE sidecar that verifies policy, unlocks storage, prepares TLS state, and signals workload readiness |
| `crates/enclava-wait-exec` | Small wrapper that blocks app and ingress processes until `enclava-init` is ready |
| `crates/enclava-common` | Shared descriptor, image-reference, validation, encoding, and crypto helpers |
| `crates/enclava-snp` | SNP-attested TLS channel to a TEE (evidence, AMD KDS, collateral policy), shared with the hosted PaaS |
| `crates/enclava-verifier` | Deterministic, I/O-free verification of proof bundles against a trust policy |
| `crates/enclava-verifier-wasm` and `web/verifier` | WebAssembly build of the verifier and the static page that runs it locally |
| `crates/enclava-appraiser` | Stateless appraiser service exposing the same verifier over HTTP |
| `fuzz` | `cargo-fuzz` targets for the verifier's parsers |
| `deploy/api` | Minimal Kubernetes overlay for the CAP API service |
| `scripts` and `runbooks` | Release manifest rendering, smoke-test helpers, and operator runbooks |

## How It Works

CAP deploys immutable OCI images by digest and validates the deployment before it reaches Kubernetes:

- the CLI creates or reads local app config and signs a deployment descriptor;
- CAP validates the descriptor, image digest, signer identity, org keyring, and
  generated policy artifacts;
- the engine renders the Kubernetes resources for the confidential workload;
- `enclava-init` runs inside the guest, verifies the runtime trust chain, opens
  encrypted app/TLS volumes, and releases runtime state only after verification.

This repository is useful for developing the CAP runtime, API contracts, CLI
flows, and confidential-workload deployment machinery.

## Running Your Own Installation

The released CLI binaries and container images are built for Enclava's own
installations: the trust roots and API origins they accept are compiled in.
Deploying CAP independently means building from a fork with your own trust
bundle, and providing the surrounding platform (SEV-SNP hosts with Kata, Trustee
KBS, the policy signing service, and the tenant edge). See
[docs/self-hosting.md](docs/self-hosting.md) for the prerequisites and the list
of values a fork replaces, then [DEPLOYMENT.md](DEPLOYMENT.md) for API
configuration.

## Install

macOS / Linux (musl-static binaries, checksum + cosign verified):

```bash
curl -fsSL https://raw.githubusercontent.com/enclava-labs/cap/main/scripts/install.sh | bash
```

Windows (PowerShell):

```powershell
irm https://raw.githubusercontent.com/enclava-labs/cap/main/scripts/install.ps1 | iex
```

These installers fetch the CLI released by Enclava, which connects to
Enclava-operated APIs only. For your own installation, build the CLI from your
fork (see [docs/self-hosting.md](docs/self-hosting.md)).

Installs the latest release to `~/.enclava/bin` (`%USERPROFILE%\.enclava\bin` on
Windows) and adds it to your PATH. Set `ENCLAVA_VERSION=vX.Y.Z` for a specific
release, `ENCLAVA_INSTALL_DIR` to change the destination. Other platforms:
`cargo install --locked --git https://github.com/enclava-labs/cap enclava-cli`.

To upgrade an installed CLI, run `enclava update`: it checks for a newer release
and, after confirmation, replaces the binary in place with the same checksum and
cosign checks as the installer (`--check` only reports, `--yes` skips the prompt). To go
back to an earlier release, rerun the installer with `ENCLAVA_VERSION=vX.Y.Z`,
plus `ENCLAVA_INSTALL_DIR` if the CLI is not in the default directory
(`enclava update` prints the path it replaced).

## CLI Flow

After authenticating against a CAP API, the normal app flow is:

```bash
enclava login
enclava init
enclava create --signer-subject <cosign-subject>
enclava deploy --image <registry>/<image>@sha256:<digest>
enclava status
enclava key backup --out enclava-recovery.json
```

Every entry in `[storage]` `paths` (default `/data`) must be a directory the
image already contains: the restricted profile runs a read-only root
filesystem, so the init's bind stage cannot create it. Template images ship
`/state/app-data`; deploy those with `enclava template deploy` instead of
listing them in `paths`.

New apps and deployments are password-only. Auto-unlock creation, enable requests
and `enclava auto-unlock enable` fail with `auto_unlock_disabled`; the guest never
fetches its owner seed automatically. After guest replacement, use
`enclava unlock --app NAME --password-file PATH` with the existing storage password.

`enclava unlock`, `claim`, `recover`, `change-password` and
`auto-unlock disable` send their secret only to a TEE that attests to a
deployment your organization signed. The API relays the organization's
current keyring and the app's signed descriptors with the unlock endpoint.
The CLI checks the keyring against the org owner key pinned on the machine,
refuses one older than it has already seen, accepts only descriptors signed
by a member that keyring lets deploy today, and compares the result with the
TEE's SNP launch identity. A deployer removed from the keyring no longer
authorizes anything; an owner rotation that keeps a deployer keeps that
deployer's deployments. A machine that has never deployed for the org needs
the pin first: `enclava org keyring trust --org-id ORG_UUID OWNER_PUBKEY_HEX`.
After the owner key is rotated on another machine, confirm the new key out
of band and re-pin it with the same command plus `--replace`.

`enclava unlock-status` lists every app in the organization with its lock
state (`--app NAME` narrows it, `--json` prints the same rows for scripts):

```text
Organization: acme
Owner key:    trusted on this machine

APP     STATE      VERIFIED  NOTE
api     locked     yes       run `enclava unlock --app api`
cache   locked     no        reported by the platform; TEE attestation error: ...
worker  unlocked   yes

Locked: api, cache
Not verified: cache
```

The state is read from each app's TEE over an attested channel. `VERIFIED`
is `yes` only when that TEE also runs a deployment your organization signed,
the same proof `enclava unlock` requires. Otherwise the row says why: the
owner key is not pinned, the TEE matches no signed deployment, or the TEE
could not be reached, in which case the state is the platform's own report.
The command exits 0 whenever it could produce the report.

### Unattended unlock

`enclava unlock-agent` re-unlocks password-mode apps after a guest restart
from a password file that stays on a machine you run. The platform never
holds or relays the password: the agent sends it to the TEE itself, over the
same attested, organization-bound channel as `enclava unlock`.

On the machine that will run the agent:

1. Put `config.toml` (`api_url = "..."`) and `credentials.toml`
   (`api_key = "..."`, an API key with the `apps:read` scope) in the state
   directory (`~/.enclava`, or `ENCLAVA_STATE_DIR`).
2. Pin the org owner key. Read it on a machine that deploys for the org with
   `xxd -p -c 32 ~/.enclava/state/ORG_UUID/owner_pubkey`, then run
   `enclava org keyring trust --org-id ORG_UUID OWNER_PUBKEY_HEX --yes`.
3. Start it:

   ```bash
   enclava unlock-agent \
     --app myapp=/run/secrets/myapp-password \
     --listen 0.0.0.0:8787 --webhook-secret-file /run/secrets/webhook-secret
   ```

The agent checks each app every `--poll-interval` seconds (default 60). A
healthy app costs one platform request per interval, so raise the interval
for a large fleet: the platform allows about sixty requests a minute per
address.
`--listen` adds a webhook receiver so a platform `app.locked` notice triggers
the check immediately; put TLS in front of it and point the webhook at `/`.
`GET /healthz` answers `ok`. Deliveries use the Standard Webhooks signature
(`webhook-id`, `webhook-timestamp`, `webhook-signature: v1,<base64>`,
HMAC-SHA256 over `id.timestamp.body` with the `whsec_` secret) and the body
`{"type":"app.locked","data":{"app":"NAME"}}`. A notice only decides when to
look: the agent attests the TEE, requires an org-signed deployment, reads the
lock state from the TEE, and sends the password only if it is locked (or in
the `error` state a TEE latches when it could not reach its key service at
start, which only an unlock request clears). After a
failed unlock it backs off from one minute up to thirty. Each app is watched
on its own, so a slow unlock of one does not delay another. The password
file is read at each unlock; the webhook secret is read once at startup, so
restart the agent after rotating it.

Anyone who can read the password file and reach the app can unlock it, so
protect that machine like the password itself.

For a legacy auto-mode app, run
`enclava auto-unlock disable --app NAME --image REPO@sha256:DIGEST --password-file PATH`.
No local `enclava.toml` is required. The command signs the stored primary from
the CAP apply generation on `GET /apps/NAME/unlock/status`
(`locked_generation.source = apply_job_generation`). Hosted platforms proxy
that status; a hosted deployment list is not a substitute and is refused.
`--image` must be digest-pinned and its digest must match that generation.
The stored image reference is what gets signed, even if `--image` names a
different repository with the same digest. The command re-reads the
generation immediately before removing the guest wrap. Hosted platforms must
forward unlock status unchanged; a proxy that drops `locked_generation` is
refused. This preserves the owner seed and volumes, but cannot revoke a
previously copied auto-sealed seed. `enclava auto-unlock enable` stays refused
(`auto_unlock_disabled`).

For encrypted workload logs, use the current CLI and the tenant's log private key:

```bash
enclava logs --follow --log-private-key-file /path/to/log-key.x25519
```

Approve `apps:logs` with `enclava login --approve-logs` if the session lacks it.
Successful follow streams have no total deadline; initial headers, error bodies
and ordinary API requests remain bounded.
Blank-line keepalives preserve idle streams without printing fake log messages.
Each encrypted record is size-bounded before decoding.

Images may be digest-pinned or tagged (`enclava deploy --image
<registry>/<image>:<tag>`). The CLI resolves tags to a content digest before
signing; CAP independently resolves the image and checks that the digests agree.
The signer subject should match the identity that signs the image, such as a
GitHub Actions keyless cosign subject.

The CLI also contains hosted-template commands used by Enclava-hosted API mode:

```bash
enclava template list
enclava template deploy --name shell --ssh-public-key-file ~/.ssh/id_ed25519.pub
enclava template ssh-command --name shell --wait
```

Those commands are convenience flows for hosted templates. They are not required
for the core manual deploy path.

If a deploy or template rollout fails terminally at startup (for example a
guest start error), the CLI reports the typed failure and exits promptly
instead of timing out; run `enclava status --app <name>` for the recorded
detail.

### Partner backends

`enclava partner` is for a backend that holds an organization's keys and
drives the partner API itself. Its subcommands use no login session and call
no platform API: they read flags and files, print one JSON object, and never
print a key, a password, a config value or a recovery mnemonic. `--keys-dir` is one
organization's key directory; it holds the same files `enclava key setup`
writes under `~/.enclava`, so protect it like the keys themselves. `--org-id`
is the organization id CAP uses (`cap_org_id`), the one signed into the
keyring and every descriptor.

```bash
enclava partner init-keys --keys-dir D
enclava partner keyring --keys-dir D --org-id ORG --service-user-id USER --out keyring.json
enclava partner bootstrap-key --keys-dir D --org-id ORG --app NAME --out bootstrap.json
enclava partner sign-deploy --keys-dir D --org-id ORG --inputs inputs.json --out out.json
enclava partner claim --keys-dir D --org-id ORG --app NAME --tee-url URL \
  [--tee-resolve-ip IP] --deployment unlock.json --password-file PATH
enclava partner unlock --keys-dir D --org-id ORG --app NAME --tee-url URL \
  [--tee-resolve-ip IP] --deployment unlock.json --password-file PATH
enclava partner config-set --keys-dir D --org-id ORG --app NAME --deployment unlock.json \
  --config-token token.json --values values.json --out stored.json
```

- `init-keys` creates the key material and refuses to replace existing keys.
  The owner key, which also signs deploys, and each instance's bootstrap key
  are derived from it, as they are for a human owner. A keys directory is
  bound to its first organization: because every key derives from the one
  recovery seed, a second organization in the same directory is refused, so
  one leaked seed exposes at most that organization. Run `init-keys` in a
  new directory per organization.
- `keyring` writes the keyring registration body
  (`version`, `keyring_payload`, `signature`, `signing_pubkey`) with the
  service user as the only owner. It is stored on first use and written
  unchanged afterwards.
- `bootstrap-key` writes `{"bootstrap_pubkey_hash"}`, the value an instance is
  reserved with.
- `sign-deploy` reads what `enclava template deploy` would fetch:
  `api_url`, `org_id`, `org_slug`, `app`, `template`, `deployment_context`,
  optional `deploy_id`, and `agent_policy_request` with `agent_policy`.
  Unknown fields are rejected. With no agent policy it writes
  `{"agent_policy_request"}`: send that to the agent-policy route and run the
  command again with the request and the answer. It then writes
  `customer_descriptor_blob`, `org_keyring_blob`, `signed_policy_artifact`
  and `bootstrap_pubkey_hash`. Each first round starts a new deployment id,
  so keep the final output if the deploy request may be retried.
- `claim` and `unlock` verify exactly what `enclava claim` and
  `enclava unlock` verify. `--deployment` is the platform's unlock read for
  the instance, with the organization keyring and signed descriptors; the
  keyring is checked against the owner key in `--keys-dir`, and the secret is
  sent only to a TEE that attests to one of those deployments. `claim`
  stores the one-time recovery mnemonic in `--keys-dir`. `unlock` returns
  once the TEE reports the storage unlocked.
- `config-set` stores config values in the instance's TEE after the same
  checks. `--config-token` is the platform's config-token answer, which also
  says where the TEE is; `--values` is a JSON object of keys and string
  values. It writes `{"stored": [...]}`: report each stored key to the
  platform's config sync route. The TEE refuses config while it is locked.

## Local Development

Requirements:

- Rust 1.88 or newer;
- Docker Compose for the local API/PostgreSQL stack;
- `pkg-config` and OpenSSL development headers (`libssl-dev`), required even
  for a standalone `cargo install enclava-cli`;
- `libcryptsetup` development headers, `clang`, and `libclang` for the full
  workspace, including `enclava-init`.

On Debian or Ubuntu:

```bash
sudo apt-get install -y pkg-config libssl-dev libcryptsetup-dev clang libclang-dev
```

Start the development API:

```bash
docker compose up --build
curl http://localhost:3000/health
```

The compose stack is for development only. It uses local PostgreSQL and
ephemeral API signing/session keys.

Common checks:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace -- --test-threads=1
```

The workspace test run already includes every package's doctests, so a
separate `cargo test --doc` is redundant. The suite must stay serialized:
API fixtures share global PostgreSQL provider fences, and enclava-cli,
enclava-init, and enclava-wait-exec tests mutate process-global
environment or init surface paths.

Do not use `--all-features` as the default workspace test command. Some feature
combinations intentionally fail, such as `prod-strict` with debug/test-only
features.

When local native dependencies are unavailable, run targeted checks:

```bash
cargo test -p enclava-api --lib -- --test-threads=1
cargo test -p enclava-cli
cargo test -p enclava-engine
cargo test --workspace --exclude enclava-init -- --test-threads=1
```

Database-backed API library tests require a dedicated local PostgreSQL superuser,
as in CI: isolated fixtures create/drop databases, and schema-guard tests mutate
system catalogs. Run the full suite serially because remaining fixtures share
global provider fences. Never point these tests at a persistent environment.

API integration tests need PostgreSQL:

```bash
DATABASE_URL=postgresql://enclava:enclava@localhost:5432/enclava \
  cargo test -p enclava-api --test integration_test
```

## Deployment

The checked-in `deploy/api` overlay is the reference Kubernetes deployment of
the CAP API. It contains values for Enclava's installation and omits secrets,
most required environment, and tenant-resource RBAC; see
[deploy/api/README.md](deploy/api/README.md). Production deployments must provide durable key material, PostgreSQL,
digest-pinned platform images, Trustee/KBS access, policy-signing service
access, DNS credentials when CAP manages tenant DNS, and tightly scoped
Kubernetes permissions.

See [docs/self-hosting.md](docs/self-hosting.md) for what an independent
installation needs, and [DEPLOYMENT.md](DEPLOYMENT.md) for the runtime
environment and production configuration checklist.

## Security

Security-relevant behavior is built into both the API and runtime path:

- release builds reject debug bypass flags;
- platform sidecars and workload images are expected to be digest-pinned;
- workload images are verified against configured signer identity;
- private tenant-image pulls require authentication inside the TEE; host
  registry credentials alone do not authorize them. Never release a platform
  registry token to a tenant guest;
- deployment descriptors, org keyrings, generated policies, and signed policy
  artifacts are bound together before deploy;
- `enclava-init` verifies the in-TEE trust chain before releasing app secrets or
  mounted state.

To report a vulnerability, see [SECURITY.md](.github/SECURITY.md).

## More Documentation

- [docs/self-hosting.md](docs/self-hosting.md) - prerequisites and fork
  checklist for an independent installation.
- [DEPLOYMENT.md](DEPLOYMENT.md) - API runtime and production configuration,
  plus upgrade, recovery, and CLI behavior notes.
- [deploy/api/README.md](deploy/api/README.md) - what the reference overlay
  contains and omits.
- [CONTRIBUTING.md](.github/CONTRIBUTING.md) - how to propose changes.
- [docs/verification/contracts-v1.md](docs/verification/contracts-v1.md) -
  proof-bundle and trust-policy contracts for independent verification.
- [DEV.md](DEV.md) - local development commands and workflow notes.
- [crates/enclava-init/README.md](crates/enclava-init/README.md) - in-TEE init
  sidecar contract.
- [runbooks/cap-hermes-proof.md](runbooks/cap-hermes-proof.md) - live app proof
  helper.
- [runbooks/ct-monitoring.md](runbooks/ct-monitoring.md) - certificate
  transparency monitoring notes.
- [runbooks/dns-mutation-reconciliation.md](runbooks/dns-mutation-reconciliation.md)
  - fail-closed Cloudflare mutation recovery.
- [runbooks/kubernetes-mutation-fence-recovery.md](runbooks/kubernetes-mutation-fence-recovery.md)
  - fail-closed Kubernetes namespace mutation recovery.
- [runbooks/trustee-policy-audit.sh](runbooks/trustee-policy-audit.sh) - KBS
  live-policy vs CAP-database binding audit.

## License

MIT. See [LICENSE](LICENSE).
