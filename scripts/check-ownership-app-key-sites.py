#!/usr/bin/env python3
"""Check the cap#466 D2 ownership-key pins: one source-text pin per call site
that the resolved key (never the raw argument) reaches the record-derived
gates.

The ruling (cap#466 D6(h)) asks for one source-text pin per D2 call site that
the resolved key reaches `enforce_org_binding` / `verify_signed_deployments`
(and the sibling gates `get_unlock_endpoint`, `org_signed_deployments`, and the
`LaunchBinding` record key). The repo's CI rejects Rust source-text tests
(`check-no-rust-source-tests.py`: "Test runtime behavior instead of reading
Rust implementation source"), so the pin lives here in the sanctioned
source-text checker form, with the same content the ruling asked for.

D2 call sites pinned:
  1. claim                       commands/ownership.rs
  2. export-mnemonic             commands/ownership.rs
  3. recover                     commands/ownership.rs
  4. change-password             commands/ownership.rs
  5. auto-unlock                 commands/ownership.rs
  6. unlock                      commands/ownership.rs   (attest path)
  7. unlock status (entry + descriptor comparison)  commands/unlock_status.rs
  8. unlock agent `name`         commands/unlock_agent.rs
  9. deploy-time secret path     commands/app.rs
"""

import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
OWNERSHIP = ROOT / "crates/enclava-cli/src/commands/ownership.rs"
APP = ROOT / "crates/enclava-cli/src/commands/app.rs"
UNLOCK_AGENT = ROOT / "crates/enclava-cli/src/commands/unlock_agent.rs"
UNLOCK_STATUS = ROOT / "crates/enclava-cli/src/commands/unlock_status.rs"


def no_ws(text):
    return "".join(text.split())


def region(src, start, end, label):
    from_index = src.find(start)
    if from_index < 0:
        raise SystemExit(f"D2 pin {label}: missing region start {start!r}")
    length = src[from_index:].find(end)
    if length < 0:
        raise SystemExit(f"D2 pin {label}: missing region end {end!r}")
    return src[from_index : from_index + length]


def site(scope, label, needles, raw):
    """Pins every gate call inside `scope` takes the key, and none takes the
    raw argument (whitespace-insensitive; a fmt reflow is not a regression)."""
    scope = no_ws(scope)
    failures = []
    for needle in needles:
        if no_ws(needle) not in scope:
            failures.append(f"D2 pin {label}: the resolved key must reach {needle!r}")
    if no_ws(raw) in scope:
        failures.append(f"D2 pin {label}: the raw argument must NOT reach {raw!r}")
    return failures


def main():
    ownership = OWNERSHIP.read_text()
    app = APP.read_text()
    unlock_agent = UNLOCK_AGENT.read_text()
    unlock_status = UNLOCK_STATUS.read_text()

    failures = []

    # 1. claim.
    failures += site(
        region(ownership, "pub async fn claim(", "claim_over_launch_bound_tee(", "claim"),
        "claim",
        [
            "ownership_app_key(&app_name)",
            "enforce_org_binding(&paths, &app_key,",
            "resolve_tee_endpoint(&api, &app_key)",
            "org_signed_deployments(org_id, &app_key, &endpoint)",
            "app_name: &app_key",
        ],
        "enforce_org_binding(&paths, &app_name,",
    )
    # 2. export-mnemonic.
    failures += site(
        region(
            ownership,
            "pub async fn export_mnemonic(",
            "export_mnemonic_over_launch_bound_tee(",
            "export-mnemonic",
        ),
        "export-mnemonic",
        [
            "ownership_app_key(&app_name)",
            "enforce_org_binding(&paths, &app_key, &org_id, false)",
            "resolve_tee_endpoint(&api, &app_key)",
            "org_signed_deployments(org_id, &app_key, &endpoint)",
            "app_name: &app_key",
        ],
        "enforce_org_binding(&paths, &app_name,",
    )
    # 3. recover.
    failures += site(
        region(
            ownership,
            "pub async fn recover(",
            "let is_tty = super::interactive::stdin_interactive();",
            "recover",
        ),
        "recover",
        [
            "ownership_app_key(&app_name)",
            "enforce_org_binding(&paths, &app_key,",
            "resolve_tee_endpoint(&api, &app_key)",
            "org_signed_deployments(org_id, &app_key, &endpoint)",
            "app_name: &app_key",
        ],
        "enforce_org_binding(&paths, &app_name,",
    )
    # 4. change-password.
    failures += site(
        region(
            ownership,
            "pub async fn change_password(",
            "let current = secret_from_file_or_prompt(",
            "change-password",
        ),
        "change-password",
        [
            "ownership_app_key(&app_name)",
            "enforce_org_binding(&paths, &app_key,",
            "resolve_tee_endpoint(&api, &app_key)",
            "org_signed_deployments(org_id, &app_key, &endpoint)",
            "app_name: &app_key",
        ],
        "enforce_org_binding(&paths, &app_name,",
    )
    # 5. auto-unlock.
    failures += site(
        region(
            ownership,
            "let app_name = resolve_app_name(&app)?;",
            "tee.complete_transition_quote_crl",
            "auto-unlock",
        ),
        "auto-unlock",
        [
            "ownership_app_key(&app_name)",
            "enforce_org_binding(&paths, &app_key, &org_id, false,",
            "resolve_tee_endpoint(&api, &app_key)",
            "org_signed_deployments(org_id, &app_key, &endpoint)",
            "app_name: &app_key",
        ],
        "enforce_org_binding(&paths, &app_name,",
    )
    # 6. unlock (the shared attest path holds the gates; unlock hands it the
    #    key).
    failures += site(
        region(ownership, "pub async fn unlock(", "pub async fn recover(", "unlock"),
        "unlock",
        [
            "ownership_app_key(&app_name)",
            "attest_org_bound_tee(&api, org_id, &app_key,",
        ],
        "attest_org_bound_tee(&api, org_id, &app_name,",
    )
    # 7. unlock status: the fold at entry, and the key the descriptor
    #    comparison receives through the chain.
    failures += site(
        region(unlock_status, "pub async fn run(", "async fn app_lock_status(", "unlock status entry"),
        "unlock status (entry)",
        [
            "ownership_app_key(name)",
            "app_lock_status(api, org.org_id, owner_key_trusted, name)",
        ],
        "ownership_app_key(args.apps",
    )
    failures += site(
        region(unlock_status, "fn org_binding(", "fn launch_binding(", "unlock status compare"),
        "unlock status (descriptor comparison)",
        ["verify_signed_deployments(&endpoint.signed_deployments, &keyring, app,"],
        "verify_signed_deployments(&endpoint.signed_deployments, &keyring, raw",
    )
    # 8. the unlock agent's `name`.
    failures += site(
        region(
            unlock_agent,
            "async fn unlock_if_locked(",
            "fn parse_webhook_secret(",
            "unlock agent",
        ),
        "unlock agent",
        [
            "ownership_app_key(name)",
            "attest_org_bound_tee(api, org_id, &app_key, None, org_selected)",
        ],
        "attest_org_bound_tee(api, org_id, name, None, org_selected)",
    )
    # 9. the deploy-time secret path.
    failures += site(
        region(
            app,
            "async fn ensure_password_storage_unlocked_for_config(",
            "wait_for_deploy_unlock_completion(api",
            "deploy-time secret path",
        ),
        "deploy-time secret path",
        [
            "ownership_app_key(app_name)",
            "get_unlock_endpoint(&app_key)",
            "enforce_org_binding(&state_paths, &app_key,",
            "org_signed_deployments(org_id, &app_key, &endpoint,",
            "app_name: &app_key",
        ],
        "enforce_org_binding(&state_paths, app_name,",
    )

    if failures:
        print("The resolved key must reach every D2 gate call; the raw argument must not:")
        for failure in failures:
            print(failure)
        return 1
    print("ok: 9 D2 call sites pinned to the resolved ownership key")
    return 0


if __name__ == "__main__":
    sys.exit(main())
