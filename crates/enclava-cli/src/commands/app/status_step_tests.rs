//! cap#428 follow-up, phase 1: the `enclava status` projection of the
//! init's failing step (the `failed_step` sibling of the generic
//! `enclava_init_failed` bootstrap error). Kept in this sibling module
//! rather than `tests/mod.rs` because cap#434 edits that file; the only
//! overlap there is the mechanical `failed_step: None` field added to the
//! existing `AppStatus` literals.

use colored::Colorize;

use super::{
    StableSshEndpointState, app_health_line, init_diagnostic_line, status_json_payload,
    validated_failed_step,
};
use enclava_cli::api_types::AppStatus;
use enclava_cli::tee_client::TERMINAL_BOOTSTRAP_FAILED_STEPS;

#[test]
fn status_renders_failed_step_beside_tee_error() {
    // The cap#434 summary wording: the bounded free-form channel keeps its
    // line and gains the step in parentheses.
    let line = init_diagnostic_line(
        Some("acme certificate issuance failed"),
        Some("bind_mount_failed"),
    )
    .expect("renders");
    assert_eq!(
        line,
        format!(
            "TEE error: {} (failed step: bind_mount_failed)",
            "acme certificate issuance failed".red()
        )
    );
}

#[test]
fn status_renders_failed_step_without_tee_error() {
    // The hosted flow's status body carries no `tee_error` today, so the
    // step must render on its own line with a fixed label; the literal is
    // the only variable part.
    let line = init_diagnostic_line(None, Some("tls_handoff_failed")).expect("renders");
    assert_eq!(line, "Init step: failed tls_handoff_failed");
}

#[test]
fn old_api_without_failed_step_renders_unchanged() {
    // Byte-identical to the previous render for a status with no step:
    // same line, same coloring, and no extra line when neither is set.
    let line = init_diagnostic_line(Some("boom"), None).expect("renders");
    assert_eq!(line, format!("TEE error: {}", "boom".red()));
    assert_eq!(init_diagnostic_line(None, None), None);
}

#[test]
fn unknown_step_is_dropped_before_render_and_json() {
    // The CLI trust boundary: only an exact producer-vocabulary literal
    // survives; unknown, lookalike, prefixed, padded, overlong, and
    // non-string (serde drops those earlier) steps are dropped before the
    // render or `--json` can carry them.
    for rejected in [
        "bind_mount_failed ",
        " bind_mount_failed",
        "BIND_MOUNT_FAILED",
        "bind-mount-failed",
        "tls_lookalike_failed",
        "enclava_init_failed",
        &"x".repeat(4096),
    ] {
        assert_eq!(validated_failed_step(Some(rejected)), None, "{rejected}");
    }
    assert_eq!(validated_failed_step(None), None);
    assert_eq!(
        validated_failed_step(Some("bind_sentinel_failed")),
        Some("bind_sentinel_failed")
    );
    // The rendered line for a dropped step is exactly the no-step line.
    assert_eq!(
        init_diagnostic_line(
            Some("boom"),
            validated_failed_step(Some("tls_lookalike_failed"))
        ),
        Some(format!("TEE error: {}", "boom".red()))
    );
}

#[test]
fn status_json_carries_failed_step_key() {
    // The documented `--json` convention: the whole status object is
    // serialized, so the key is ALWAYS present - `null` when absent (an
    // old API), the literal when set.
    let mut status = test_status();
    let state = StableSshEndpointState::NotStableTemplate;
    let payload = status_json_payload(&status, &state, None, None).expect("serializes");
    assert_eq!(payload["failed_step"], serde_json::Value::Null);

    status.failed_step = Some("tls_decode_failed".to_string());
    let payload = status_json_payload(&status, &state, None, None).expect("serializes");
    assert_eq!(payload["failed_step"], "tls_decode_failed");
}

#[test]
fn cli_step_vocabulary_matches_the_status_path_reuse() {
    // D4's list-reuse rule: `status()` revalidates against the probe
    // path's TERMINAL_BOOTSTRAP_FAILED_STEPS (the const on main), so no
    // second copy exists to pin; this asserts the reuse target is the
    // 8-literal producer contract the API pins independently.
    assert_eq!(TERMINAL_BOOTSTRAP_FAILED_STEPS.len(), 8);
    assert!(TERMINAL_BOOTSTRAP_FAILED_STEPS.contains(&"bind_mount_failed"));
    assert!(TERMINAL_BOOTSTRAP_FAILED_STEPS.contains(&"tls_decode_failed"));
}

fn test_status() -> AppStatus {
    AppStatus {
        app_name: "demo".to_string(),
        status: "creating".to_string(),
        pod_phase: None,
        tee_status: None,
        unlock_status: None,
        domain: "demo.example".to_string(),
        last_deployed: None,
        tee_error: None,
        failed_step: None,
        observation: None,
        deployment: None,
        app_health: None,
    }
}

#[test]
fn app_health_is_read_and_rendered_apart_from_status() {
    let payload = |health: &str| -> AppStatus {
        serde_json::from_str(&format!(
            r#"{{"app_name":"demo","status":"running","domain":"demo.example"{health}}}"#
        ))
        .expect("status parses")
    };
    // An older API sends no field.
    assert!(payload("").app_health.is_none());

    let status = payload(
        r#","app_health":{"state":"failing","status_code":503,"checked_at":"2026-01-02T03:04:05Z"}"#,
    );
    assert_eq!(status.status, "running");
    assert_eq!(
        app_health_line(status.app_health.as_ref().unwrap()),
        "Health:   failing (HTTP 503, checked 2026-01-02T03:04:05Z)"
    );
    assert_eq!(
        serde_json::to_value(&status).unwrap()["app_health"]["state"],
        "failing",
        "--json carries it"
    );
    // A state this CLI does not know is never echoed.
    let unknown = payload(r#","app_health":{"state":"\u001b[2J"}"#);
    assert_eq!(
        app_health_line(unknown.app_health.as_ref().unwrap()),
        "Health:   unknown (no current sample)"
    );
}
