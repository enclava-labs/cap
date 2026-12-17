//! cap#525: the lines `enclava status` adds for the app's last hosted
//! operation, and nothing at all when the platform sends no object.
//!
//! The object is the platform's (`last_hosted_operation_projection` at paas
//! main): a fixed `state` vocabulary, a `kind`, the CAP status and the
//! code-shaped CAP error, plus the deferral cause paas#521 adds. The lines
//! are plain and actionable because the maintainer's DEV case was a user
//! told to re-run a deploy while a delete sat queued behind a locked-teardown
//! deferral, with nothing on the status read to say so.

use enclava_cli::api_types::HostedOperation;

/// A value the status text and the destroy failure line may print as-is:
/// non-empty, short, and shaped like the codes the platform sends (lowercase,
/// digits, underscores, and spaces: live CAP codes carry them, e.g. "app
/// mutation already in progress"). Anything else renders as a fixed
/// placeholder, so the operation object cannot put control characters or
/// terminal escapes on the terminal (`status --json` needs no bound: JSON
/// escapes them, and there the object is rendered as-is).
pub(super) fn bounded(value: Option<&str>) -> &str {
    match value {
        Some(value)
            if !value.is_empty()
                && value.len() <= 64
                && value.bytes().all(|byte| {
                    byte.is_ascii_lowercase()
                        || byte.is_ascii_digit()
                        || byte == b'_'
                        || byte == b' '
                }) =>
        {
            value
        }
        _ => "(not renderable)",
    }
}

/// The status text for the operation: one identifying line, the CAP facts
/// that are set, then what the user can do about it. Empty when the platform
/// reports no operation, which is what keeps the status text byte-identical
/// to before for an older platform.
pub(crate) fn operation_lines(operation: Option<&HostedOperation>, app_name: &str) -> Vec<String> {
    let Some(operation) = operation else {
        return Vec::new();
    };
    let mut lines = vec![format!(
        "Operation: {} ({})",
        bounded(operation.kind.as_deref()),
        bounded(operation.state.as_deref())
    )];
    if let Some(status) = operation.cap_status {
        lines.push(format!("  CAP status: {status}"));
    }
    if operation.cap_error.is_some() {
        lines.push(format!(
            "  CAP error: {}",
            bounded(operation.cap_error.as_deref())
        ));
    }
    if operation.cap_deferral_cause.is_some() {
        lines.push(format!(
            "  CAP deferral cause: {}",
            bounded(operation.cap_deferral_cause.as_deref())
        ));
    }
    lines.extend(action_lines(operation, app_name));
    lines
}

/// What the user can do, by state. A failed delete routes through the
/// destroy command's own hint table, so the remedy printed here is the one
/// a second `enclava destroy` would print.
fn action_lines(operation: &HostedOperation, app_name: &str) -> Vec<String> {
    let kind = bounded(operation.kind.as_deref());
    let is_delete = operation.kind.as_deref() == Some("app_delete");
    match operation.state.as_deref() {
        Some("in_flight") if is_delete => vec![format!(
            "A delete of this app is queued or waiting on the platform and runs once it can. Do not re-run the deploy: this status read reports progress, and `enclava destroy --app {app_name}` waits for its outcome and prints the verdict."
        )],
        Some("in_flight") => vec![format!(
            "The last operation ({kind}) is still settling; this status read reports its progress."
        )],
        Some("settled_failed") => {
            let at = operation
                .cap_status
                .map(|status| format!(" at CAP status {status}"))
                .unwrap_or_default();
            let mut lines = vec![format!(
                "The last operation ({kind}) failed{at}: {}.",
                bounded(operation.cap_error.as_deref())
            )];
            if is_delete
                && let Some(hint) = super::destroy_failure_hint(
                    operation.cap_error.as_deref(),
                    operation.cap_deferral_cause.as_deref().unwrap_or(""),
                    app_name,
                )
            {
                lines.push(format!("Hint: {hint}"));
            }
            lines
        }
        Some("settled_succeeded") => vec![format!(
            "The last operation ({kind}) settled successfully."
        )],
        _ => vec![
            "This operation state is not one this CLI knows; the dashboard or the operator can read it."
                .to_string(),
        ],
    }
}
