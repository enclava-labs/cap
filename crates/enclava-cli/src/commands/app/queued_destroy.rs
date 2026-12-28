//! cap#525 (paas#460 decision 4): after a 202-accepted destroy, wait for the
//! queued delete to settle instead of returning right after the queue
//! report, with two exits and one flag. Every read is bounded by the window,
//! so the wait never outlives it.
//!
//! The wait is the deploy settle-replay's shape: one bounded window
//! (`api_client::DEPLOY_SETTLE_RETRY_WINDOW`, 300 s) read on the deploy
//! precedent's own interval, polling the app read. A 404 means the queued
//! delete ran; the queued DELETE settling failed (operation.kind
//! `app_delete` + state `settled_failed`) means it did not, and the app
//! stays. Anything else is "not settled yet". When the
//! window ends with neither exit the queue report stands, exactly as before:
//! a slow teardown must not fail a script that already handles it.
//! `--no-wait` keeps today's behaviour for scripts that poll themselves.

use std::{future::Future, time::Duration};

use tokio::time::Instant;

use enclava_cli::api_client::ApiError;
use enclava_cli::api_types::{AppResponse, HostedOperation};

/// The stored status paas main projects as `settled_failed` (`rejected` and
/// `failed_drift` both land here).
pub(crate) const SETTLED_FAILED: &str = "settled_failed";

/// The `HostedOperation.kind` of a queued delete. Only the DELETE's own
/// failed settlement is a failed destroy (cap#525 decision 4 / D3: the
/// kind guard tom-h ruled over the state-alone letter, reviewer option 2):
/// a re-run deploy settling failed inside the window must not be
/// attributed to the queued delete.
pub(crate) const APP_DELETE_KIND: &str = "app_delete";

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum QueuedDestroyVerdict {
    /// `--no-wait`: the caller handles the queue report itself. No read made.
    Skipped,
    /// The app read answered 404: the queued delete ran.
    Destroyed,
    /// Neither exit inside the window: a slow teardown, still queued.
    StillQueued,
    /// The queued DELETE settling failed (operation.kind `app_delete` +
    /// state `settled_failed`); the app remains.
    SettledFailed(HostedOperation),
}

/// Poll the app read until one of the two exits, or until the window ends.
/// `get_app` is a closure so the unit tests drive the loop with a fake
/// read and no network.
pub(crate) async fn await_queued_destroy<F, Fut>(
    no_wait: bool,
    window: Duration,
    interval: Duration,
    mut get_app: F,
) -> QueuedDestroyVerdict
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<AppResponse, ApiError>>,
{
    if no_wait {
        return QueuedDestroyVerdict::Skipped;
    }
    let deadline = Instant::now() + window;
    loop {
        // Every read is bounded by the window (review round on #527): the
        // client's own request timeout is far longer than the window, so a
        // read begun just before the deadline would otherwise carry the
        // command past it. A read that answers at the deadline is still an
        // answer; one still pending there ends the wait.
        let read = tokio::time::timeout_at(deadline, get_app()).await;
        let read = match read {
            Ok(read) => read,
            Err(_elapsed) => return QueuedDestroyVerdict::StillQueued,
        };
        match read {
            Err(ApiError::Api { status: 404, .. }) => return QueuedDestroyVerdict::Destroyed,
            Ok(app) => {
                if let Some(operation) = app.operation
                    && operation.kind.as_deref() == Some(APP_DELETE_KIND)
                    && operation.state.as_deref() == Some(SETTLED_FAILED)
                {
                    return QueuedDestroyVerdict::SettledFailed(operation);
                }
            }
            // Any other answer (the app still listed under a read error, a
            // transport failure, a transient 5xx) is "not settled yet": keep
            // reading until the window ends, as the deploy settle-replay
            // treats an unsettled response.
            Err(_) => {}
        }
        let now = Instant::now();
        if now >= deadline {
            return QueuedDestroyVerdict::StillQueued;
        }
        tokio::time::sleep((deadline - now).min(interval)).await;
    }
}

/// What `destroy` does with a verdict: `Ok(None)` leaves stdout exactly as
/// the queue report printed it (exit 0); `Ok(Some(line))` adds one line
/// (exit 0); `Err(line)` is printed on stderr and the command exits non-zero.
pub(crate) fn queued_destroy_result(
    verdict: QueuedDestroyVerdict,
    app_name: &str,
    operation_id: &str,
) -> Result<Option<String>, String> {
    match verdict {
        QueuedDestroyVerdict::Skipped | QueuedDestroyVerdict::StillQueued => Ok(None),
        QueuedDestroyVerdict::Destroyed => Ok(Some(format!(
            "App '{app_name}' destroyed (queued operation {operation_id})."
        ))),
        QueuedDestroyVerdict::SettledFailed(operation) => Err(format!(
            "Destroy of '{app_name}' did not complete. {}",
            settled_failure_line(&operation)
        )),
    }
}

/// One line naming why the queued delete failed: the CAP error, the CAP
/// status when the platform sent one, and the deferral cause when set.
pub(crate) fn settled_failure_line(operation: &HostedOperation) -> String {
    // Bounded like the status text (review round on #527): the platform
    // controls both values, but the guard is one call away.
    let mut line = format!(
        "the queued delete failed at CAP: {}",
        operation
            .cap_error
            .as_deref()
            .map(|error| super::operation_render::bounded(Some(error)))
            .unwrap_or("unknown")
    );
    if let Some(status) = operation.cap_status {
        line.push_str(&format!(" (CAP status {status})"));
    }
    if operation.cap_deferral_cause.is_some() {
        line.push_str(&format!(
            "; deferral cause: {}",
            super::operation_render::bounded(operation.cap_deferral_cause.as_deref())
        ));
    }
    line.push('.');
    line
}

/// The remedy for a failed queued delete: the destroy command's own hint
/// table, keyed on the operation's `cap_error`, with the deferral cause as
/// the message because the table's locked-teardown arm keys on it. The
/// unclassified-publication arm is the one cap#525 adds.
pub(crate) fn settled_failure_hint(operation: &HostedOperation, app_name: &str) -> Option<String> {
    super::destroy_failure_hint(
        operation.cap_error.as_deref(),
        operation.cap_deferral_cause.as_deref().unwrap_or(""),
        app_name,
    )
}
