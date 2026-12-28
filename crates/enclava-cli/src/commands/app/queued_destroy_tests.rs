//! cap#525 (paas#460 decision 4): the queued-destroy surface, per behaviour.
//! Every read is a fake; nothing here touches a platform.

use super::*;

const UNCLASSIFIED_PUBLICATION: &str = "workload_publication_unclassified";

/// A status read body as the platform shapes it, with or without the
/// `operation` key (older platforms send none).
fn status_body(operation: Option<serde_json::Value>) -> serde_json::Value {
    let mut body = serde_json::json!({
        "app_name": "demo",
        "status": "deploying",
        "pod_phase": "Running",
        "tee_status": "unclaimed",
        "unlock_status": null,
        "domain": "demo.example.test",
        "last_deployed": null,
        "tee_error": null,
        "failed_step": null,
        "observation": null,
        "deployment": {
            "phase": "applying",
            "condition": "Progressing",
            "reason": "rollout_in_progress",
            "deployment_id": "dep-1",
            "started_at": "2026-12-07T23:00:00Z",
            "attempts": 2
        }
    });
    if let Some(operation) = operation {
        body["operation"] = operation;
    }
    body
}

/// An app read (`GET /apps/{name}`): the required keys plus the operation
/// when the platform sends one.
fn app_read<'a>(
    operation: impl Into<Option<&'a HostedOperation>>,
) -> Result<AppResponse, ApiError> {
    let operation = operation.into();
    let mut body = serde_json::json!({
        "id": "11111111-1111-1111-1111-111111111111",
        "name": "demo",
        "namespace": "org-demo",
        "instance_id": "inst-demo",
        "domain": "demo.example.test",
        "custom_domain": null,
        "status": "deploying",
        "unlock_mode": "auto",
        "created_at": "2026-12-07T22:00:00Z"
    });
    if let Some(operation) = operation {
        body["operation"] = serde_json::to_value(operation).expect("operation serializes");
    }
    serde_json::from_value(body).map_err(Into::into)
}

/// The app read's 404 once the queued delete ran.
fn gone() -> Result<AppResponse, ApiError> {
    Err(ApiError::Api {
        status: 404,
        code: Some("not_found".to_string()),
        message: "app not found".to_string(),
        idempotency_disposition: None,
    })
}

fn delete_operation(
    state: &str,
    cap_status: Option<i64>,
    cap_error: Option<&str>,
    cap_deferral_cause: Option<&str>,
) -> HostedOperation {
    HostedOperation {
        kind: Some(queued_destroy::APP_DELETE_KIND.to_string()),
        state: Some(state.to_string()),
        cap_status,
        cap_error: cap_error.map(str::to_string),
        cap_deferral_cause: cap_deferral_cause.map(str::to_string),
        extra: Default::default(),
    }
}

const WINDOW: Duration = Duration::from_secs(5);
const INTERVAL: Duration = Duration::from_millis(1);

// t1. 202 -> the app read answers 404 inside the window -> destroyed, exit 0.
#[tokio::test]
async fn t1_queued_destroy_is_destroyed_when_the_app_read_answers_404() {
    let reads = std::sync::atomic::AtomicUsize::new(0);
    let verdict = queued_destroy::await_queued_destroy(false, WINDOW, INTERVAL, || {
        let nth = reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        async move {
            if nth == 0 {
                app_read(&delete_operation("in_flight", None, None, None))
            } else {
                gone()
            }
        }
    })
    .await;
    assert_eq!(verdict, queued_destroy::QueuedDestroyVerdict::Destroyed);
    assert_eq!(
        reads.load(std::sync::atomic::Ordering::SeqCst),
        2,
        "polled until the 404"
    );
    let stdout = queued_destroy::queued_destroy_result(verdict, "demo", "op-1")
        .expect("a destroyed app exits 0");
    assert_eq!(
        stdout.as_deref(),
        Some("App 'demo' destroyed (queued operation op-1).")
    );
}

// t2. 202 -> the operation settles as failed -> the cap_error and its cause
// are printed, the hint table answers, the command exits non-zero.
#[tokio::test]
async fn t2_queued_destroy_settled_failed_prints_cap_error_hints_and_fails() {
    // The DEV case: the delete settled as failed behind a locked-teardown
    // deferral. The cause rides as the hint table's message, so the
    // locked-teardown arm (unlock, then destroy --abandon-teardown) answers.
    let operation = delete_operation(
        "settled_failed",
        Some(503),
        Some("app_delete_teardown_locked"),
        Some("app_delete_teardown_locked"),
    );
    let verdict = queued_destroy::await_queued_destroy(false, WINDOW, INTERVAL, || {
        let operation = operation.clone();
        async move { app_read(&operation) }
    })
    .await;
    assert_eq!(
        verdict,
        queued_destroy::QueuedDestroyVerdict::SettledFailed(operation.clone())
    );
    let failure = queued_destroy::queued_destroy_result(verdict.clone(), "demo", "op-1")
        .expect_err("a failed queued delete exits non-zero");
    assert!(failure.contains("app_delete_teardown_locked"), "{failure}");
    let hint = queued_destroy::settled_failure_hint(&operation, "demo").expect("a hint");
    assert!(hint.contains("enclava unlock --app demo"), "{hint}");

    // The new arm: the delete admission refused an unclassified workload
    // publication (cap `DeployError::PublicationUnclassified`).
    let operation = delete_operation(
        "settled_failed",
        Some(503),
        Some(UNCLASSIFIED_PUBLICATION),
        None,
    );
    let failure = queued_destroy::settled_failure_line(&operation);
    assert_eq!(
        failure,
        "the queued delete failed at CAP: workload_publication_unclassified (CAP status 503)."
    );
    let hint = queued_destroy::settled_failure_hint(&operation, "demo")
        .expect("the unclassified-publication arm of destroy_failure_hint");
    assert!(
        hint.contains("workload publication could not be classified")
            && hint.contains("retry destroy")
            && hint.contains("enclava destroy --app demo --abandon-teardown"),
        "{hint}"
    );
    // The failure line is bounded, like the status text (second review round).
    let evil = HostedOperation {
        cap_error: Some("\x1b[31mred\x1b[0m".to_string()),
        cap_deferral_cause: Some("cause with\x1b".to_string()),
        ..operation.clone()
    };
    let line = queued_destroy::settled_failure_line(&evil);
    assert!(
        line.contains("(not renderable)") && !line.contains('\x1b'),
        "{line}"
    );
    let failure = queued_destroy::queued_destroy_result(
        queued_destroy::QueuedDestroyVerdict::SettledFailed(operation.clone()),
        "demo",
        "op-1",
    )
    .expect_err("a failed queued delete exits non-zero");
    assert!(
        failure.starts_with("Destroy of 'demo' did not complete. the queued delete failed at CAP: workload_publication_unclassified"),
        "{failure}"
    );

    // A code with no arm gets no invented remedy.
    let unknown = delete_operation("settled_failed", None, Some("some_future_code"), None);
    assert!(queued_destroy::settled_failure_hint(&unknown, "demo").is_none());
}

// t3. Neither exit inside the window -> the queue report stands, exit 0.
#[tokio::test]
async fn t3_queued_destroy_window_expiry_leaves_the_queue_report_standing() {
    let verdict = queued_destroy::await_queued_destroy(false, Duration::ZERO, INTERVAL, || async {
        app_read(&delete_operation("in_flight", None, None, None))
    })
    .await;
    assert_eq!(verdict, queued_destroy::QueuedDestroyVerdict::StillQueued);
    assert_eq!(
        queued_destroy::queued_destroy_result(verdict, "demo", "op-1").expect("exit 0"),
        None,
        "nothing is added to stdout: the queue report is exactly today's"
    );
    // A read that keeps failing is "not settled yet" too, never an error.
    let verdict = queued_destroy::await_queued_destroy(false, Duration::ZERO, INTERVAL, || async {
        Err(ApiError::NotAuthenticated)
    })
    .await;
    assert_eq!(verdict, queued_destroy::QueuedDestroyVerdict::StillQueued);
}

// t4. The immediate-return flag -> no read at all, the queue report, exit 0.
#[tokio::test]
async fn t4_no_wait_returns_without_reading_the_app() {
    let reads = std::sync::atomic::AtomicUsize::new(0);
    let verdict = queued_destroy::await_queued_destroy(true, WINDOW, INTERVAL, || {
        reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        async { gone() }
    })
    .await;
    assert_eq!(verdict, queued_destroy::QueuedDestroyVerdict::Skipped);
    assert_eq!(
        reads.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "no poll"
    );
    assert_eq!(
        queued_destroy::queued_destroy_result(verdict, "demo", "op-1").expect("exit 0"),
        None
    );
}

// t5. The status text renders the operation when present.
#[test]
fn t5_status_text_renders_the_operation() {
    // The DEV case: a delete queued behind a locked-teardown deferral.
    let queued = delete_operation(
        "in_flight",
        Some(503),
        Some("app_delete_teardown_locked"),
        Some("app_delete_teardown_locked"),
    );
    let lines = operation_render::operation_lines(Some(&queued), "demo");
    assert_eq!(
        lines[0],
        format!("Operation: {} (in_flight)", queued_destroy::APP_DELETE_KIND)
    );
    assert!(
        lines.contains(&"  CAP status: 503".to_string()),
        "{lines:?}"
    );
    assert!(
        lines.contains(&"  CAP error: app_delete_teardown_locked".to_string()),
        "{lines:?}"
    );
    assert!(
        lines.contains(&"  CAP deferral cause: app_delete_teardown_locked".to_string()),
        "{lines:?}"
    );
    assert!(
        lines
            .iter()
            .any(|line| line.contains("Do not re-run the deploy")
                && line.contains("enclava destroy --app demo")),
        "{lines:?}"
    );
    // Only the facts that are set are printed.
    let bare = delete_operation("in_flight", None, None, None);
    assert_eq!(
        operation_render::operation_lines(Some(&bare), "demo").len(),
        2
    );

    // A failed delete: the cap_error and the remedy a second destroy prints.
    let failed = delete_operation(
        "settled_failed",
        Some(503),
        Some(UNCLASSIFIED_PUBLICATION),
        None,
    );
    let lines = operation_render::operation_lines(Some(&failed), "demo");
    assert!(
        lines.contains(&format!(
            "The last operation ({}) failed at CAP status 503: workload_publication_unclassified.",
            queued_destroy::APP_DELETE_KIND
        )),
        "{lines:?}"
    );
    assert!(
        lines
            .iter()
            .any(|line| line.starts_with("Hint: ") && line.contains("retry destroy")),
        "{lines:?}"
    );

    // A live CAP code that carries spaces renders (second review round).
    let spaced = delete_operation(
        "settled_failed",
        None,
        Some("app mutation already in progress"),
        None,
    );
    assert!(
        operation_render::operation_lines(Some(&spaced), "demo")
            .contains(&"  CAP error: app mutation already in progress".to_string()),
    );

    // The object cannot put control characters on the terminal.
    let evil = HostedOperation {
        cap_error: Some("\x1b[31mred\x1b[0m".to_string()),
        ..failed.clone()
    };
    let lines = operation_render::operation_lines(Some(&evil), "demo");
    assert!(lines.iter().all(|line| !line.contains('\x1b')), "{lines:?}");
}

// t6. `status --json` adds the object as-is when present.
#[test]
fn t6_status_json_renders_the_operation_as_is() {
    // Today's platform: the four projected keys, nulls included.
    let today = serde_json::json!({
        "kind": queued_destroy::APP_DELETE_KIND,
        "state": "in_flight",
        "cap_status": null,
        "cap_error": null
    });
    let status: AppStatus = serde_json::from_value(status_body(Some(today.clone())))
        .expect("status with an operation parses");
    let payload = status_json_payload(&status, &StableSshEndpointState::Unknown, None, None)
        .expect("payload");
    assert_eq!(payload["operation"], today, "as-is");

    // With the cause paas#521 adds.
    let later = serde_json::json!({
        "kind": queued_destroy::APP_DELETE_KIND,
        "state": "settled_failed",
        "cap_status": 503,
        "cap_error": UNCLASSIFIED_PUBLICATION,
        "cap_deferral_cause": "app_delete_teardown_locked"
    });
    let status: AppStatus = serde_json::from_value(status_body(Some(later.clone())))
        .expect("status with an operation parses");
    let payload = status_json_payload(&status, &StableSshEndpointState::Unknown, None, None)
        .expect("payload");
    assert_eq!(payload["operation"], later, "as-is");
}

// t7. The status text and --json are byte-identical to main when the object
// is absent.
#[test]
fn t7_status_output_is_byte_identical_to_main_without_the_operation() {
    // `AppStatus`'s field names at cap main 56d55499, read from the file:
    // the payload is the whole status object plus the builder's keys, so
    // this set is exactly main's key set.
    const MAIN_APP_STATUS_FIELDS: [&str; 11] = [
        "app_name",
        "status",
        "pod_phase",
        "tee_status",
        "unlock_status",
        "domain",
        "last_deployed",
        "tee_error",
        "failed_step",
        "observation",
        "deployment",
    ];
    const ADDITIVE_KEYS: [&str; 4] = [
        "stable_ssh_endpoint",
        "tee_acme_retry_after",
        "missing_config_keys",
        "next_actions",
    ];
    let status: AppStatus = serde_json::from_value(status_body(None))
        .expect("a status without the key parses (older platform)");
    assert!(status.operation.is_none());
    let payload = status_json_payload(&status, &StableSshEndpointState::Unknown, None, None)
        .expect("payload");
    let keys: std::collections::BTreeSet<&str> = payload
        .as_object()
        .expect("object")
        .keys()
        .map(String::as_str)
        .collect();
    let expected: std::collections::BTreeSet<&str> = MAIN_APP_STATUS_FIELDS
        .into_iter()
        .chain(ADDITIVE_KEYS)
        .collect();
    assert_eq!(
        keys, expected,
        "`operation` is omitted, nothing else changes"
    );
    // Every status key carries the value main's whole-object serialization
    // gives it (the new field is last and skipped, so the order is main's).
    let whole = serde_json::to_value(&status).expect("status serializes");
    for key in MAIN_APP_STATUS_FIELDS {
        assert_eq!(payload[key], whole[key], "{key}");
    }
    // The text adds nothing.
    assert!(operation_render::operation_lines(None, "demo").is_empty());
}

// t8. An unknown extra key in the object parses, and survives `--json`.
#[test]
fn t8_operation_object_parses_unknown_keys() {
    let wire = serde_json::json!({
        "kind": "app_deploy",
        "state": "in_flight",
        "cap_status": null,
        "cap_error": null,
        "future_key": {"nested": [1, 2]}
    });
    let operation: HostedOperation = serde_json::from_value(wire.clone()).expect("parses");
    assert_eq!(operation.kind.as_deref(), Some("app_deploy"));
    assert_eq!(operation.cap_status, None);
    assert_eq!(
        operation.extra.get("future_key"),
        Some(&serde_json::json!({"nested": [1, 2]}))
    );
    assert_eq!(
        serde_json::to_value(&operation).expect("serializes"),
        wire,
        "as-is through --json"
    );
    // An empty object parses: every field is defaulted.
    let empty: HostedOperation = serde_json::from_value(serde_json::json!({})).expect("parses");
    assert_eq!(empty, HostedOperation::default());
    // Reads without the key keep `operation` None on both read types.
    let app = app_read(None).expect("older platform's app read parses");
    assert!(app.operation.is_none());
    let status: AppStatus = serde_json::from_value(status_body(None)).expect("parses");
    assert!(status.operation.is_none());
}

// t9 (review round on #527). A read that stalls never carries the wait past
// the window: each read is bounded by the deadline, and no read is awaited
// once the budget is spent. Virtual time: the runtime advances the clock to
// the next timer, so a 900 s stall costs nothing here.
#[tokio::test(start_paused = true)]
async fn t9_queued_destroy_wait_is_bounded_by_the_window_even_when_a_read_stalls() {
    // The API client's own request timeout, far longer than the window.
    const CLIENT_TIMEOUT: Duration = Duration::from_secs(900);
    let started = tokio::time::Instant::now();
    let verdict = queued_destroy::await_queued_destroy(false, WINDOW, INTERVAL, || async {
        tokio::time::sleep(CLIENT_TIMEOUT).await;
        gone()
    })
    .await;
    assert_eq!(
        verdict,
        queued_destroy::QueuedDestroyVerdict::StillQueued,
        "a stalled read never becomes a late verdict"
    );
    assert_eq!(started.elapsed(), WINDOW, "the wait ends at the deadline");

    // No budget left: nothing is awaited.
    let started = tokio::time::Instant::now();
    let verdict = queued_destroy::await_queued_destroy(false, Duration::ZERO, INTERVAL, || async {
        tokio::time::sleep(CLIENT_TIMEOUT).await;
        gone()
    })
    .await;
    assert_eq!(verdict, queued_destroy::QueuedDestroyVerdict::StillQueued);
    assert_eq!(started.elapsed(), Duration::ZERO);

    // A read that answers inside the window, then one that stalls: the
    // wait still ends at the deadline, not 900 s later.
    let started = tokio::time::Instant::now();
    let reads = std::sync::atomic::AtomicUsize::new(0);
    let verdict = queued_destroy::await_queued_destroy(false, WINDOW, INTERVAL, || {
        let nth = reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        async move {
            if nth == 0 {
                tokio::time::sleep(WINDOW - INTERVAL).await;
                app_read(&delete_operation("in_flight", None, None, None))
            } else {
                tokio::time::sleep(CLIENT_TIMEOUT).await;
                gone()
            }
        }
    })
    .await;
    assert_eq!(verdict, queued_destroy::QueuedDestroyVerdict::StillQueued);
    assert_eq!(started.elapsed(), WINDOW);
}

/// A failed settlement of an arbitrary kind (the kind guard's negatives:
/// a non-delete kind, and a payload with no kind at all).
fn settled_failed_of_kind(kind: Option<&str>) -> HostedOperation {
    HostedOperation {
        kind: kind.map(str::to_string),
        state: Some(queued_destroy::SETTLED_FAILED.to_string()),
        cap_status: Some(503),
        cap_error: Some(UNCLASSIFIED_PUBLICATION.to_string()),
        cap_deferral_cause: None,
        extra: Default::default(),
    }
}

// t10 (kind guard, tom-h's ruling over the state-alone letter of cap#525
// decision 4 / D3, reviewer option 2). A failed settlement of a NON-delete
// kind is "not settled": the loop keeps reading until the window ends and
// returns StillQueued with no failure line -- a re-run `enclava deploy`
// settling failed inside the window must not be attributed to the queued
// delete.
#[tokio::test(start_paused = true)]
async fn t10_a_non_delete_failed_settlement_stays_still_queued() {
    let reads = std::sync::atomic::AtomicUsize::new(0);
    let verdict = queued_destroy::await_queued_destroy(false, WINDOW, INTERVAL, || {
        reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        async { app_read(&settled_failed_of_kind(Some("app_deploy"))) }
    })
    .await;
    assert_eq!(
        verdict,
        queued_destroy::QueuedDestroyVerdict::StillQueued,
        "a failed deploy settlement is SettledFailed vs StillQueued: it must stay StillQueued"
    );
    assert!(
        reads.load(std::sync::atomic::Ordering::SeqCst) >= 2,
        "the loop kept reading to the window end"
    );
    // No failure line on stderr: Ok(None) is the only verdict that adds
    // nothing to stdout and prints nothing (Err(line) is the stderr path).
    assert_eq!(
        queued_destroy::queued_destroy_result(verdict, "demo", "op-1").expect("exit 0"),
        None
    );
}

// t11. The same with the kind absent (an older platform's payload):
// still "not settled", StillQueued at the window end.
#[tokio::test(start_paused = true)]
async fn t11_an_absent_kind_failed_settlement_stays_still_queued() {
    let reads = std::sync::atomic::AtomicUsize::new(0);
    let verdict = queued_destroy::await_queued_destroy(false, WINDOW, INTERVAL, || {
        reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        async { app_read(&settled_failed_of_kind(None)) }
    })
    .await;
    assert_eq!(
        verdict,
        queued_destroy::QueuedDestroyVerdict::StillQueued,
        "a failed settlement with no kind is SettledFailed vs StillQueued: it must stay StillQueued"
    );
    assert!(
        reads.load(std::sync::atomic::Ordering::SeqCst) >= 2,
        "the loop kept reading to the window end"
    );
    assert_eq!(
        queued_destroy::queued_destroy_result(verdict, "demo", "op-1").expect("exit 0"),
        None
    );
}
