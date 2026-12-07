//! Durable identity of an object whose post-create compensating DELETE did
//! not resolve (cap#254).
//!
//! The apply path observes the exact UID on the create POST response. When
//! the UID-pinned DELETE times out, fails its attempts, or cannot be
//! confirmed, that UID must be durable before the apply path returns — a log
//! line does not survive a crash, and failed-apply cleanup correctly refuses
//! to delete an unmarked object by name. The control plane installs a
//! [`UnresolvedCompensationSink`] on the engine; `compensate_created_object`
//! writes the row through it before each unresolved return. A sink write
//! that fails or times out is not treated as recorded: the UID-pinned DELETE
//! is still attempted while the UID is in hand, and the apply stays failed.

use std::future::Future;
use std::pin::Pin;

/// One server-observed create whose compensating delete did not resolve.
/// The UID is the POST response UID, never a name lookup.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnresolvedCompensationRecord {
    pub kind: String,
    pub namespace: Option<String>,
    pub name: String,
    pub uid: String,
    /// The SERVED generation: the POST response's own mutation-generation
    /// annotation. An admission rewrite can raise it above the requested
    /// generation.
    pub mutation_generation: i64,
    /// The REQUESTED generation: the lease generation this failed apply
    /// acquired. Served > requested marks an admission-raised stamp; for
    /// that row the reconciler refuses to delete on generation alone (D7).
    pub requested_generation: i64,
    /// The POST response's resourceVersion: the proof that a live object at
    /// the served generation is still the unchanged failed create. `None`
    /// when the response carried none - treated as unprovable.
    pub created_resource_version: Option<String>,
}

/// Control-plane hook that makes an unresolved compensation durable.
///
/// Implemented in the API crate against Postgres; the engine has no
/// database. Idempotent on UID: a retried apply that re-observes the same
/// UID persists the same row.
pub trait UnresolvedCompensationSink: Send + Sync {
    fn persist<'a>(
        &'a self,
        record: &'a UnresolvedCompensationRecord,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>>;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::apply::engine::ApplyEngine;
    use crate::apply::generation::MUTATION_GENERATION_ANNOTATION;
    use crate::apply::generation::RESOURCE_CREATED_BY_ANNOTATION;
    use crate::apply::generation::{
        MutationGeneration, NAMESPACE_CREATED_BY_ANNOTATION, apply_resource,
    };
    use crate::apply::namespace::apply_namespace;
    use axum::http::{Method, Request, Response, StatusCode};
    use http_body_util::BodyExt;
    use k8s_openapi::api::core::v1::{ConfigMap, Namespace};
    use kube::Client;
    use kube::api::Api;
    use serde_json::{Value, json};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;
    use tower::service_fn;

    /// Memory sink for the persist-oracle tests. `fail_first` makes only the
    /// FIRST persist call fail (T2: a retried write must not silently become
    /// recorded); `fail_all` fails every write; `hang` stalls past the budget.
    struct MemorySink {
        records: Mutex<Vec<UnresolvedCompensationRecord>>,
        events: Arc<Mutex<Vec<&'static str>>>,
        fail_first: bool,
        fail_all: bool,
        hang: bool,
        calls: AtomicUsize,
    }

    impl MemorySink {
        fn new(
            events: Arc<Mutex<Vec<&'static str>>>,
            fail_first: bool,
            fail_all: bool,
            hang: bool,
        ) -> Arc<Self> {
            Arc::new(Self {
                records: Mutex::new(Vec::new()),
                events,
                fail_first,
                fail_all,
                hang,
                calls: AtomicUsize::new(0),
            })
        }
    }

    impl UnresolvedCompensationSink for MemorySink {
        fn persist<'a>(
            &'a self,
            record: &'a UnresolvedCompensationRecord,
        ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
            Box::pin(async move {
                self.events.lock().expect("events").push("persist");
                let call = self.calls.fetch_add(1, Ordering::SeqCst);
                if self.hang {
                    tokio::time::sleep(Duration::from_secs(30)).await;
                }
                if self.fail_all || (self.fail_first && call == 0) {
                    return Err("db down".to_string());
                }
                self.records.lock().expect("records").push(record.clone());
                Ok(())
            })
        }
    }

    fn stripped_create_response(mut body: Value, uid: &str) -> Value {
        body["metadata"]["uid"] = json!(uid);
        body["metadata"]["resourceVersion"] = json!("1");
        if let Some(annotations) = body
            .pointer_mut("/metadata/annotations")
            .and_then(Value::as_object_mut)
        {
            annotations.remove(RESOURCE_CREATED_BY_ANNOTATION);
            annotations.remove(NAMESPACE_CREATED_BY_ANNOTATION);
        }
        body
    }

    fn status(code: StatusCode) -> Response<kube::client::Body> {
        let reason = if code == StatusCode::NOT_FOUND {
            "NotFound"
        } else {
            "Failure"
        };
        json_response(
            code,
            &json!({
                "apiVersion": "v1",
                "kind": "Status",
                "status": "Failure",
                "reason": reason,
                "message": reason,
                "code": code.as_u16()
            }),
        )
    }

    fn json_response(code: StatusCode, value: &Value) -> Response<kube::client::Body> {
        Response::builder()
            .status(code)
            .body(kube::client::Body::from(serde_json::to_vec(value).unwrap()))
            .unwrap()
    }

    /// Mock Kubernetes for the T1/T2 shapes: GET is 404, POST echoes the
    /// desired object with the POST UID and stripped creation evidence, and
    /// DELETE records its payload and either 404s immediately or stalls past
    /// the compensation budget.
    fn client(
        events: Arc<Mutex<Vec<&'static str>>>,
        uid: &'static str,
        hang_delete: bool,
    ) -> Client {
        Client::new(
            service_fn(move |request: Request<kube::client::Body>| {
                let events = Arc::clone(&events);
                async move {
                    let method = request.method().clone();
                    let path = request.uri().path().to_string();
                    let body = request.into_body().collect().await.unwrap().to_bytes();
                    if method == Method::GET {
                        return Ok::<_, std::io::Error>(status(StatusCode::NOT_FOUND));
                    }
                    if method == Method::POST {
                        let payload: Value = serde_json::from_slice(&body).unwrap();
                        let response = stripped_create_response(payload, uid);
                        return Ok(json_response(StatusCode::CREATED, &response));
                    }
                    if method == Method::DELETE {
                        events.lock().expect("events").push("delete");
                        let payload = String::from_utf8_lossy(&body);
                        assert!(
                            payload.contains(uid)
                                && payload.contains("preconditions")
                                && payload.contains("Orphan"),
                            "delete was not pinned to the POST UID with orphan propagation: {payload}"
                        );
                        if hang_delete {
                            tokio::time::sleep(Duration::from_secs(30)).await;
                        }
                        return Ok(status(StatusCode::NOT_FOUND));
                    }
                    Err(std::io::Error::other(format!("unexpected {method} {path}")))
                }
            }),
            "default",
        )
    }

    fn desired_configmap() -> ConfigMap {
        serde_json::from_value(json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {"name": "pull-secret", "namespace": "tenant-ns"}
        }))
        .unwrap()
    }

    async fn expect_stripped_configmap_failure(engine: &ApplyEngine) {
        let api: Api<ConfigMap> = Api::namespaced(engine.client().clone(), "tenant-ns");
        let error = apply_resource(
            engine,
            &api,
            &desired_configmap(),
            MutationGeneration::new(7).unwrap(),
            false,
            false,
        )
        .await
        .expect_err("stripped creation evidence must fail the apply");
        assert!(
            matches!(
                error,
                crate::apply::engine::ApplyError::ProviderGenerationNotApplied { expected: 7, .. }
            ),
            "{error:?}"
        );
    }

    /// T1: a DELETE that stalls past the budget leaves the POST UID durable
    /// before the apply path returns. Oracle (sabotage: comment the persist
    /// call in the Timeout arm of `compensate_created_object`): the record is
    /// never written and this fails.
    #[tokio::test]
    async fn timed_out_delete_persists_the_post_uid() {
        let events = Arc::new(Mutex::new(Vec::new()));
        let sink = MemorySink::new(Arc::clone(&events), false, false, false);
        let engine = ApplyEngine::new(
            client(Arc::clone(&events), "post-uid-254", true),
            Default::default(),
        )
        .with_compensation_sink(sink.clone())
        .with_test_compensation_budget(Duration::from_millis(250));
        expect_stripped_configmap_failure(&engine).await;
        let records = sink.records.lock().expect("records").clone();
        assert_eq!(records.len(), 1, "the unresolved UID must be durable");
        assert_eq!(records[0].uid, "post-uid-254");
        assert_eq!(records[0].kind, "ConfigMap");
        assert_eq!(records[0].name, "pull-secret");
        assert_eq!(records[0].namespace.as_deref(), Some("tenant-ns"));
        assert_eq!(records[0].mutation_generation, 7);
        assert!(
            events.lock().expect("events").contains(&"delete"),
            "the UID-pinned delete must have been attempted: {:?}",
            events.lock().expect("events")
        );
    }

    /// T1's namespace arm: the namespace verify failure persists the POST
    /// UID with a NULL namespace (cluster-scoped).
    #[tokio::test]
    async fn namespace_create_persists_the_post_uid_on_unresolved_compensation() {
        let events = Arc::new(Mutex::new(Vec::new()));
        let sink = MemorySink::new(Arc::clone(&events), false, false, false);
        let engine = ApplyEngine::new(
            client(Arc::clone(&events), "post-uid-254", true),
            Default::default(),
        )
        .with_compensation_sink(sink.clone())
        .with_test_compensation_budget(Duration::from_millis(250));
        let namespace: Namespace = serde_json::from_value(json!({
            "apiVersion": "v1",
            "kind": "Namespace",
            "metadata": {"name": "tenant-ns"}
        }))
        .unwrap();
        let error = apply_namespace(&engine, &namespace, MutationGeneration::new(7).unwrap())
            .await
            .expect_err("stripped namespace stamp must fail closed");
        assert!(
            matches!(
                error,
                crate::apply::engine::ApplyError::NamespaceNotReady(_)
            ),
            "{error:?}"
        );
        let records = sink.records.lock().expect("records").clone();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].kind, "Namespace");
        assert_eq!(records[0].name, "tenant-ns");
        assert_eq!(records[0].namespace, None);
        assert_eq!(records[0].uid, "post-uid-254");
        assert_eq!(records[0].mutation_generation, 7);
    }

    /// T2: a persist write that fails is NOT treated as recorded — the
    /// UID-pinned DELETE still runs and the outcome falls back to today's
    /// log-and-return. `fail_first` fails only the first call: oracle
    /// (sabotage: retry the persist inside the budget until it succeeds) —
    /// the retry succeeds and this fails on the extra recorded row.
    #[tokio::test]
    async fn failed_persist_is_not_recorded_and_the_delete_still_runs() {
        let events = Arc::new(Mutex::new(Vec::new()));
        let sink = MemorySink::new(Arc::clone(&events), true, false, false);
        let engine = ApplyEngine::new(
            client(Arc::clone(&events), "post-uid-254", true),
            Default::default(),
        )
        .with_compensation_sink(sink.clone())
        .with_test_compensation_budget(Duration::from_secs(2));
        expect_stripped_configmap_failure(&engine).await;
        let records = sink.records.lock().expect("records").clone();
        assert!(
            records.is_empty(),
            "a failed write must not be treated as recorded: {records:?}"
        );
        let events = events.lock().expect("events").clone();
        assert!(events.contains(&"persist"), "the persist was attempted");
        assert!(
            events.contains(&"delete"),
            "the UID-pinned delete still ran: {events:?}"
        );
    }

    /// Devin (root 4817714213, custom resources): an object applied through
    /// `Api<DynamicObject>` records its SERVED kind, not "DynamicObject" —
    /// the reconciler's kind map can resolve it.
    #[tokio::test]
    async fn dynamic_resource_records_its_served_kind() {
        use kube::api::{ApiResource, DynamicObject, GroupVersionKind};
        let events = Arc::new(Mutex::new(Vec::new()));
        let sink = MemorySink::new(Arc::clone(&events), false, false, false);
        let engine = ApplyEngine::new(
            client(Arc::clone(&events), "post-uid-cnp", true),
            Default::default(),
        )
        .with_compensation_sink(sink.clone())
        .with_test_compensation_budget(Duration::from_millis(250));
        let resource = ApiResource::from_gvk(&GroupVersionKind::gvk(
            "cilium.io",
            "v2",
            "CiliumNetworkPolicy",
        ));
        let api: Api<DynamicObject> =
            Api::namespaced_with(engine.client().clone(), "tenant-ns", &resource);
        let created: DynamicObject = serde_json::from_value(json!({
            "apiVersion": "cilium.io/v2",
            "kind": "CiliumNetworkPolicy",
            "metadata": {
                "name": "ingress",
                "namespace": "tenant-ns",
                "uid": "post-uid-cnp",
                "resourceVersion": "1"
            }
        }))
        .unwrap();
        crate::apply::generation::compensate_created_object(
            &engine,
            &api,
            "ingress",
            &created,
            MutationGeneration::new(7).unwrap(),
        )
        .await;
        let records = sink.records.lock().expect("records").clone();
        assert_eq!(records.len(), 1);
        assert_eq!(
            records[0].kind, "CiliumNetworkPolicy",
            "the served kind, not the Rust type name"
        );
        assert_eq!(records[0].name, "ingress");
        assert_eq!(records[0].namespace.as_deref(), Some("tenant-ns"));
    }

    /// Devin (root 4817714314, no time to save the UID): the durability
    /// write gets its OWN window, so it still lands when the Kubernetes
    /// budget is already spent — exactly when it runs. Oracle (sabotage:
    /// clamp the persist by the spent deadline again): the write gets no
    /// time, the record is lost, and this fails.
    #[tokio::test]
    async fn persist_lands_after_the_budget_is_spent() {
        let events = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::new(SlowSink::default());
        let engine = ApplyEngine::new(
            client(Arc::clone(&events), "post-uid-late", true),
            Default::default(),
        )
        .with_compensation_sink(sink.clone())
        .with_test_compensation_budget(Duration::from_millis(250));
        expect_stripped_configmap_failure(&engine).await;
        assert_eq!(
            sink.records.lock().expect("records").len(),
            1,
            "the persist window must not be the already-spent delete budget"
        );
    }

    /// A sink that takes real (but bounded) time to write.
    #[derive(Default)]
    struct SlowSink {
        records: Mutex<Vec<UnresolvedCompensationRecord>>,
    }

    impl UnresolvedCompensationSink for SlowSink {
        fn persist<'a>(
            &'a self,
            record: &'a UnresolvedCompensationRecord,
        ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
            Box::pin(async move {
                // The delete already spent the whole 250ms budget; under the
                // old deadline-clamped window this write got zero time.
                tokio::time::sleep(Duration::from_millis(100)).await;
                self.records.lock().expect("records").push(record.clone());
                Ok(())
            })
        }
    }

    /// Devin (root 4817714397, unconfirmed deletes): an ACCEPTED delete
    /// whose confirming read fails on transport leaves the outcome
    /// undecidable — the object may still be live, so the record is
    /// persisted.
    #[tokio::test]
    async fn unconfirmed_delete_after_a_transport_failure_persists() {
        let deletes = Arc::new(Mutex::new(Vec::new()));
        let sink = MemorySink::new(Arc::new(Mutex::new(Vec::new())), false, false, false);
        let engine = ApplyEngine::new(
            accepted_then_transport_failure_client(Arc::clone(&deletes)),
            Default::default(),
        )
        .with_compensation_sink(sink.clone())
        .with_test_compensation_budget(Duration::from_secs(5));
        expect_stripped_configmap_failure(&engine).await;
        assert_eq!(deletes.lock().expect("deletes").len(), 1);
        assert_eq!(
            sink.records.lock().expect("records").len(),
            1,
            "an unconfirmed accepted delete must leave the durable UID"
        );
    }

    /// Mock: the DELETE is accepted, every confirming GET fails on
    /// transport.
    fn accepted_then_transport_failure_client(deletes: Arc<Mutex<Vec<String>>>) -> Client {
        let posted = Arc::new(Mutex::new(false));
        Client::new(
            tower::service_fn(move |request: Request<kube::client::Body>| {
                let deletes = Arc::clone(&deletes);
                let posted = Arc::clone(&posted);
                async move {
                    let method = request.method().clone();
                    let body = request.into_body().collect().await.unwrap().to_bytes();
                    if method == Method::GET {
                        if !*posted.lock().expect("posted") {
                            return Ok::<_, std::io::Error>(status(StatusCode::NOT_FOUND));
                        }
                        return Err(std::io::Error::other("confirming read failed"));
                    }
                    if method == Method::POST {
                        *posted.lock().expect("posted") = true;
                        let payload: Value = serde_json::from_slice(&body).unwrap();
                        let response = stripped_create_response(payload, "post-uid-254");
                        return Ok(json_response(StatusCode::CREATED, &response));
                    }
                    if method == Method::DELETE {
                        let payload = String::from_utf8_lossy(&body).to_string();
                        deletes.lock().expect("deletes").push(payload);
                        return Ok(status(StatusCode::OK));
                    }
                    Err(std::io::Error::other(format!("unexpected {method}")))
                }
            }),
            "default",
        )
    }

    /// Devin (root 4817714470, admission rewrites): when admission RAISES
    /// the generation annotation on the create response, the record carries
    /// the RESPONSE's generation, so the reconciler will not mistake the
    /// unchanged object for a later adoption.
    #[tokio::test]
    async fn admission_raised_generation_records_the_response_generation() {
        let events = Arc::new(Mutex::new(Vec::new()));
        let sink = MemorySink::new(Arc::clone(&events), false, false, false);
        let engine = ApplyEngine::new(
            raised_generation_client(Arc::clone(&events), "post-uid-raised"),
            Default::default(),
        )
        .with_compensation_sink(sink.clone())
        .with_test_compensation_budget(Duration::from_millis(250));
        expect_stripped_configmap_failure(&engine).await;
        let records = sink.records.lock().expect("records").clone();
        assert_eq!(records.len(), 1);
        assert_eq!(
            records[0].mutation_generation, 99,
            "the response's own annotation, not the requested generation 7"
        );
        assert_eq!(records[0].requested_generation, 7);
        assert_eq!(
            records[0].created_resource_version.as_deref(),
            Some("1"),
            "the POST response's resourceVersion rides along for the D7 proof"
        );
    }

    /// Mock: the POST response carries a mutation-generation annotation
    /// raised to 99 by admission (requested 7), and the DELETE stalls past
    /// the budget.
    fn raised_generation_client(
        events: Arc<Mutex<Vec<&'static str>>>,
        uid: &'static str,
    ) -> Client {
        Client::new(
            tower::service_fn(move |request: Request<kube::client::Body>| {
                let events = Arc::clone(&events);
                async move {
                    let method = request.method().clone();
                    let body = request.into_body().collect().await.unwrap().to_bytes();
                    if method == Method::GET {
                        return Ok::<_, std::io::Error>(status(StatusCode::NOT_FOUND));
                    }
                    if method == Method::POST {
                        let mut payload: Value = serde_json::from_slice(&body).unwrap();
                        payload["metadata"]["uid"] = json!(uid);
                        payload["metadata"]["resourceVersion"] = json!("1");
                        if let Some(annotations) = payload
                            .pointer_mut("/metadata/annotations")
                            .and_then(Value::as_object_mut)
                        {
                            annotations.remove(RESOURCE_CREATED_BY_ANNOTATION);
                            annotations.remove(NAMESPACE_CREATED_BY_ANNOTATION);
                            annotations
                                .insert(MUTATION_GENERATION_ANNOTATION.to_string(), json!("99"));
                        }
                        return Ok(json_response(StatusCode::CREATED, &payload));
                    }
                    if method == Method::DELETE {
                        events.lock().expect("events").push("delete");
                        tokio::time::sleep(Duration::from_secs(30)).await;
                        return Ok(status(StatusCode::NOT_FOUND));
                    }
                    Err(std::io::Error::other(format!("unexpected {method}")))
                }
            }),
            "default",
        )
    }

    /// T2's bounded-write leg: a stalled sink write is bounded by the
    /// compensation deadline and is not treated as recorded.
    #[tokio::test]
    async fn stalled_persist_is_bounded_by_the_compensation_deadline() {
        let events = Arc::new(Mutex::new(Vec::new()));
        let sink = MemorySink::new(Arc::clone(&events), false, false, true);
        let engine = ApplyEngine::new(
            client(Arc::clone(&events), "post-uid-254", true),
            Default::default(),
        )
        .with_compensation_sink(sink.clone())
        .with_test_compensation_budget(Duration::from_millis(300));
        let started = std::time::Instant::now();
        expect_stripped_configmap_failure(&engine).await;
        let elapsed = started.elapsed();
        assert!(
            elapsed < Duration::from_secs(2),
            "stalled persist held the fence for {elapsed:?}"
        );
        assert!(
            sink.records.lock().expect("records").is_empty(),
            "a timed-out persist must not be treated as recorded"
        );
        assert!(
            events.lock().expect("events").contains(&"persist"),
            "persist must be attempted"
        );
    }

    /// How the live object reads AFTER a 409 on the compensating delete.
    #[derive(Clone, Copy)]
    enum LiveAfterConflict {
        SameUid,
        LaterGeneration,
        DifferentUid,
    }

    /// Mock Kubernetes for the T6 shapes: the POST is echoed stripped, the
    /// FIRST DELETE always 409s, and the live GET afterwards shows the
    /// configured view. A delete issued after a refusal re-read still 409s
    /// (it must never be issued).
    fn conflict_client(deletes: Arc<Mutex<Vec<String>>>, live: LiveAfterConflict) -> Client {
        let posted = Arc::new(Mutex::new(false));
        Client::new(
            service_fn(move |request: Request<kube::client::Body>| {
                let deletes = Arc::clone(&deletes);
                let posted = Arc::clone(&posted);
                async move {
                    let method = request.method().clone();
                    let body = request.into_body().collect().await.unwrap().to_bytes();
                    if method == Method::GET {
                        if !*posted.lock().expect("posted") {
                            return Ok::<_, std::io::Error>(status(StatusCode::NOT_FOUND));
                        }
                        let (uid, generation) = match live {
                            LiveAfterConflict::SameUid => ("post-uid-254", None),
                            LiveAfterConflict::LaterGeneration => ("post-uid-254", Some(99_i64)),
                            LiveAfterConflict::DifferentUid => ("replacement-uid", None),
                        };
                        let mut annotations = serde_json::Map::new();
                        if let Some(generation) = generation {
                            annotations.insert(
                                MUTATION_GENERATION_ANNOTATION.to_string(),
                                json!(generation.to_string()),
                            );
                        }
                        let object = json!({
                            "apiVersion": "v1",
                            "kind": "ConfigMap",
                            "metadata": {
                                "name": "pull-secret",
                                "namespace": "tenant-ns",
                                "uid": uid,
                                "resourceVersion": "2",
                                "annotations": annotations,
                            }
                        });
                        return Ok(json_response(StatusCode::OK, &object));
                    }
                    if method == Method::POST {
                        *posted.lock().expect("posted") = true;
                        let payload: Value = serde_json::from_slice(&body).unwrap();
                        let response = stripped_create_response(payload, "post-uid-254");
                        return Ok(json_response(StatusCode::CREATED, &response));
                    }
                    if method == Method::DELETE {
                        let payload = String::from_utf8_lossy(&body).to_string();
                        deletes.lock().expect("deletes").push(payload);
                        return Ok(status(StatusCode::CONFLICT));
                    }
                    Err(std::io::Error::other(format!("unexpected {method}")))
                }
            }),
            "default",
        )
    }

    fn assert_uid_pinned_orphan(payload: &str, uid: &str) {
        let options: Value = serde_json::from_str(payload).expect("delete body");
        assert_eq!(options["propagationPolicy"], "Orphan", "{payload}");
        assert_eq!(options["preconditions"]["uid"], uid, "{payload}");
        assert!(
            options["preconditions"]["resourceVersion"].is_null(),
            "the synchronous compensating delete stays UID-pinned: {payload}"
        );
    }

    /// T6: a 409 re-reads the live object and re-checks the generation
    /// BEFORE any retry. A same-UID, same-generation object is retried with
    /// the pin kept (never name-only). Oracle (sabotage: remove the
    /// generation re-check in the 409 arm): the refused cases below issue a
    /// second delete and those tests fail.
    #[tokio::test]
    async fn conflict_rereads_and_retries_the_same_uid() {
        let deletes = Arc::new(Mutex::new(Vec::new()));
        let engine = ApplyEngine::new(
            conflict_client(Arc::clone(&deletes), LiveAfterConflict::SameUid),
            Default::default(),
        )
        .with_test_compensation_budget(Duration::from_secs(5));
        expect_stripped_configmap_failure(&engine).await;
        let deletes = deletes.lock().expect("deletes").clone();
        assert!(
            deletes.len() >= 2,
            "a 409 on a still-owned object must be retried: {deletes:?}"
        );
        for payload in &deletes {
            assert_uid_pinned_orphan(payload, "post-uid-254");
        }
    }

    /// T6 refusal: a 409 whose re-read shows a NEWER generation annotation —
    /// a later apply adopted the UID. Exactly one delete, no retry.
    #[tokio::test]
    async fn conflict_refuses_a_later_generation_without_another_delete() {
        let deletes = Arc::new(Mutex::new(Vec::new()));
        let engine = ApplyEngine::new(
            conflict_client(Arc::clone(&deletes), LiveAfterConflict::LaterGeneration),
            Default::default(),
        )
        .with_test_compensation_budget(Duration::from_secs(5));
        expect_stripped_configmap_failure(&engine).await;
        let deletes = deletes.lock().expect("deletes").clone();
        assert_eq!(
            deletes.len(),
            1,
            "a newer generation must not be deleted again: {deletes:?}"
        );
        assert_uid_pinned_orphan(&deletes[0], "post-uid-254");
    }

    /// T6 refusal: a 409 whose re-read shows a REPLACEMENT UID. Exactly one
    /// delete, pinned to the POST UID — never a name-only delete.
    #[tokio::test]
    async fn conflict_refuses_a_replacement_uid_without_another_delete() {
        let deletes = Arc::new(Mutex::new(Vec::new()));
        let engine = ApplyEngine::new(
            conflict_client(Arc::clone(&deletes), LiveAfterConflict::DifferentUid),
            Default::default(),
        )
        .with_test_compensation_budget(Duration::from_secs(5));
        expect_stripped_configmap_failure(&engine).await;
        let deletes = deletes.lock().expect("deletes").clone();
        assert_eq!(
            deletes.len(),
            1,
            "a different UID must not be deleted by name: {deletes:?}"
        );
        assert_uid_pinned_orphan(&deletes[0], "post-uid-254");
    }
}
