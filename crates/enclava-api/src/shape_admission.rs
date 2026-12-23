//! Live admission of the small workload shape (enclava-labs/cap#545).
//!
//! A deployment whose memory limit puts it on the small shape renders with
//! the dedicated RuntimeClass `kata-qemu-snp-small`
//! ([`SMALL_RUNTIME_CLASS`]). That class is installed per cluster and is
//! added by operations at any time, so the cluster is the only truth: the
//! admission lists the cluster's RuntimeClasses (one GET) and refuses the
//! small shape when the class is absent. No settings row, no environment
//! key and no startup-only declaration is consulted — each would drift.
//!
//! Two properties the tests pin:
//!
//! - the standard shape performs no call at all;
//! - a failed read (API-server error, timeout) refuses the small shape too:
//!   the pod would be refused by the cluster fifteen minutes later, so
//!   failing open only moves the refusal after the spend.
//!
//! The refusal reuses the existing validation carrier (public code
//! `deployment_validation_error`, the same reuse cap#447's review thread
//! made) with the additive sibling field `reason`; no error code is added.
//! The CLI matches on that field's value, never on message text.

use axum::{Json, http::StatusCode};
use k8s_openapi::api::node::v1::RuntimeClass;
use kube::api::{Api, ListParams};
use kube::core::ResourceExt;

use enclava_engine::manifest::shape::{
    SMALL_RUNTIME_CLASS, STANDARD_APP_MEMORY_REQUEST, WorkloadShape, shape_for_memory_limit,
};

/// `reason` when the cluster lists no [`SMALL_RUNTIME_CLASS`].
pub(crate) const SMALL_RUNTIME_CLASS_UNAVAILABLE: &str = "small_runtime_class_unavailable";
/// `reason` when the cluster's class carries another pod overhead.
pub(crate) const SMALL_RUNTIME_CLASS_OVERHEAD_MISMATCH: &str =
    "small_runtime_class_overhead_mismatch";
/// `reason` when the RuntimeClass list could not be read.
pub(crate) const RUNTIME_CLASS_UNREADABLE: &str = "runtime_class_unreadable";

/// The existing validation code the refusal travels under.
pub(crate) const VALIDATION_CODE: &str = "deployment_validation_error";

/// Whether a memory limit puts its workload on the small shape.
///
/// Equivalent to `resolved_runtime_class(app) == SMALL_RUNTIME_CLASS` for
/// every app whose limit is this value: the renderer resolves the small
/// class for the small shape and the deployment default otherwise, and the
/// small class is never a valid deployment default (pinned below). Judging
/// the shape rather than the resolved class keeps the standard shape free
/// of any call even on a misconfigured installation.
pub(crate) fn is_small_shape(memory_limit: &str) -> bool {
    shape_for_memory_limit(memory_limit) == WorkloadShape::Small
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ShapeAdmission {
    /// The standard shape (no call made), or the small shape on a cluster
    /// that lists the class.
    Admitted,
    /// The small shape on a cluster whose list does not name the class.
    SmallRuntimeClassUnavailable,
    /// The small shape on a cluster whose class carries another pod overhead
    /// than the one this build counts in the tenant quota. Kubernetes charges
    /// the class's overhead, so the pod would not fit the quota CAP renders.
    SmallRuntimeClassOverheadMismatch,
    /// The small shape and the list call failed. `status` is the API
    /// server's HTTP status when it answered one (a timeout or transport
    /// failure carries none).
    RuntimeClassUnreadable { status: Option<u16> },
}

/// Admit the shape of a deployment with this memory limit against the
/// cluster behind `kube`. See the module doc for the two pinned properties.
pub(crate) async fn admit_shape(kube: &kube::Client, memory_limit: &str) -> ShapeAdmission {
    if !is_small_shape(memory_limit) {
        return ShapeAdmission::Admitted;
    }
    admit_small_runtime_class(kube).await
}

/// Whether the cluster behind `kube` lists the small RuntimeClass with the
/// overhead this build counts, whatever the memory limit: a deployment on
/// the tuned recipe binds that class at any size. Always one list call.
pub(crate) async fn admit_small_runtime_class(kube: &kube::Client) -> ShapeAdmission {
    let listed = Api::<RuntimeClass>::all(kube.clone())
        .list(&ListParams::default())
        .await;
    match listed {
        Ok(classes) => match classes
            .items
            .iter()
            .find(|class| class.name_any() == SMALL_RUNTIME_CLASS)
        {
            Some(class) if small_class_overhead_matches(class) => ShapeAdmission::Admitted,
            Some(_) => ShapeAdmission::SmallRuntimeClassOverheadMismatch,
            None => ShapeAdmission::SmallRuntimeClassUnavailable,
        },
        Err(error) => ShapeAdmission::RuntimeClassUnreadable {
            status: api_server_status(&error),
        },
    }
}

/// Whether the class's fixed pod overhead is exactly what the small shape
/// counts in the tenant quota (`shape::rc_overhead`).
fn small_class_overhead_matches(class: &RuntimeClass) -> bool {
    let (cpu, memory) = enclava_engine::manifest::shape::rc_overhead(WorkloadShape::Small);
    let fixed = class.overhead.as_ref().and_then(|o| o.pod_fixed.as_ref());
    let quantity = |key: &str| fixed.and_then(|f| f.get(key)).map(|q| q.0.as_str());
    // Compare values, not spellings: "0.5" is 500m and "738197504" is 704Mi.
    let cpu_matches = quantity("cpu").is_some_and(|found| {
        let millis = enclava_engine::manifest::shape::cpu_quantity_millis;
        millis(found).is_some() && millis(found) == millis(cpu)
    });
    let memory_matches = quantity("memory")
        .is_some_and(|found| crate::entitlements::binary_quantities_equal(found, memory));
    cpu_matches && memory_matches
}

fn api_server_status(error: &kube::Error) -> Option<u16> {
    match error {
        kube::Error::Api(status) if status.code > 0 => Some(status.code),
        _ => None,
    }
}

/// The refusal as the existing validation shape (`error` code + `detail`)
/// with the additive sibling `reason`, answered 422.
pub(crate) fn refusal_response(
    admission: ShapeAdmission,
) -> Option<(StatusCode, Json<serde_json::Value>)> {
    let (reason, detail) = match admission {
        ShapeAdmission::Admitted => return None,
        ShapeAdmission::SmallRuntimeClassUnavailable => (
            SMALL_RUNTIME_CLASS_UNAVAILABLE,
            format!(
                "memory limits below {STANDARD_APP_MEMORY_REQUEST} render with the RuntimeClass \
                 {SMALL_RUNTIME_CLASS}, which this cluster does not list"
            ),
        ),
        ShapeAdmission::SmallRuntimeClassOverheadMismatch => (
            SMALL_RUNTIME_CLASS_OVERHEAD_MISMATCH,
            format!(
                "memory limits below {STANDARD_APP_MEMORY_REQUEST} render with the RuntimeClass \
                 {SMALL_RUNTIME_CLASS}, whose pod overhead on this cluster differs from the \
                 small shape's ({} memory, {} cpu)",
                enclava_engine::manifest::shape::rc_overhead(WorkloadShape::Small).1,
                enclava_engine::manifest::shape::rc_overhead(WorkloadShape::Small).0
            ),
        ),
        ShapeAdmission::RuntimeClassUnreadable { status } => (
            RUNTIME_CLASS_UNREADABLE,
            format!(
                "memory limits below {STANDARD_APP_MEMORY_REQUEST} render with the RuntimeClass \
                 {SMALL_RUNTIME_CLASS}, which could not be read from the cluster{}",
                status
                    .map(|status| format!(" (HTTP {status})"))
                    .unwrap_or_default()
            ),
        ),
    };
    Some((
        StatusCode::UNPROCESSABLE_ENTITY,
        Json(serde_json::json!({
            "error": VALIDATION_CODE,
            "detail": detail,
            "reason": reason,
        })),
    ))
}

/// The fake kube "server" the admission tests and the deploy-route tests
/// share: a tower service recording every request's (method, path) and
/// answering the RuntimeClass list per a script.
#[cfg(test)]
pub(crate) mod fake {
    use std::collections::VecDeque;
    use std::io;
    use std::sync::{Arc, Mutex};

    use axum::http::{Method, Request, Response};
    use http_body_util::BodyExt;
    use kube::client::Body;
    use tower::service_fn;

    /// What the fake API server answers to the next RuntimeClass list.
    #[derive(Clone, Debug)]
    pub(crate) enum Listed {
        Names(Vec<&'static str>),
        Status(u16),
        TransportFailure,
    }

    pub(crate) const RUNTIME_CLASSES_PATH: &str = "/apis/node.k8s.io/v1/runtimeclasses";

    #[derive(Default)]
    pub(crate) struct FakeKube {
        pub(crate) seen: Vec<(Method, String)>,
        script: VecDeque<Listed>,
    }

    /// A kube client over the fake, and the record of what it was asked.
    pub(crate) fn runtime_class_kube(script: Vec<Listed>) -> (kube::Client, Arc<Mutex<FakeKube>>) {
        let state = Arc::new(Mutex::new(FakeKube {
            seen: Vec::new(),
            script: script.into(),
        }));
        let served = Arc::clone(&state);
        let service =
            service_fn(move |request: Request<Body>| handle(Arc::clone(&served), request));
        (kube::Client::new(service, "default"), state)
    }

    async fn handle(
        state: Arc<Mutex<FakeKube>>,
        request: Request<Body>,
    ) -> Result<Response<Body>, io::Error> {
        let method = request.method().clone();
        let path = request.uri().path().to_string();
        let _ = request
            .into_body()
            .collect()
            .await
            .map_err(io::Error::other)?;
        let answer = {
            let mut state = state.lock().unwrap();
            state.seen.push((method, path));
            state.script.pop_front()
        };
        match answer {
            Some(Listed::TransportFailure) => Err(io::Error::other("connection reset")),
            Some(Listed::Status(code)) => Response::builder()
                .status(code)
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_vec(&serde_json::json!({
                        "kind": "Status",
                        "apiVersion": "v1",
                        "status": "Failure",
                        "message": "fake API server failure",
                        "code": code,
                    }))
                    .unwrap(),
                ))
                .map_err(io::Error::other),
            Some(Listed::Names(names)) => Response::builder()
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_vec(&serde_json::json!({
                        "apiVersion": "node.k8s.io/v1",
                        "kind": "RuntimeClassList",
                        "items": names
                            .iter()
                            .map(|name| {
                                // The small class carries the overhead this
                                // build expects unless a test names another.
                                let memory = name.strip_prefix("small-overhead=");
                                if *name == super::SMALL_RUNTIME_CLASS || memory.is_some() {
                                    serde_json::json!({
                                        "metadata": {"name": super::SMALL_RUNTIME_CLASS},
                                        "handler": super::SMALL_RUNTIME_CLASS,
                                        "overhead": {"podFixed": {
                                            "cpu": enclava_engine::manifest::shape::SMALL_RC_OVERHEAD_CPU,
                                            "memory": memory.unwrap_or(
                                                enclava_engine::manifest::shape::SMALL_RC_OVERHEAD_MEMORY),
                                        }},
                                    })
                                } else {
                                    serde_json::json!({"metadata": {"name": name}, "handler": name})
                                }
                            })
                            .collect::<Vec<_>>(),
                    }))
                    .unwrap(),
                ))
                .map_err(io::Error::other),
            None => Response::builder()
                .status(404)
                .body(Body::empty())
                .map_err(io::Error::other),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::fake::{Listed, RUNTIME_CLASSES_PATH, runtime_class_kube};
    use super::*;
    use axum::http::Method;
    use enclava_engine::manifest::cc_init_data::DEFAULT_RUNTIME_CLASS;
    use enclava_engine::manifest::shape::runtime_class_for;

    fn lists_seen(state: &std::sync::Arc<std::sync::Mutex<super::fake::FakeKube>>) -> usize {
        state
            .lock()
            .unwrap()
            .seen
            .iter()
            .filter(|(method, path)| *method == Method::GET && path == RUNTIME_CLASSES_PATH)
            .count()
    }

    const SMALL: &str = SMALL_RUNTIME_CLASS;
    #[test]
    fn the_small_shape_is_the_one_that_resolves_the_small_class() {
        // `resolved_runtime_class(app)` is `runtime_class_for(limit, default)`
        // over the deployment's default class: the two judgments agree on
        // every limit, so the admission may read the shape from the limit.
        for limit in ["128Mi", "256Mi", "511Mi", "512Mi", "1Gi", "not-a-quantity"] {
            assert_eq!(
                is_small_shape(limit),
                runtime_class_for(limit, DEFAULT_RUNTIME_CLASS) == SMALL_RUNTIME_CLASS,
                "{limit}: the shape and the resolved class must agree"
            );
        }
    }

    #[tokio::test]
    async fn small_shape_is_refused_when_the_runtime_class_is_absent() {
        let (kube, state) = runtime_class_kube(vec![Listed::Names(vec!["kata-qemu-snp", "runc"])]);
        assert_eq!(
            admit_shape(&kube, "128Mi").await,
            ShapeAdmission::SmallRuntimeClassUnavailable
        );
        assert_eq!(lists_seen(&state), 1, "one cluster-wide list");
        let (status, Json(body)) =
            refusal_response(ShapeAdmission::SmallRuntimeClassUnavailable).expect("a refusal");
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(body["error"], "deployment_validation_error");
        assert_eq!(body["reason"], "small_runtime_class_unavailable");
        assert!(
            refusal_response(ShapeAdmission::Admitted).is_none(),
            "an admitted shape composes no refusal"
        );
    }

    #[tokio::test]
    async fn small_shape_is_refused_when_the_runtime_class_read_fails() {
        let (kube, state) = runtime_class_kube(vec![Listed::Status(500)]);
        assert_eq!(
            admit_shape(&kube, "128Mi").await,
            ShapeAdmission::RuntimeClassUnreadable { status: Some(500) }
        );
        assert_eq!(lists_seen(&state), 1);
        let (kube, _) = runtime_class_kube(vec![Listed::TransportFailure]);
        assert_eq!(
            admit_shape(&kube, "128Mi").await,
            ShapeAdmission::RuntimeClassUnreadable { status: None },
            "a transport failure carries no status and still refuses"
        );
        let (status, Json(body)) =
            refusal_response(ShapeAdmission::RuntimeClassUnreadable { status: Some(503) })
                .expect("a refusal");
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(body["error"], "deployment_validation_error");
        assert_eq!(body["reason"], "runtime_class_unreadable");
        assert!(
            body["detail"].as_str().unwrap().contains("(HTTP 503)"),
            "the detail names the API server's status"
        );
    }

    #[tokio::test]
    async fn small_shape_is_accepted_when_the_class_exists() {
        let (kube, state) = runtime_class_kube(vec![Listed::Names(vec!["runc", SMALL])]);
        assert_eq!(admit_shape(&kube, "128Mi").await, ShapeAdmission::Admitted);
        assert_eq!(lists_seen(&state), 1, "one list, then admitted");
    }

    #[tokio::test]
    async fn small_shape_is_refused_when_the_class_overhead_differs() {
        let (kube, _state) = runtime_class_kube(vec![Listed::Names(vec!["small-overhead=768Mi"])]);
        assert_eq!(
            admit_shape(&kube, "256Mi").await,
            ShapeAdmission::SmallRuntimeClassOverheadMismatch
        );
        let (status, Json(body)) =
            refusal_response(ShapeAdmission::SmallRuntimeClassOverheadMismatch).expect("a refusal");
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(body["reason"], SMALL_RUNTIME_CLASS_OVERHEAD_MISMATCH);
    }

    #[tokio::test]
    async fn small_shape_accepts_an_equivalent_overhead_spelling() {
        let mib = enclava_engine::manifest::shape::memory_limit_mib(
            enclava_engine::manifest::shape::SMALL_RC_OVERHEAD_MEMORY,
        )
        .unwrap();
        let equivalent = format!("small-overhead={}Gi", mib / 1024.0);
        let name: &'static str = Box::leak(equivalent.into_boxed_str());
        let (kube, _state) = runtime_class_kube(vec![Listed::Names(vec![name])]);
        assert_eq!(admit_shape(&kube, "256Mi").await, ShapeAdmission::Admitted);
    }

    #[tokio::test]
    async fn standard_shape_never_lists_runtime_classes() {
        for limit in [STANDARD_APP_MEMORY_REQUEST, "1Gi", "not-a-quantity"] {
            let (kube, state) = runtime_class_kube(Vec::new());
            assert_eq!(admit_shape(&kube, limit).await, ShapeAdmission::Admitted);
            assert!(
                state.lock().unwrap().seen.is_empty(),
                "{limit}: the standard shape makes no call at all"
            );
        }
    }
}
