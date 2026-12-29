// The PROXY protocol switch across deployments, domain changes and edge
// rebuilds. A fake API server keeps every object, records what the app's pod
// mounts, and checks after every write that the edge never sends the header
// to a pod that cannot take it.
use enclava_engine::types::ProxyProtocol;
use http_body_util::BodyExt;
use serde_json::{Value, json};
use sha2::Digest;
use std::collections::BTreeMap;

/// StatefulSet and pod reads of a deployment and of a domain change with the
/// setting unset.
const DEPLOY_READS: u64 = 2;
const DOMAIN_READS: u64 = 2;
const EDGE_CONFIG_WITHOUT_THE_FEATURE: &str = "frontend fe_443
  bind :443
  use_backend be_cap_8f346820_queued_app_app if { req.ssl_sni -i queued-app.8f346820.enclava.dev }
  use_backend be_cap_8f346820_queued_app_tee if { req.ssl_sni -i queued-app.8f346820.tee.enclava.dev }
  default_backend be_reject

backend be_reject

backend be_cap_8f346820_queued_app_app
  # Generated from CAP caddy-sni-route ConfigMap.
  timeout tunnel 1860s
  option srvtcpka
  srvtcpka-idle 30s
  srvtcpka-intvl 10s
  server tenant 10.43.1.2:443 check tcp-ut 60s

backend be_cap_8f346820_queued_app_tee
  # Generated from CAP caddy-sni-route ConfigMap.
  server tenant 10.43.1.2:8081 check
";
const HAPROXY_CM: &str = "/api/v1/namespaces/tenant-envoy/configmaps/haproxy-tenant";
const HAPROXY_DS: &str = "/apis/apps/v1/namespaces/tenant-envoy/daemonsets/haproxy-tenant";

#[derive(Default)]
struct Cluster {
    objects: BTreeMap<String, Value>,
    writes: u64,
    app: String,
    namespace: String,
    backend: String,
    /// The ConfigMap the app's existing pod mounts its Caddyfile from.
    pod_mounts: Option<String>,
    fail_statefulset_writes: bool,
    hang_statefulset_reads: bool,
    fail_statefulset_reads: bool,
    fail_daemonset_reads: bool,
    /// Answer every write of the edge ConfigMap with a conflict.
    conflict_edge_config_writes: bool,
    /// Every StatefulSet and pod read asked of the API server.
    workload_reads: u64,
    /// Every request made of the API server.
    requests: Vec<String>,
    /// Silence this many of the next StatefulSet reads; delay the others.
    hang_next_statefulset_reads: usize,
    /// The edge watcher has not stamped the current config.
    edge_stamp_stale: bool,
    violations: Vec<String>,
}

fn caddyfile_volume(statefulset: &Value) -> Option<String> {
    statefulset
        .pointer("/spec/template/spec/volumes")?
        .as_array()?
        .iter()
        .find(|volume| volume["name"] == "tenant-ingress-caddyfile")?
        .pointer("/configMap/name")?
        .as_str()
        .map(str::to_string)
}

fn merge(target: &mut Value, patch: &Value) {
    match (target.as_object_mut(), patch.as_object()) {
        (Some(target), Some(patch)) => {
            for (key, value) in patch {
                if value.is_null() {
                    target.remove(key);
                } else {
                    merge(target.entry(key.clone()).or_insert(Value::Null), value);
                }
            }
        }
        _ => *target = patch.clone(),
    }
}

impl Cluster {
    fn sts_path(&self) -> String {
        format!(
            "/apis/apps/v1/namespaces/{}/statefulsets/{}",
            self.namespace, self.app
        )
    }

    /// The app's one pod, as the API server lists it.
    fn set_pod(&mut self, spec: Value) {
        let path = format!("/api/v1/namespaces/{}/pods", self.namespace);
        let pod = json!({"apiVersion": "v1", "kind": "Pod",
            "metadata": {"name": format!("{}-0", self.app)}, "spec": spec});
        self.objects.insert(
            path,
            json!({"apiVersion": "v1", "kind": "PodList",
                   "metadata": {"resourceVersion": "1"}, "items": [pod]}),
        );
    }

    fn template_mounts(&self) -> Option<String> {
        caddyfile_volume(self.objects.get(&self.sts_path())?)
    }

    fn caddyfile(&self, name: &str) -> String {
        let path = format!("/api/v1/namespaces/{}/configmaps/{name}", self.namespace);
        self.objects[&path]["data"]["Caddyfile"]
            .as_str()
            .unwrap()
            .to_string()
    }

    /// Whether the edge config sends the header to the app backend.
    fn edge_sends(&self) -> bool {
        let config = self.objects[HAPROXY_CM]["data"]["haproxy.cfg"]
            .as_str()
            .unwrap();
        config
            .split("\nbackend ")
            .find(|block| block.starts_with(&format!("{}\n", self.backend)))
            .is_some_and(|block| block.contains(" send-proxy-v2"))
    }

    fn check(&mut self) {
        let accepting = format!("{}-tenant-ingress-proxy", self.app);
        if self.edge_sends() && self.pod_mounts.as_deref() != Some(accepting.as_str()) {
            self.violations.push(format!(
                "write {}: header sent to a pod mounting {:?}",
                self.writes, self.pod_mounts
            ));
        }
        // The controller may replace the pod any time after a template write.
        if self.edge_sends()
            && self
                .template_mounts()
                .is_some_and(|mounted| mounted != accepting)
        {
            self.violations.push(format!(
                "write {}: header sent while the template mounts the plain listener",
                self.writes
            ));
        }
        for (path, object) in &self.objects {
            let Some(name) = path.rsplit('/').next() else {
                continue;
            };
            let Some(caddyfile) = object.pointer("/data/Caddyfile").and_then(Value::as_str) else {
                continue;
            };
            if caddyfile.contains("proxy_protocol") != (name == accepting) {
                self.violations
                    .push(format!("write {}: {name} has the wrong listener", self.writes));
            }
        }
    }

    fn handle(&mut self, method: &http::Method, path: &str, body: &[u8]) -> (u16, Value) {
        let not_found = || {
            (
                404,
                json!({"apiVersion": "v1", "kind": "Status", "status": "Failure",
                       "reason": "NotFound", "message": "absent", "code": 404}),
            )
        };
        if method == http::Method::GET {
            if path.contains("/statefulsets") || path.ends_with("/pods") && !path.contains("tenant-envoy")
            {
                self.workload_reads += 1;
            }
            if self.fail_statefulset_reads && path.contains("/statefulsets/") {
                return (
                    503,
                    json!({"apiVersion": "v1", "kind": "Status", "status": "Failure",
                           "reason": "ServiceUnavailable", "message": "injected", "code": 503}),
                );
            }
            if path == "/api/v1/namespaces/tenant-envoy/pods" {
                return (200, self.edge_pods());
            }
            if let Some(object) = self.objects.get(path) {
                return (200, object.clone());
            }
            let collection = path.rsplit('/').next().unwrap_or_default();
            if ["persistentvolumeclaims", "events", "statefulsets", "pods", "secrets"].contains(&collection) {
                return (200, json!({"apiVersion": "v1", "kind": "List",
                                    "metadata": {"resourceVersion": "1"}, "items": []}));
            }
            return not_found();
        }
        if self.fail_statefulset_writes && path.contains("/statefulsets") {
            return (
                500,
                json!({"apiVersion": "v1", "kind": "Status", "status": "Failure",
                       "reason": "InternalError", "message": "injected crash", "code": 500}),
            );
        }
        if self.conflict_edge_config_writes && path == HAPROXY_CM {
            return (
                409,
                json!({"apiVersion": "v1", "kind": "Status", "status": "Failure",
                       "reason": "Conflict", "message": "injected", "code": 409}),
            );
        }
        let patch: Value = serde_json::from_slice(body).unwrap();
        let path = if method == http::Method::POST {
            format!("{path}/{}", patch["metadata"]["name"].as_str().unwrap())
        } else {
            path.to_string()
        };
        if method == http::Method::PATCH
            && !self.objects.contains_key(&path)
            && patch.get("apiVersion").is_none()
        {
            return not_found();
        }
        self.writes += 1;
        let version = self.writes.to_string();
        let existing = self.objects.get(&path).cloned();
        let existing_spec = existing.as_ref().map(|object| object["spec"].clone());
        let mut object = match existing {
            Some(mut object) if method == http::Method::PATCH => {
                merge(&mut object, &patch);
                object
            }
            _ => patch,
        };
        let changed = existing_spec.as_ref() != Some(&object["spec"]);
        let generation = object["metadata"]["generation"].as_i64().unwrap_or(0) + i64::from(changed);
        object["metadata"]["resourceVersion"] = version.clone().into();
        object["metadata"]["generation"] = generation.into();
        if object["metadata"]["uid"].is_null() {
            object["metadata"]["uid"] = format!("uid-{version}").into();
            object["metadata"]["creationTimestamp"] = "2026-10-17T00:00:00Z".into();
        }
        self.objects.insert(path, object.clone());
        self.check();
        (200, object)
    }

    fn edge_pods(&self) -> Value {
        let daemonset = &self.objects[HAPROXY_DS];
        json!({"apiVersion": "v1", "kind": "PodList", "metadata": {"resourceVersion": "1"},
        "items": [{
            "apiVersion": "v1", "kind": "Pod",
            "metadata": {
                "name": "haproxy-0", "namespace": "tenant-envoy",
                "annotations": {"config.enclava.dev/haproxy-sha256-applied":
                    if self.edge_stamp_stale { json!("stale") } else {
                        daemonset["metadata"]["annotations"]["config.enclava.dev/haproxy-sha256"].clone()
                    }},
                "ownerReferences": [{"apiVersion": "apps/v1", "kind": "DaemonSet",
                    "name": "haproxy-tenant", "uid": "edge", "controller": true}],
            },
            "spec": {"containers": [{"name": "haproxy"}, {"name": "haproxy-config-watcher"}]},
            "status": {"conditions": [{"type": "Ready", "status": "True"}]},
        }]})
    }

    fn daemonset(&self) -> Value {
        let mut daemonset = self.objects[HAPROXY_DS].clone();
        daemonset["status"] = json!({
            "currentNumberScheduled": 1, "desiredNumberScheduled": 1, "numberAvailable": 1,
            "numberMisscheduled": 0, "numberReady": 1, "numberUnavailable": 0,
            "observedGeneration": daemonset["metadata"]["generation"],
            "updatedNumberScheduled": 1,
        });
        daemonset
    }
}

struct Harness {
    cluster: Arc<Mutex<Cluster>>,
    client: kube::Client,
    state: crate::state::AppState,
    app: App,
    snapshot: DeploymentApplySnapshot,
    database: String,
    admin: sqlx::PgPool,
}

impl Harness {
    /// An app on its own database, so no other test's apps or signed KBS
    /// authority take part.
    async fn new() -> Self {
        let url = std::env::var("DATABASE_URL")
            .unwrap_or_else(|_| "postgresql://test:test@localhost:5432/test".to_string());
        let admin = sqlx::PgPool::connect(&url).await.expect("connect");
        let database = format!("proxy_rollout_{}", Uuid::new_v4().simple());
        sqlx::query(&format!("CREATE DATABASE {database}"))
            .execute(&admin)
            .await
            .expect("create test database");
        let base = url.rsplit_once('/').unwrap().0;
        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(5)
            .connect(&format!("{base}/{database}"))
            .await
            .expect("connect test database");
        crate::db::pool::run_migrations(&pool)
            .await
            .expect("migrate test database");

        let app = queued_apply_app();
        sqlx::query("INSERT INTO organizations (id, name, cust_slug) VALUES ($1, 'pp', $2)")
            .bind(app.org_id)
            .bind(&app.tenant_id)
            .execute(&pool)
            .await
            .expect("insert organization");
        sqlx::query(
            "INSERT INTO apps (id, org_id, name, namespace, instance_id, tenant_id,
                 service_account, bootstrap_owner_pubkey_hash,
                 tenant_instance_identity_hash, domain, tee_domain, status)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, 'creating')",
        )
        .bind(app.id)
        .bind(app.org_id)
        .bind(&app.name)
        .bind(&app.namespace)
        .bind(&app.instance_id)
        .bind(&app.tenant_id)
        .bind(&app.service_account)
        .bind(&app.bootstrap_owner_pubkey_hash)
        .bind(&app.tenant_instance_identity_hash)
        .bind(&app.domain)
        .bind(&app.tee_domain)
        .execute(&pool)
        .await
        .expect("insert app");

        let mut snapshot = queued_apply_snapshot('a');
        snapshot.containers[0].app_id = app.id;
        let container = &snapshot.containers[0];
        sqlx::query(
            "INSERT INTO app_containers (id, app_id, name, image_ref, image_digest, port,
                 storage_paths, workload_security_profile, is_primary)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, true)",
        )
        .bind(container.id)
        .bind(app.id)
        .bind(&container.name)
        .bind(&container.image_ref)
        .bind(&container.image_digest)
        .bind(container.port)
        .bind(&container.storage_paths)
        .bind(&container.workload_security_profile)
        .execute(&pool)
        .await
        .expect("insert container");
        sqlx::query("INSERT INTO app_resources (app_id) VALUES ($1)")
            .bind(app.id)
            .execute(&pool)
            .await
            .expect("insert resources");

        let mut cluster = Cluster {
            app: app.name.clone(),
            namespace: app.namespace.clone(),
            backend: crate::edge::backend_name_for(
                &app.tenant_id,
                &app.name,
                crate::edge::BackendTag::App,
            )
            .unwrap(),
            ..Default::default()
        };
        cluster.objects.insert(
            HAPROXY_CM.to_string(),
            json!({"apiVersion": "v1", "kind": "ConfigMap",
                   "metadata": {"name": "haproxy-tenant", "namespace": "tenant-envoy",
                                "resourceVersion": "1"},
                   "data": {"haproxy.cfg":
                       "frontend fe_443\n  bind :443\n  default_backend be_reject\n\nbackend be_reject\n"}}),
        );
        cluster.objects.insert(
            HAPROXY_DS.to_string(),
            json!({"apiVersion": "apps/v1", "kind": "DaemonSet",
                   "metadata": {"name": "haproxy-tenant", "namespace": "tenant-envoy",
                                "resourceVersion": "1", "generation": 1, "uid": "edge"},
                   "spec": {"selector": {"matchLabels": {"app": "haproxy-tenant"}},
                            "template": {"metadata": {"labels": {"app": "haproxy-tenant"}}}}}),
        );
        cluster.objects.insert(
            "/api/v1/namespaces/trustee/configmaps/policy".to_string(),
            json!({"apiVersion": "v1", "kind": "ConfigMap",
                   "metadata": {"name": "policy", "resourceVersion": "1"},
                   "data": {"policy.rego":
                       "package policy\n\nresource_bindings := {}\n\nowner_resource_bindings := {}\n"}}),
        );
        cluster.objects.insert(
            "/apis/apps/v1/namespaces/trustee/deployments/kbs".to_string(),
            json!({"apiVersion": "apps/v1", "kind": "Deployment",
                   "metadata": {"name": "kbs", "resourceVersion": "1", "generation": 1},
                   "spec": {"replicas": 1, "selector": {},
                            "template": {"metadata": {}}},
                   "status": {"observedGeneration": 1000, "replicas": 1, "updatedReplicas": 1,
                              "readyReplicas": 1, "availableReplicas": 1}}),
        );
        cluster.objects.insert(
            format!("/api/v1/namespaces/{}/services/{}", app.namespace, app.name),
            json!({"apiVersion": "v1", "kind": "Service",
                   "metadata": {"name": app.name, "resourceVersion": "1", "uid": "svc"},
                   "spec": {"clusterIP": "10.43.1.2", "selector": {"app": app.name}}}),
        );
        let cluster = Arc::new(Mutex::new(cluster));
        let served = cluster.clone();
        let client = kube::Client::new(
            tower::service_fn(move |request: http::Request<kube::client::Body>| {
                let cluster = served.clone();
                async move {
                    let method = request.method().clone();
                    let path = request.uri().path().to_string();
                    let body = request.into_body().collect().await.unwrap().to_bytes();
                    let hang = method == http::Method::GET
                        && path.contains("/statefulsets/")
                        && cluster.lock().unwrap().hang_statefulset_reads;
                    let next = method == http::Method::GET && path.contains("/statefulsets/") && {
                        let mut cluster = cluster.lock().unwrap();
                        let hang = cluster.hang_next_statefulset_reads > 0;
                        cluster.hang_next_statefulset_reads -= usize::from(hang);
                        hang
                    };
                    if hang || next {
                        std::future::pending::<()>().await;
                    }
                    if method == http::Method::GET && path.contains("/statefulsets/") {
                        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                    }
                    let (code, value) = {
                        let mut cluster = cluster.lock().unwrap();
                        cluster.requests.push(format!("{method} {path}"));
                        if method == http::Method::GET
                            && path == HAPROXY_DS
                            && !cluster.fail_daemonset_reads
                        {
                            (200, cluster.daemonset())
                        } else if method == http::Method::GET && path == HAPROXY_DS {
                            (
                                503,
                                json!({"apiVersion": "v1", "kind": "Status", "status": "Failure",
                                       "reason": "ServiceUnavailable", "message": "injected",
                                       "code": 503}),
                            )
                        } else {
                            cluster.handle(&method, &path, &body)
                        }
                    };
                    Ok::<_, std::convert::Infallible>(
                        http::Response::builder()
                            .status(code)
                            .body(kube::client::Body::from(value.to_string().into_bytes()))
                            .unwrap(),
                    )
                }
            }),
            "default",
        );
        let mut state = crate::test_support::lazy_state();
        state.side_effect_admission = crate::state::side_effect_admission_for_pool(&pool);
        state.db = pool;
        state.kube_client = client.clone();
        state.attestation = Some(test_attestation_config());
        Self {
            cluster,
            client,
            state,
            app,
            snapshot,
            database,
            admin,
        }
    }

    /// Restart CAP with the setting on or off.
    fn setting(&mut self, on: bool) {
        self.state
            .attestation
            .as_mut()
            .unwrap()
            .ingress_proxy_protocol = if on {
            ProxyProtocol::Accept(vec!["10.0.0.7/32".to_string()])
        } else {
            ProxyProtocol::Withdraw
        };
    }

    async fn lease(&self) -> crate::mutation_leases::AppMutationLease {
        crate::mutation_leases::claim(
            &self.state,
            self.app.id,
            "proxy_protocol_test",
            Uuid::new_v4(),
            false,
            vec![
                crate::mutation_leases::ResourceFence::edge_config(),
                crate::mutation_leases::ResourceFence::new(
                    "kubernetes_namespace",
                    &self.app.namespace,
                ),
            ],
        )
        .await
        .expect("claim app mutation")
    }

    /// One deployment through the production apply path, from a job accepted
    /// with `stored`.
    async fn deploy(&self, stored: AttestationConfig) -> Result<(), DeployError> {
        let deployment_id = Uuid::new_v4();
        self.accept(deployment_id).await;
        self.apply(deployment_id, stored).await
    }

    async fn accept(&self, deployment_id: Uuid) {
        let mut tx = self.state.db.begin().await.unwrap();
        sqlx::query(
            "INSERT INTO deployments (id, org_id, app_id, status, spec_snapshot)
             VALUES ($1, $2, $3, 'pending', '{}'::jsonb)",
        )
        .bind(deployment_id)
        .bind(self.app.org_id)
        .bind(self.app.id)
        .execute(&mut *tx)
        .await
        .expect("insert deployment");
        sqlx::query(
            "INSERT INTO deployment_apply_jobs (
                 deployment_id, app_id, org_id, source_deployment_id,
                 payload_version, payload, payload_sha256,
                 cleanup_app_on_setup_failure, signed_required, state
             ) VALUES ($1, $2, $3, $1, 1,
                       '{\"version\":1,\"log_encryption\":null}'::jsonb,
                       $4, false, false, 'pending')",
        )
        .bind(deployment_id)
        .bind(self.app.id)
        .bind(self.app.org_id)
        .bind(vec![7_u8; 32])
        .execute(&mut *tx)
        .await
        .expect("insert apply job");
        tx.commit().await.expect("commit deployment");
    }

    /// Apply an accepted deployment; a worker may repeat this.
    async fn apply(&self, deployment_id: Uuid, stored: AttestationConfig) -> Result<(), DeployError> {
        sqlx::query("UPDATE deployment_apply_jobs SET state = 'pending' WHERE deployment_id = $1")
            .bind(deployment_id)
            .execute(&self.state.db)
            .await
            .unwrap();
        let mutation = self.lease().await;
        let generation = |scope: &str, key: &str| {
            mutation
                .resource_generation(&crate::mutation_leases::ResourceFence::new(scope, key))
                .unwrap()
        };
        let edge_config_generation = mutation
            .resource_generation(&crate::mutation_leases::ResourceFence::edge_config())
            .unwrap();
        let kubernetes_mutation_generation =
            generation("kubernetes_namespace", &self.app.namespace);
        if let Err(error) = self.preflight(edge_config_generation).await {
            mutation.finish().await.expect("release after a preflight refusal");
            panic!("preflight refused: {error}");
        }
        let engine = ApplyEngine::new(self.client.clone(), ApplyConfig::default());
        let result = apply_deployment_manifests(
            ApplyDeploymentManifestsRequest {
                pool: self.state.db.clone(),
                app: self.app.clone(),
                snapshot: self.snapshot.clone(),
                engine,
                fresh_volume_claims: Default::default(),
                deployment_id,
                attestation_config: crate::deployment_jobs::attestation_for_apply(
                    Some(stored),
                    self.state.attestation.as_ref(),
                ),
                kbs_policy_config: Some(crate::kbs::KbsPolicyConfig {
                    namespace: "trustee".to_string(),
                    configmap_name: "policy".to_string(),
                    policy_key: "policy.rego".to_string(),
                    deployment_name: "kbs".to_string(),
                    required: false,
                    signed_policy_retention: 1,
                    signed_policy_max_bytes: 1 << 20,
                    policy_probe: None,
                    publish_quiescence: std::time::Duration::ZERO,
                }),
                edge_config_generation,
                kubernetes_mutation_generation,
                api_signing_pubkey: "api-signing-key".to_string(),
                api_url: "https://api.enclava.dev".to_string(),
                workload_artifact_binding: None,
                signed_policy_artifact: Some(crate::signing_service::SignedPolicyArtifact {
                    metadata: crate::signing_service::PolicyMetadata {
                        app_id: self.app.id.to_string(),
                        deploy_id: deployment_id.to_string(),
                        descriptor_core_hash: String::new(),
                        descriptor_signing_pubkey: String::new(),
                        platform_release_version: String::new(),
                        policy_template_id: String::new(),
                        policy_template_sha256: String::new(),
                        agent_policy_sha256: hex::encode(sha2::Sha256::digest("package agent_policy\n")),
                        genpolicy_version_pin: "test".to_string(),
                        signed_at: String::new(),
                        key_id: String::new(),
                    },
                    rego_text: String::new(),
                    rego_sha256: String::new(),
                    agent_policy_text: "package agent_policy\n".to_string(),
                    agent_policy_sha256: hex::encode(sha2::Sha256::digest("package agent_policy\n")),
                    signature: String::new(),
                    verify_pubkey_b64: String::new(),
                    org_keyring: None,
                }),
                local_workload_artifacts_json: Some("{}".to_string()),
                local_trustee_policy_json: Some("{}".to_string()),
                sigstore_material: Vec::new(),
                provenance_oci_material: Vec::new(),
                log_encryption: None,
                pod_supplemental_groups: None,
                ingress_client_headers: true,
            },
            &self.client,
            &mutation,
        )
        .await
        .map(|_| ());
        let mut tx = self.state.db.begin().await.unwrap();
        sqlx::query("UPDATE deployments SET status = $2::deploy_status_enum WHERE id = $1")
            .bind(deployment_id)
            .bind(if result.is_ok() { "healthy" } else { "failed" })
            .execute(&mut *tx)
            .await
            .unwrap();
        sqlx::query("UPDATE deployment_apply_jobs SET state = 'completed' WHERE deployment_id = $1")
            .bind(deployment_id)
            .execute(&mut *tx)
            .await
            .unwrap();
        tx.commit().await.expect("settle deployment");
        // A failed apply keeps its fences for reconciliation; drop them as
        // that reconciliation would.
        if mutation.finish().await.is_err() || result.is_err() {
            self.drop_fences().await;
        }
        result
    }

    async fn drop_fences(&self) {
        for table in ["external_resource_mutation_leases", "app_mutation_leases"] {
            sqlx::query(&format!(
                "UPDATE {table} SET owner_token = NULL, operation_kind = NULL,
                        operation_id = NULL, locked_until = NULL, reclaim_after = NULL"
            ))
            .execute(&self.state.db)
            .await
            .unwrap();
        }
    }

    async fn preflight(
        &self,
        edge_config_generation: i64,
    ) -> Result<(), crate::deployment_jobs::DeploymentJobError> {
        crate::deployment_jobs::settle_proxy_listener(
            &self.state.db,
            &self.client,
            &self.app,
            self.state.attestation.as_ref(),
            edge_config_generation,
        )
        .await
    }

    fn workload_reads(&self) -> u64 {
        self.cluster.lock().unwrap().workload_reads
    }

    /// The StatefulSet controller replaces the pod.
    fn roll_out(&self) {
        let mut cluster = self.cluster.lock().unwrap();
        cluster.pod_mounts = cluster.template_mounts();
        let path = cluster.sts_path();
        let spec = cluster.objects[&path]["spec"]["template"]["spec"].clone();
        cluster.set_pod(spec);
        let statefulset = cluster.objects.get_mut(&path).unwrap();
        statefulset["status"] = json!({"replicas": 1, "updatedReplicas": 1,
            "observedGeneration": statefulset["metadata"]["generation"]});
        cluster.check();
    }

    /// The background or startup edge rebuild.
    async fn rebuild(&self) {
        crate::edge::reconcile_all_haproxy_routes(&self.state, Uuid::new_v4())
            .await
            .expect("edge rebuild");
    }

    /// The reapply behind a custom-domain change.
    async fn domain_change(&self) {
        let mutation = self.lease().await;
        let generation = mutation
            .resource_generation(&crate::mutation_leases::ResourceFence::new(
                "kubernetes_namespace",
                &self.app.namespace,
            ))
            .unwrap();
        reapply_tenant_ingress(
            &self.client,
            &self.state.db,
            &self.app,
            self.state.attestation.as_ref(),
            "api-signing-key",
            "https://api.enclava.dev",
            &mutation,
            generation,
            &[],
        )
        .await
        .expect("domain reapply");
        mutation.finish().await.expect("release app mutation");
    }

    /// (edge sends the header, the existing pod's mount is the accepting one,
    /// the template's is).
    fn observed(&self) -> (bool, bool, bool) {
        let cluster = self.cluster.lock().unwrap();
        let accepting = |mounted: Option<&str>| {
            mounted == Some(&format!("{}-tenant-ingress-proxy", self.app.name))
        };
        (
            cluster.edge_sends(),
            accepting(cluster.pod_mounts.as_deref()),
            accepting(cluster.template_mounts().as_deref()),
        )
    }

    async fn finish(self) {
        let violations = self.cluster.lock().unwrap().violations.clone();
        assert!(violations.is_empty(), "{violations:#?}");
        self.state.db.close().await;
        sqlx::query(&format!("DROP DATABASE {} WITH (FORCE)", self.database))
            .execute(&self.admin)
            .await
            .ok();
    }
}

fn stored_with(on: bool) -> AttestationConfig {
    let mut config = test_attestation_config();
    if on {
        config.ingress_proxy_protocol = ProxyProtocol::Accept(vec!["10.9.9.9/32".to_string()]);
    }
    config
}

#[tokio::test]
async fn enabling_and_disabling_move_pods_and_edge_in_order() {
    let mut h = Harness::new().await;
    h.deploy(stored_with(false)).await.unwrap();
    h.roll_out();
    h.rebuild().await;
    assert_eq!(h.observed(), (false, false, false));

    // Enable: nothing is sent until a deployment's pod exists.
    h.setting(true);
    h.rebuild().await;
    assert_eq!(h.observed(), (false, false, false));
    h.deploy(stored_with(false)).await.unwrap();
    h.rebuild().await;
    assert_eq!(h.observed(), (false, false, true));
    h.roll_out();
    h.rebuild().await;
    assert_eq!(h.observed(), (true, true, true));

    // Disable: the restart's rebuild stops the header first.
    h.setting(false);
    h.rebuild().await;
    assert_eq!(h.observed(), (false, true, true));
    h.deploy(stored_with(false)).await.unwrap();
    h.roll_out();
    h.rebuild().await;
    assert_eq!(h.observed(), (false, false, false));
    h.finish().await;
}

#[tokio::test]
async fn a_held_job_applies_the_current_setting_and_withdraws_the_header_first() {
    let mut h = Harness::new().await;
    h.setting(true);
    h.deploy(stored_with(true)).await.unwrap();
    h.roll_out();
    h.rebuild().await;
    assert_eq!(h.observed(), (true, true, true));
    let accepting = h.cluster.lock().unwrap().caddyfile("queued-app-tenant-ingress-proxy");
    assert!(accepting.contains("allow 10.0.0.7/32"), "not the job's ranges: {accepting}");

    // Accepted while the setting was on, applied after it was unset, with no
    // rebuild in between: the apply itself withdraws the header before the
    // pod template changes (the cluster checks every write).
    h.setting(false);
    h.deploy(stored_with(true)).await.unwrap();
    assert_eq!(h.observed(), (false, true, false));
    h.roll_out();
    assert_eq!(h.observed(), (false, false, false));

    // And the other way round: a job stored without it gets the current one.
    h.setting(true);
    h.deploy(stored_with(false)).await.unwrap();
    assert!(h.observed().2);
    h.finish().await;
}

#[tokio::test]
async fn a_crash_between_the_configmap_and_statefulset_writes_is_safe() {
    let mut h = Harness::new().await;
    h.deploy(stored_with(false)).await.unwrap();
    h.roll_out();

    // Enabling: the accepting config is written, the template is not.
    h.setting(true);
    h.cluster.lock().unwrap().fail_statefulset_writes = true;
    h.deploy(stored_with(false)).await.unwrap_err();
    h.cluster.lock().unwrap().fail_statefulset_writes = false;
    h.rebuild().await;
    assert_eq!(h.observed(), (false, false, false));
    h.deploy(stored_with(false)).await.unwrap();
    h.roll_out();
    h.rebuild().await;
    assert_eq!(h.observed(), (true, true, true));

    // Disabling: the plain config is written, the template is not. The pod
    // still mounts the accepting one, under its own name.
    h.setting(false);
    h.cluster.lock().unwrap().fail_statefulset_writes = true;
    h.deploy(stored_with(false)).await.unwrap_err();
    h.cluster.lock().unwrap().fail_statefulset_writes = false;
    assert_eq!(h.observed(), (false, true, true));
    h.rebuild().await;
    assert_eq!(h.observed(), (false, true, true));
    // Set again: sending to that pod is still right.
    h.setting(true);
    h.rebuild().await;
    assert_eq!(h.observed(), (true, true, true));
    h.finish().await;
}

#[tokio::test]
async fn a_domain_change_keeps_the_mounted_listener_and_the_header() {
    let mut h = Harness::new().await;
    h.setting(true);
    h.deploy(stored_with(true)).await.unwrap();
    h.roll_out();
    h.rebuild().await;

    // The restart rolls the pod, so the header pauses until it exists.
    h.domain_change().await;
    h.roll_out();
    h.rebuild().await;
    assert_eq!(h.observed(), (true, true, true));

    // With the setting unset the pod template does not change, so the
    // listener stays; it trusts nobody.
    h.setting(false);
    h.rebuild().await;
    h.domain_change().await;
    h.roll_out();
    h.rebuild().await;
    assert_eq!(h.observed(), (false, true, true));
    let caddyfile = h.cluster.lock().unwrap().caddyfile("queued-app-tenant-ingress-proxy");
    assert!(caddyfile.contains("proxy_protocol\n") && !caddyfile.contains("allow"));

    // A plain app stays plain when the setting is on: only a deployment
    // changes the listener.
    h.deploy(stored_with(false)).await.unwrap();
    h.roll_out();
    h.setting(true);
    h.domain_change().await;
    h.roll_out();
    h.rebuild().await;
    assert_eq!(h.observed(), (false, false, false));
    h.finish().await;
}

#[tokio::test]
async fn a_lookup_that_does_not_answer_drops_only_the_header() {
    let mut h = Harness::new().await;
    h.setting(true);
    h.deploy(stored_with(true)).await.unwrap();
    h.roll_out();
    h.rebuild().await;
    assert!(h.observed().0);

    h.cluster.lock().unwrap().hang_statefulset_reads = true;
    let started = std::time::Instant::now();
    tokio::time::timeout(std::time::Duration::from_secs(30), h.rebuild())
        .await
        .expect("the rebuild is bounded");
    assert!(started.elapsed() < std::time::Duration::from_secs(15));
    assert!(!h.observed().0);
    let config = h.cluster.lock().unwrap().objects[HAPROXY_CM]["data"]["haproxy.cfg"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(config.contains("server tenant 10.43.1.2:443 check tcp-ut 60s\n"), "{config}");

    // The next pass asks again.
    h.cluster.lock().unwrap().hang_statefulset_reads = false;
    h.rebuild().await;
    assert_eq!(h.observed(), (true, true, true));

    // A failing read is as inconclusive as a silent one.
    h.cluster.lock().unwrap().fail_statefulset_reads = true;
    h.rebuild().await;
    assert!(!h.observed().0);
    h.finish().await;
}

#[tokio::test]
async fn ordinary_route_writes_keep_the_header_for_an_accepting_app() {
    let mut h = Harness::new().await;
    h.setting(true);
    let deployment_id = Uuid::new_v4();
    h.accept(deployment_id).await;
    h.apply(deployment_id, stored_with(true)).await.unwrap();
    h.roll_out();
    h.rebuild().await;
    assert!(h.observed().0);

    // A verified domain rewrites the backend the app's hostnames share.
    let mutation = h.lease().await;
    let generation = mutation
        .resource_generation(&crate::mutation_leases::ResourceFence::edge_config())
        .unwrap();
    assert!(
        crate::routes::domains::ensure_custom_domain_haproxy_route(
            &h.state,
            h.app.org_id,
            &h.app,
            "custom.example.com",
            generation,
        )
        .await
        .is_ok()
    );
    mutation.finish().await.unwrap();
    assert_eq!(h.observed(), (true, true, true));
    let config = h.cluster.lock().unwrap().objects[HAPROXY_CM]["data"]["haproxy.cfg"].clone();
    assert!(config.as_str().unwrap().contains("custom.example.com"));

    // A worker repeating the apply writes the routes again.
    h.apply(deployment_id, stored_with(true)).await.unwrap();
    assert_eq!(h.observed(), (true, true, true));
    h.finish().await;
}

#[tokio::test]
async fn an_unset_setting_behaves_as_without_the_feature() {
    let h = Harness::new().await;
    // Without the table, any query about listeners fails the test.
    sqlx::query("DROP TABLE app_proxy_listeners")
        .execute(&h.state.db)
        .await
        .unwrap();
    let deployment_id = Uuid::new_v4();
    h.accept(deployment_id).await;
    let before = h.cluster.lock().unwrap().requests.len();
    h.preflight(1).await.unwrap();
    assert_eq!(h.cluster.lock().unwrap().requests.len(), before);
    let before = h.workload_reads();
    h.apply(deployment_id, stored_with(true)).await.unwrap();
    let deploy = h.workload_reads() - before;
    h.roll_out();

    let before = h.workload_reads();
    h.rebuild().await;
    let rebuild = h.workload_reads() - before;

    let before = h.workload_reads();
    h.domain_change().await;
    let domain = h.workload_reads() - before;

    assert_eq!((deploy, rebuild, domain), (DEPLOY_READS, 0, DOMAIN_READS));
    {
        let cluster = h.cluster.lock().unwrap();
        let named: Vec<_> = cluster
            .requests
            .iter()
            .filter(|request| request.contains("-tenant-ingress-proxy"))
            .collect();
        assert!(named.is_empty(), "{named:?}");
        // Byte for byte what the edge gets without the feature.
        assert_eq!(
            cluster.objects[HAPROXY_CM]["data"]["haproxy.cfg"]
                .as_str()
                .unwrap(),
            EDGE_CONFIG_WITHOUT_THE_FEATURE
        );
        assert_eq!(
            cluster.template_mounts().as_deref(),
            Some("queued-app-tenant-ingress")
        );
    }
    h.finish().await;
}

#[tokio::test]
async fn a_locked_listener_table_requeues_within_the_deadline() {
    let mut h = Harness::new().await;
    let mut lock = h.state.db.begin().await.unwrap();
    sqlx::query("LOCK TABLE app_proxy_listeners IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *lock)
        .await
        .unwrap();
    // Recording and looking up are both bounded; unset asks nothing.
    h.preflight(1).await.unwrap();
    for on in [true, false] {
        h.setting(on);
        let result = tokio::time::timeout(std::time::Duration::from_secs(20), h.preflight(1))
            .await
            .expect("the preflight is bounded");
        assert!(
            matches!(
                result,
                Err(crate::deployment_jobs::DeploymentJobError::ProxyListenerUnsettled)
            ),
            "{result:?}"
        );
        // The server gave up too: nothing of this attempt still waits.
        let waiting: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM pg_stat_activity
              WHERE datname = current_database() AND wait_event_type = 'Lock'",
        )
        .fetch_one(&h.state.db)
        .await
        .unwrap();
        assert_eq!(waiting, 0);
    }
    lock.rollback().await.unwrap();
    h.finish().await;
}

#[tokio::test]
async fn a_failed_lookup_or_an_unconfirmed_withdrawal_asks_for_a_retry() {
    let mut h = Harness::new().await;
    h.setting(true);
    h.deploy(stored_with(true)).await.unwrap();
    h.roll_out();
    h.rebuild().await;
    h.setting(false);
    let retried = |result: Result<(), crate::deployment_jobs::DeploymentJobError>| {
        assert!(
            matches!(
                result,
                Err(crate::deployment_jobs::DeploymentJobError::ProxyListenerUnsettled)
            ),
            "{result:?}"
        );
    };

    h.cluster.lock().unwrap().fail_statefulset_reads = true;
    retried(h.preflight(100).await);
    assert!(h.observed().0, "nothing was written");
    h.cluster.lock().unwrap().fail_statefulset_reads = false;

    // One look at the edge pods, not a wait for them.
    h.cluster.lock().unwrap().edge_stamp_stale = true;
    let started = std::time::Instant::now();
    retried(h.preflight(100).await);
    assert!(started.elapsed() < std::time::Duration::from_secs(2));
    assert_eq!(h.observed(), (false, true, true));
    h.cluster.lock().unwrap().edge_stamp_stale = false;
    h.preflight(100).await.unwrap();
    h.finish().await;
}

#[tokio::test]
async fn the_pods_decide_not_the_template() {
    let mut h = Harness::new().await;
    h.setting(true);
    h.deploy(stored_with(true)).await.unwrap();
    h.roll_out();
    h.rebuild().await;
    assert!(h.observed().0);

    // Unready, mounting the plain ConfigMap in Caddy. A volume naming the
    // accepting one is not enough.
    {
        let mut cluster = h.cluster.lock().unwrap();
        let path = cluster.sts_path();
        let mut spec = cluster.objects[&path]["spec"]["template"]["spec"].clone();
        let volumes = spec["volumes"].as_array_mut().unwrap();
        volumes.push(json!({"name": "spare",
            "configMap": {"name": "queued-app-tenant-ingress-proxy"}}));
        for volume in volumes {
            if volume["name"] == "tenant-ingress-caddyfile" {
                volume["configMap"]["name"] = "queued-app-tenant-ingress".into();
            }
        }
        cluster.pod_mounts = Some("queued-app-tenant-ingress".to_string());
        cluster.set_pod(spec);
    }
    h.rebuild().await;
    assert!(!h.observed().0);
    h.finish().await;
}

#[tokio::test]
async fn silent_lookups_do_not_starve_the_others() {
    let mut h = Harness::new().await;
    h.setting(true);
    h.deploy(stored_with(true)).await.unwrap();
    h.roll_out();
    let sts_path = h.cluster.lock().unwrap().sts_path();
    for index in 0..16 {
        let id = Uuid::new_v4();
        let name = format!("extra-{index}");
        sqlx::query(
            "INSERT INTO apps (id, org_id, name, namespace, instance_id, tenant_id,
                 service_account, bootstrap_owner_pubkey_hash,
                 tenant_instance_identity_hash, domain, tee_domain, status)
             SELECT $1, org_id, $2, $2, $2, tenant_id, service_account,
                    bootstrap_owner_pubkey_hash, tenant_instance_identity_hash,
                    $2 || '.example.com', $2 || '.tee.example.com', 'running'
               FROM apps WHERE id = $3",
        )
        .bind(id)
        .bind(&name)
        .bind(h.app.id)
        .execute(&h.state.db)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO deployments (id, org_id, app_id, status, spec_snapshot)
             VALUES ($1, $2, $3, 'healthy', '{}'::jsonb)",
        )
        .bind(Uuid::new_v4())
        .bind(h.app.org_id)
        .bind(id)
        .execute(&h.state.db)
        .await
        .unwrap();
        let mut cluster = h.cluster.lock().unwrap();
        let accepting = format!("{name}-tenant-ingress-proxy");
        let mut statefulset = cluster.objects[&sts_path].clone();
        for volume in statefulset["spec"]["template"]["spec"]["volumes"]
            .as_array_mut()
            .unwrap()
        {
            if volume["name"] == "tenant-ingress-caddyfile" {
                volume["configMap"]["name"] = accepting.clone().into();
            }
        }
        let spec = statefulset["spec"]["template"]["spec"].clone();
        for (path, object) in [
            (
                format!("/apis/apps/v1/namespaces/{name}/statefulsets/{name}"),
                statefulset,
            ),
            (
                format!("/api/v1/namespaces/{name}/services/{name}"),
                json!({"apiVersion": "v1", "kind": "Service", "metadata": {"name": name},
                       "spec": {"clusterIP": "10.43.2.1", "selector": {"app": name}}}),
            ),
            (
                format!("/api/v1/namespaces/{name}/pods"),
                json!({"apiVersion": "v1", "kind": "PodList",
                       "metadata": {"resourceVersion": "1"},
                       "items": [{"apiVersion": "v1", "kind": "Pod",
                                  "metadata": {"name": "pod"}, "spec": spec}]}),
            ),
        ] {
            cluster.objects.insert(path, object);
        }
    }
    let sent = |h: &Harness| {
        h.cluster.lock().unwrap().objects[HAPROXY_CM]["data"]["haproxy.cfg"]
            .as_str()
            .unwrap()
            .matches(" send-proxy-v2")
            .count()
    };
    // A pass says how many apps it left without the header, and only then.
    let summaries = || crate::edge::UNANSWERED_SUMMARIES.with_borrow_mut(std::mem::take);
    summaries();
    h.rebuild().await;
    assert_eq!(summaries(), [] as [usize; 0]);
    // A pass that loses every write of the config still says its count.
    {
        let mut cluster = h.cluster.lock().unwrap();
        cluster.hang_next_statefulset_reads = 1;
        cluster.conflict_edge_config_writes = true;
    }
    let lost = crate::edge::reconcile_all_haproxy_routes(&h.state, Uuid::new_v4())
        .await
        .expect_err("every write of the config conflicts");
    assert!(
        matches!(
            lost,
            crate::edge::EdgeReconciliationError::Edge(crate::edge::EdgeRouteError::CasExhausted)
        ),
        "{lost}"
    );
    assert_eq!(summaries(), [1]);
    h.cluster.lock().unwrap().conflict_edge_config_writes = false;
    // A failed pass keeps its fence.
    h.drop_fences().await;
    h.cluster.lock().unwrap().hang_next_statefulset_reads = 1;
    h.rebuild().await;
    assert_eq!(summaries(), [1]);
    assert_eq!(sent(&h), 16, "every app but the silent one");

    // As many silent apps as there are lookups at once, ahead of the last one
    // on each of two passes: it is still asked.
    for _ in 0..2 {
        h.cluster.lock().unwrap().hang_next_statefulset_reads = 16;
        h.rebuild().await;
        assert_eq!(sent(&h), 1, "the app behind the silent ones");
    }

    // The count is out once the config is written, whatever the DaemonSet says.
    summaries();
    {
        let mut cluster = h.cluster.lock().unwrap();
        cluster.hang_next_statefulset_reads = 1;
        cluster.fail_daemonset_reads = true;
    }
    crate::edge::reconcile_all_haproxy_routes(&h.state, Uuid::new_v4())
        .await
        .expect_err("the DaemonSet cannot be read");
    assert_eq!(summaries(), [1]);
    h.finish().await;
}
