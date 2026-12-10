//! Focused coverage for shape-aware manifest rendering: a sub-512Mi
//! application memory limit selects the small workload shape, and every
//! artifact (pod, cc_init_data, quota, gateway) must agree.

use enclava_engine::manifest::cc_init_data::{self, verify_runtime_class_binding};
use enclava_engine::manifest::generate_all_manifests;
use enclava_engine::manifest::shape;
use enclava_engine::testutil::sample_app;
use k8s_openapi::api::apps::v1::StatefulSet;
use k8s_openapi::api::core::v1::Container;

fn small_app() -> enclava_engine::types::ConfidentialApp {
    let mut app = sample_app();
    app.resources.memory = "128Mi".to_string();
    app
}

fn pod_spec(sts: &StatefulSet) -> &k8s_openapi::api::core::v1::PodSpec {
    sts.spec
        .as_ref()
        .and_then(|s| s.template.spec.as_ref())
        .expect("statefulset must have a pod spec")
}

fn container<'a>(spec: &'a k8s_openapi::api::core::v1::PodSpec, name: &str) -> &'a Container {
    spec.containers
        .iter()
        .find(|c| c.name == name)
        .unwrap_or_else(|| panic!("missing container {name}"))
}

fn memory_of(container: &Container) -> (String, String) {
    let resources = container.resources.as_ref().expect("container resources");
    let requests = resources.requests.as_ref().expect("requests");
    let limits = resources.limits.as_ref().expect("limits");
    (
        requests.get("memory").expect("memory request").0.clone(),
        limits.get("memory").expect("memory limit").0.clone(),
    )
}

fn decode_cc_init_data(sts: &StatefulSet) -> String {
    use base64::Engine;
    use std::io::Read;
    let annotations = sts
        .spec
        .as_ref()
        .and_then(|s| s.template.metadata.as_ref())
        .and_then(|m| m.annotations.as_ref())
        .expect("pod annotations");
    let encoded = annotations
        .get("io.katacontainers.config.hypervisor.cc_init_data")
        .expect("cc_init_data annotation");
    let compressed = base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .expect("cc_init_data is base64");
    let mut out = String::new();
    flate2::read::GzDecoder::new(&compressed[..])
        .read_to_string(&mut out)
        .expect("cc_init_data is gzip");
    out
}

#[test]
fn small_app_renders_small_pod_shape() {
    let app = small_app();
    let manifests = generate_all_manifests(&app);
    let spec = pod_spec(&manifests.statefulset);

    assert_eq!(
        spec.runtime_class_name.as_deref(),
        Some(shape::SMALL_RUNTIME_CLASS)
    );

    let annotations = manifests
        .statefulset
        .spec
        .as_ref()
        .and_then(|s| s.template.metadata.as_ref())
        .and_then(|m| m.annotations.as_ref())
        .expect("pod annotations");
    assert_eq!(
        annotations
            .get("io.katacontainers.config.hypervisor.default_memory")
            .map(String::as_str),
        Some("1536")
    );
    assert_eq!(
        annotations
            .get("io.containerd.cri.runtime-handler")
            .map(String::as_str),
        Some(shape::SMALL_RUNTIME_CLASS)
    );

    // App request lowered to the limit; limit unchanged.
    assert_eq!(
        memory_of(container(spec, "web")),
        ("128Mi".into(), "128Mi".into())
    );
    // Sidecars keep the standard budget: their claim-path working set is
    // fixed platform overhead that does not shrink with the app.
    assert_eq!(
        memory_of(container(spec, "attestation-proxy")),
        ("128Mi".into(), "256Mi".into())
    );
    assert_eq!(
        memory_of(container(spec, "tenant-ingress")),
        ("128Mi".into(), "256Mi".into())
    );
    // enclava-init keeps a fixed ceiling (Argon2 cost is not weakened); the
    // 768Mi limit covers two concurrent volume pipelines' keyslot derivations.
    // It is a regular container alongside the app, not an init container.
    let init = container(spec, "enclava-init");
    let init_resources = init.resources.as_ref().unwrap();
    assert_eq!(
        init_resources
            .limits
            .as_ref()
            .unwrap()
            .get("memory")
            .unwrap()
            .0,
        enclava_engine::manifest::shape::INIT_MEMORY_LIMIT
    );
}

#[test]
fn small_app_cross_artifact_agreement() {
    let app = small_app();
    let manifests = generate_all_manifests(&app);

    // Pod runtimeClassName == cc_init_data bound class == resolved class.
    let spec = pod_spec(&manifests.statefulset);
    let pod_class = spec.runtime_class_name.clone().unwrap();
    let resolved = shape::resolved_runtime_class(&app);
    assert_eq!(pod_class, resolved);

    let toml = decode_cc_init_data(&manifests.statefulset);
    assert!(
        toml.contains(&format!("runtime_class = \"{resolved}\"")),
        "cc_init_data must bind the resolved class, got:\n{toml}"
    );

    verify_runtime_class_binding(&manifests.statefulset, &app)
        .expect("small app must bind runtime class");

    // ResourceQuota agrees with the small shape: app request 128 + sidecars
    // 128+128 + init 64 + RuntimeClass overhead 1536 = 1984Mi requested;
    // limits 128+256+256+768+1536 = 2944Mi.
    let hard = manifests
        .resource_quota
        .spec
        .as_ref()
        .and_then(|s| s.hard.as_ref())
        .expect("quota hard limits");
    assert_eq!(hard.get("requests.memory").unwrap().0, "1984Mi");
    assert_eq!(hard.get("limits.memory").unwrap().0, "2944Mi");
}

#[test]
fn small_app_gateway_requests_and_placement() {
    let app = small_app();
    let manifests = generate_all_manifests(&app);
    let kubernetes = &manifests.envoy_proxy["spec"]["provider"]["kubernetes"];
    let deployment = &kubernetes["envoyDeployment"];
    assert_eq!(
        deployment["pod"]["nodeSelector"]["node.kubernetes.io/worker"].as_str(),
        Some("true")
    );
    // The CRD's singular `container` field carries the envoy request; the
    // shutdown-manager request rides the strategic-merge `patch` field.
    assert_eq!(
        deployment["container"]["resources"]["requests"]["memory"],
        "96Mi"
    );
    assert_eq!(
        deployment["container"]["resources"]["requests"]["cpu"],
        "100m"
    );
    assert!(deployment["container"]["resources"].get("limits").is_none());
    let patch_containers = deployment["patch"]["value"]["spec"]["template"]["spec"]["containers"]
        .as_array()
        .expect("shutdown-manager patch");
    let shutdown = patch_containers
        .iter()
        .find(|c| c["name"] == "shutdown-manager")
        .expect("shutdown-manager request patch");
    assert_eq!(shutdown["resources"]["requests"]["memory"], "32Mi");
    assert_eq!(shutdown["resources"]["requests"]["cpu"], "10m");
    assert!(shutdown["resources"].get("limits").is_none());
    assert_eq!(deployment["patch"]["type"], "StrategicMerge");
}

#[test]
fn fractional_small_limit_quota_rounds_up() {
    let mut app = small_app();
    app.resources.memory = "128.5Mi".to_string();
    let manifests = generate_all_manifests(&app);

    // The pod keeps the exact request; the quota rounds the summed total up
    // so it never admits less than the pod requests.
    let spec = pod_spec(&manifests.statefulset);
    assert_eq!(
        memory_of(container(spec, "web")),
        ("128.5Mi".into(), "128.5Mi".into())
    );
    let hard = manifests
        .resource_quota
        .spec
        .as_ref()
        .and_then(|s| s.hard.as_ref())
        .expect("quota hard limits");
    // 128.5 + 128 + 128 + 64 + 1536 = 1984.5Mi -> 1985Mi.
    assert_eq!(hard.get("requests.memory").unwrap().0, "1985Mi");
}

#[test]
fn mixed_unit_storage_quota_covers_both_claims() {
    // "512Mi" TLS storage + "10Gi" app storage must not collapse to 10Gi:
    // the quota has to admit both PVCs or the second claim is rejected.
    let mut app = small_app();
    app.storage.tls_data.size = "512Mi".to_string();
    let manifests = generate_all_manifests(&app);
    let hard = manifests
        .resource_quota
        .spec
        .as_ref()
        .and_then(|s| s.hard.as_ref())
        .expect("quota hard limits");
    assert_eq!(hard.get("requests.storage").unwrap().0, "10752Mi");
}

#[test]
fn standard_app_output_is_unchanged() {
    let app = sample_app();
    let manifests = generate_all_manifests(&app);
    let spec = pod_spec(&manifests.statefulset);

    // Deployment default class, no VM baseline annotation.
    assert_eq!(
        spec.runtime_class_name.as_deref(),
        Some(cc_init_data::runtime_class().as_str())
    );
    let annotations = manifests
        .statefulset
        .spec
        .as_ref()
        .and_then(|s| s.template.metadata.as_ref())
        .and_then(|m| m.annotations.as_ref())
        .expect("pod annotations");
    assert!(!annotations.contains_key("io.katacontainers.config.hypervisor.default_memory"));

    // Fixed 512Mi request and standard sidecar budgets.
    assert_eq!(
        memory_of(container(spec, "web")),
        ("512Mi".into(), app.resources.memory.clone())
    );
    assert_eq!(
        memory_of(container(spec, "attestation-proxy")),
        ("128Mi".into(), "256Mi".into())
    );
    assert_eq!(
        memory_of(container(spec, "tenant-ingress")),
        ("128Mi".into(), "256Mi".into())
    );

    let hard = manifests
        .resource_quota
        .spec
        .as_ref()
        .and_then(|s| s.hard.as_ref())
        .expect("quota hard limits");
    assert_eq!(hard.get("requests.memory").unwrap().0, "4928Mi");
    // limits.memory includes shape::INIT_MEMORY_LIMIT (768Mi, parallel volume
    // pipelines), up from the 512Mi that summed to 6Gi.
    assert_eq!(hard.get("limits.memory").unwrap().0, "6400Mi");

    // Standard apps do not patch the gateway deployment.
    assert!(
        manifests.envoy_proxy["spec"]["provider"]["kubernetes"]
            .get("envoyDeployment")
            .is_none()
    );

    let toml = decode_cc_init_data(&manifests.statefulset);
    assert!(toml.contains("runtime_class = \"kata-qemu-snp\""));
    verify_runtime_class_binding(&manifests.statefulset, &app)
        .expect("standard app must bind runtime class");
}

/// cap#392: the admission check derives the VM's vCPU count from the platform
/// CPU limit constants. It is only sound while those constants describe the
/// containers the pod actually carries, so a new sidecar or a changed limit
/// must fail here instead of silently shifting which application CPU limits
/// boot the approved measurement.
#[test]
fn vm_vcpu_model_matches_rendered_pod_cpu_limits() {
    for memory in ["1Gi", "128Mi"] {
        let mut app = sample_app();
        app.resources.memory = memory.to_string();
        app.resources.cpu = "1".to_string();
        let manifests = generate_all_manifests(&app);
        let spec = pod_spec(&manifests.statefulset);

        let rendered_millis: u64 = spec
            .containers
            .iter()
            .map(|c| {
                let limit = &c
                    .resources
                    .as_ref()
                    .and_then(|r| r.limits.as_ref())
                    .and_then(|l| l.get("cpu"))
                    .unwrap_or_else(|| panic!("container {} must carry a cpu limit", c.name))
                    .0;
                shape::cpu_quantity_millis(limit)
                    .unwrap_or_else(|| panic!("unparseable cpu limit {limit}"))
            })
            .sum();
        let modelled_millis = shape::platform_container_cpu_limit_millis(false)
            + shape::cpu_quantity_millis(&app.resources.cpu).unwrap();
        assert_eq!(rendered_millis, modelled_millis, "memory={memory}");

        // Regular init containers run before the long-running set and only
        // raise the pod limit when one exceeds that set's sum.
        for init in spec.init_containers.iter().flatten() {
            let limit = init
                .resources
                .as_ref()
                .and_then(|r| r.limits.as_ref())
                .and_then(|l| l.get("cpu"))
                .map(|q| shape::cpu_quantity_millis(&q.0).unwrap())
                .unwrap_or(0);
            assert!(limit <= rendered_millis, "init container {}", init.name);
            assert_ne!(
                init.restart_policy.as_deref(),
                Some("Always"),
                "a restartable init container adds to the pod CPU limit"
            );
        }

        assert_eq!(
            shape::snp_vm_vcpus(&app.resources.cpu, false),
            Some(shape::APPROVED_SNP_VM_VCPUS),
            "the default cpu limit must boot the approved vCPU count"
        );
    }
}

/// cap#392: a low application CPU limit keeps the guest at the approved vCPU
/// count through the Kata baseline annotation, and the app's CPU request
/// follows the limit down so the pod stays admissible.
#[test]
fn low_cpu_app_renders_padded_vm_and_lowered_request() {
    let mut app = sample_app();
    app.resources.cpu = "100m".to_string();
    let manifests = generate_all_manifests(&app);
    let sts = &manifests.statefulset;

    let annotations = sts
        .spec
        .as_ref()
        .and_then(|s| s.template.metadata.as_ref())
        .and_then(|m| m.annotations.as_ref())
        .expect("pod template annotations");
    // 1.9 baseline + (0.1 app + 1.5 platform) = 3.5, which Kata rounds to 4.
    assert_eq!(
        annotations
            .get(shape::KATA_DEFAULT_VCPUS_ANNOTATION)
            .map(String::as_str),
        Some("1.9")
    );

    let spec = pod_spec(sts);
    let app_container = spec
        .containers
        .iter()
        .find(|c| {
            c.resources
                .as_ref()
                .and_then(|r| r.limits.as_ref())
                .and_then(|l| l.get("cpu"))
                .is_some_and(|q| q.0 == "100m")
        })
        .expect("application container carries the 100m limit");
    let request = &app_container
        .resources
        .as_ref()
        .and_then(|r| r.requests.as_ref())
        .and_then(|r| r.get("cpu"))
        .expect("cpu request")
        .0;
    assert_eq!(request, "100m", "request must not exceed the limit");
}

#[test]
fn default_cpu_app_renders_without_vcpu_annotation() {
    let mut app = sample_app();
    app.resources.cpu = "1".to_string();
    let manifests = generate_all_manifests(&app);
    let annotations = manifests
        .statefulset
        .spec
        .as_ref()
        .and_then(|s| s.template.metadata.as_ref())
        .and_then(|m| m.annotations.as_ref())
        .expect("pod template annotations");
    assert!(
        !annotations.contains_key(shape::KATA_DEFAULT_VCPUS_ANNOTATION),
        "pods the runtime baseline already sizes correctly must render unchanged"
    );
}

/// Review on cap#394: the admission grammar accepts sub-millicore CPU limits,
/// and Kubernetes compares request against limit exactly. The request must be
/// the limit itself, and the tenant quota must cover the pod's rounded-up
/// totals rather than a truncated float sum.
#[test]
fn fractional_millicore_limits_keep_request_within_limit_and_quota() {
    for cpu in ["0.1005", "249.5m", "0.0001", "0.57", "1.0005"] {
        let mut app = sample_app();
        app.resources.cpu = cpu.to_string();
        let manifests = generate_all_manifests(&app);
        let spec = pod_spec(&manifests.statefulset);

        let quantity = |c: &Container, kind: &str| -> String {
            let resources = c.resources.as_ref().expect("container resources");
            let map = match kind {
                "requests" => resources.requests.as_ref(),
                _ => resources.limits.as_ref(),
            };
            map.and_then(|m| m.get("cpu"))
                .expect("cpu quantity")
                .0
                .clone()
        };
        let app_container = spec
            .containers
            .iter()
            .find(|c| quantity(c, "limits") == cpu)
            .unwrap_or_else(|| panic!("application container carries limit {cpu}"));
        let request = quantity(app_container, "requests");
        let below_standard = shape::cpu_quantity_millis(cpu).unwrap() <= 250 && cpu != "250m";
        if below_standard {
            assert_eq!(request, cpu, "request must equal the exact limit");
        } else {
            assert_eq!(request, "250m", "cpu={cpu}");
        }

        let hard = manifests
            .resource_quota
            .spec
            .as_ref()
            .and_then(|s| s.hard.as_ref())
            .expect("quota hard limits");
        for (kind, key) in [("requests", "requests.cpu"), ("limits", "limits.cpu")] {
            let pod_millis: u64 = spec
                .containers
                .iter()
                .map(|c| shape::cpu_quantity_millis(&quantity(c, kind)).unwrap())
                .sum();
            let quota_millis = shape::cpu_quantity_millis(&hard[key].0).unwrap();
            assert!(
                quota_millis >= pod_millis,
                "cpu={cpu}: quota {key}={} must cover the pod's {pod_millis}m",
                hard[key].0
            );
        }
    }
}

/// The signing service (enclava-labs/policy-templates) renders its own copy
/// of the pod and must produce the same `default_vcpus` annotation, or the
/// agent policy refuses the padded pod. Both repositories check their
/// implementation against this mirrored vector file, so a one-sided change
/// to the arithmetic fails here instead of at deploy time.
#[test]
fn vcpu_baseline_annotation_matches_mirrored_golden_vectors() {
    let fixture: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/cap-vm-vcpu-baseline-vectors.json"))
            .expect("golden vector fixture is valid JSON");
    let vectors = fixture["vectors"].as_array().expect("vectors array");
    assert!(!vectors.is_empty());
    for vector in vectors {
        let cpu_limit = vector["cpu_limit"].as_str().expect("cpu_limit string");
        let expected = vector["default_vcpus"].as_str();
        assert_eq!(
            shape::vm_vcpu_baseline_annotation(cpu_limit, false).as_deref(),
            expected,
            "cpu_limit={cpu_limit}"
        );
    }
}
