//! Focused coverage for shape-aware manifest rendering: a sub-512Mi
//! application memory limit selects the small workload shape, and every
//! artifact (pod, cc_init_data, quota, gateway) must agree.

use enclava_engine::manifest::cc_init_data::{self, verify_runtime_class_binding};
use enclava_engine::manifest::generate_all_manifests;
use enclava_engine::manifest::shape;
use enclava_engine::testutil::sample_app;
use k8s_openapi::api::apps::v1::StatefulSet;
use k8s_openapi::api::core::v1::{Container, PodSpec};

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
        Some("704")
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
    // Every platform container requests exactly what it can pin: the VM is
    // sized from the limits, so a lower request would under-count the pod.
    assert_eq!(
        memory_of(container(spec, "attestation-proxy")),
        ("128Mi".into(), "128Mi".into())
    );
    assert_eq!(
        memory_of(container(spec, "tenant-ingress")),
        ("128Mi".into(), "128Mi".into())
    );
    // enclava-init formats small-shape volumes with the PBKDF2 keyslot, so it
    // needs no Argon2 arena. It is a regular container alongside the app, not
    // an init container.
    assert_eq!(
        memory_of(container(spec, "enclava-init")),
        ("128Mi".into(), "128Mi".into())
    );
}

#[test]
fn only_the_standard_shape_renders_a_tenant_gateway() {
    assert!(!shape::renders_tenant_gateway(
        &generate_all_manifests(&small_app()).statefulset
    ));
    let mut standard = small_app();
    standard.resources.memory = "1Gi".to_string();
    assert!(shape::renders_tenant_gateway(
        &generate_all_manifests(&standard).statefulset
    ));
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

    // ResourceQuota agrees with the small shape, and requests equal limits:
    // app 128 + sidecars 128+128 + init 128 + RuntimeClass overhead 704 =
    // 1216Mi, the size of the VM.
    let hard = manifests
        .resource_quota
        .spec
        .as_ref()
        .and_then(|s| s.hard.as_ref())
        .expect("quota hard limits");
    assert_eq!(hard.get("requests.memory").unwrap().0, "1216Mi");
    assert_eq!(hard.get("limits.memory").unwrap().0, "1216Mi");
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
    // 128.5 + 128 + 128 + 128 + 704 = 1216.5Mi -> 1217Mi.
    assert_eq!(hard.get("requests.memory").unwrap().0, "1217Mi");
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
    // limits.memory includes shape::STANDARD_INIT_MEMORY_LIMIT (768Mi, parallel volume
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
    let cpu_limit = |c: &Container| -> String {
        c.resources
            .as_ref()
            .and_then(|r| r.limits.as_ref())
            .and_then(|l| l.get("cpu"))
            .unwrap_or_else(|| panic!("container {} must carry a cpu limit", c.name))
            .0
            .clone()
    };
    let millis = |quantity: &str| {
        shape::cpu_quantity_millis(quantity)
            .unwrap_or_else(|| panic!("unparseable cpu limit {quantity}"))
    };

    for memory in ["1Gi", "128Mi"] {
        // A padded pod, one where tenant-ingress has a spare core, the largest
        // limit the standard VM holds, and both ends of the large VM.
        for (cpu, ingress_limit, vcpus) in [
            ("100m", "500m", shape::APPROVED_SNP_VM_VCPUS),
            ("1", "1", shape::APPROVED_SNP_VM_VCPUS),
            ("1.5", "500m", shape::APPROVED_SNP_VM_VCPUS),
            ("1501m", "2", shape::LARGE_SNP_VM_VCPUS),
            ("4", "2", shape::LARGE_SNP_VM_VCPUS),
        ] {
            let mut app = sample_app();
            app.resources.memory = memory.to_string();
            app.resources.cpu = cpu.to_string();
            let manifests = generate_all_manifests(&app);
            let spec = pod_spec(&manifests.statefulset);
            let case = format!("memory={memory} cpu={cpu}");

            assert_eq!(
                cpu_limit(container(spec, "tenant-ingress")),
                ingress_limit,
                "{case}"
            );
            let rendered_millis: u64 = spec.containers.iter().map(|c| millis(&cpu_limit(c))).sum();
            let modelled_millis =
                shape::platform_container_cpu_limit_millis(cpu, false) + millis(cpu);
            assert_eq!(rendered_millis, modelled_millis, "{case}");

            // Kubernetes charges the RuntimeClass overhead to the quota on top
            // of the containers, so a quota short of that sum refuses the pod.
            let rc_overhead = app.render_inputs().rc_overhead;
            let rc_cpu = rc_overhead.cpu.as_str();
            let hard = manifests
                .resource_quota
                .spec
                .as_ref()
                .and_then(|s| s.hard.as_ref())
                .expect("quota hard limits");
            assert_eq!(
                millis(&hard["limits.cpu"].0),
                rendered_millis + millis(rc_cpu),
                "{case}"
            );

            // Regular init containers run before the long-running set and only
            // raise the pod limit when one exceeds that set's sum.
            for init in spec.init_containers.iter().flatten() {
                let limit = init
                    .resources
                    .as_ref()
                    .and_then(|r| r.limits.as_ref())
                    .and_then(|l| l.get("cpu"))
                    .map(|q| millis(&q.0))
                    .unwrap_or(0);
                assert!(limit <= rendered_millis, "init container {}", init.name);
                assert_ne!(
                    init.restart_policy.as_deref(),
                    Some("Always"),
                    "a restartable init container adds to the pod CPU limit"
                );
            }

            assert_eq!(shape::snp_vm_vcpus(cpu, false), Some(vcpus), "{case}");
        }
    }
}

/// cap#586: above what the standard VM holds, the pod is sized for eight vCPUs
/// and tenant-ingress gets two cores and 512Mi. The quota follows, and the
/// other sidecars do not change.
#[test]
fn large_vm_app_renders_padded_vm_and_larger_ingress() {
    let limit = |spec: &PodSpec, name: &str, resource: &str| {
        container(spec, name)
            .resources
            .as_ref()
            .and_then(|r| r.limits.as_ref())
            .expect("container limits")[resource]
            .0
            .clone()
    };
    let mut standard = sample_app();
    standard.resources.cpu = "1.5".to_string();
    let mut large = sample_app();
    large.resources.cpu = "2".to_string();

    let manifests = generate_all_manifests(&large);
    let annotations = manifests
        .statefulset
        .spec
        .as_ref()
        .and_then(|s| s.template.metadata.as_ref())
        .and_then(|m| m.annotations.as_ref())
        .expect("pod template annotations");
    // 2.5 baseline + (2 app + 3 platform) = 7.5, which Kata rounds to 8.
    assert_eq!(annotations[shape::KATA_DEFAULT_VCPUS_ANNOTATION], "2.5");

    let spec = pod_spec(&manifests.statefulset);
    assert_eq!(limit(spec, "tenant-ingress", "cpu"), "2");
    assert_eq!(limit(spec, "tenant-ingress", "memory"), "512Mi");
    assert_eq!(limit(spec, "attestation-proxy", "cpu"), "500m");
    assert_eq!(limit(spec, "attestation-proxy", "memory"), "256Mi");

    let memory_quota = |app| {
        let quota = generate_all_manifests(app).resource_quota;
        let hard = quota.spec.unwrap().hard.unwrap();
        shape::memory_limit_mib(&hard["limits.memory"].0).unwrap()
    };
    assert_eq!(memory_quota(&large) - memory_quota(&standard), 256.0);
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

/// Every manifest of one deployment as a single document, so two renders can
/// be compared whole.
fn rendered_bundle(app: &enclava_engine::types::ConfidentialApp) -> serde_json::Value {
    let m = generate_all_manifests(app);
    serde_json::json!({
        "namespace": m.namespace,
        "service_account": m.service_account,
        "network_policy": m.network_policy,
        "resource_quota": m.resource_quota,
        "service": m.service,
        "sni_route_configmap": m.sni_route_configmap,
        "envoy_proxy": m.envoy_proxy,
        "gateway": m.gateway,
        "tls_route": m.tls_route,
        "tee_tls_route": m.tee_tls_route,
        "bootstrap_configmap": m.bootstrap_configmap,
        "startup_configmap": m.startup_configmap,
        "ingress_configmap": m.ingress_configmap,
        "enclava_init_configmap": m.enclava_init_configmap,
        "verification_material_configmap": m.verification_material_configmap,
        "statefulset": m.statefulset,
        "kbs_owner_binding": [m.kbs_owner_binding.0, m.kbs_owner_binding.1],
    })
}

fn app_with_limit(limit: &str) -> enclava_engine::types::ConfidentialApp {
    let mut app = sample_app();
    app.resources.memory = limit.to_string();
    app
}

fn pair(request: &str, limit: &str) -> (String, String) {
    (request.to_string(), limit.to_string())
}

fn quota_of(
    manifests: &enclava_engine::manifest::GeneratedManifests,
) -> &std::collections::BTreeMap<String, k8s_openapi::apimachinery::pkg::api::resource::Quantity> {
    manifests
        .resource_quota
        .spec
        .as_ref()
        .and_then(|s| s.hard.as_ref())
        .expect("quota hard limits")
}

fn annotation<'a>(sts: &'a StatefulSet, key: &str) -> Option<&'a str> {
    sts.spec
        .as_ref()
        .and_then(|s| s.template.metadata.as_ref())
        .and_then(|m| m.annotations.as_ref())
        .and_then(|a| a.get(key))
        .map(String::as_str)
}

/// Formula 0 is the shape rule that ran before deployments recorded their
/// inputs. It is pinned value by value here, and an app that recorded nothing
/// must render the same manifests as one that recorded formula 0.
#[test]
fn legacy_render_inputs_reproduce_todays_manifests() {
    use shape::{InitMemoryProfile, RcOverhead, Recipe, RenderInputFacts, RenderInputs};

    let default_class = cc_init_data::runtime_class();
    let facts = RenderInputFacts {
        storage_profile: InitMemoryProfile::Unknown,
        image_compressed_bytes: None,
        image_bound_bytes: None,
    };
    // (limit, app request when the limit selects the small shape)
    for (limit, small_request) in [
        ("128Mi", Some("128Mi")),
        ("256Mi", Some("256Mi")),
        ("0.25Gi", Some("256Mi")),
        ("511Mi", Some("511Mi")),
        ("511.5Mi", Some("511.5Mi")),
        ("512Mi", None),
        ("1Gi", None),
        ("1.5Gi", None),
        ("2Gi", None),
        ("8Gi", None),
    ] {
        let expected = match small_request {
            Some(request) => RenderInputs {
                formula_version: 0,
                recipe: Recipe::Tuned,
                runtime_class: "kata-qemu-snp-small".to_string(),
                vm_baseline_mib: Some(704),
                app_memory_request: request.to_string(),
                sidecar_memory: pair("128Mi", "128Mi"),
                init_memory: pair("128Mi", "128Mi"),
                rc_overhead: RcOverhead {
                    cpu: "500m".to_string(),
                    memory: "704Mi".to_string(),
                },
                inputs: facts.clone(),
            },
            None => RenderInputs {
                formula_version: 0,
                recipe: Recipe::Standard,
                runtime_class: default_class.clone(),
                vm_baseline_mib: None,
                app_memory_request: "512Mi".to_string(),
                sidecar_memory: pair("128Mi", "256Mi"),
                init_memory: pair("64Mi", "768Mi"),
                rc_overhead: RcOverhead {
                    cpu: "1".to_string(),
                    memory: "4Gi".to_string(),
                },
                inputs: facts.clone(),
            },
        };
        let legacy = RenderInputs::legacy(limit, &default_class);
        assert_eq!(legacy, expected, "limit={limit}");

        let mut app = app_with_limit(limit);
        assert_eq!(app.render_inputs(), expected, "limit={limit}");
        let implicit = rendered_bundle(&app);

        // The rendered pod carries exactly those values.
        let manifests = generate_all_manifests(&app);
        let spec = pod_spec(&manifests.statefulset);
        assert_eq!(
            spec.runtime_class_name.as_deref(),
            Some(expected.runtime_class.as_str()),
            "limit={limit}"
        );
        assert_eq!(
            annotation(
                &manifests.statefulset,
                "io.katacontainers.config.hypervisor.default_memory"
            ),
            small_request.map(|_| "704"),
            "limit={limit}"
        );
        assert_eq!(
            memory_of(container(spec, "web")),
            pair(&expected.app_memory_request, limit),
            "limit={limit}"
        );
        for sidecar in ["attestation-proxy", "tenant-ingress"] {
            assert_eq!(
                memory_of(container(spec, sidecar)),
                expected.sidecar_memory,
                "limit={limit} {sidecar}"
            );
        }
        assert_eq!(
            memory_of(container(spec, "enclava-init")),
            expected.init_memory,
            "limit={limit}"
        );

        app.render = Some(legacy);
        enclava_engine::validate::validate_app(&app).expect("formula 0 inputs validate");
        assert_eq!(rendered_bundle(&app), implicit, "limit={limit}");
    }
}

/// An app whose recipe is `standard` renders, under formula 1, the manifests
/// it rendered under formula 0: recording inputs must not re-sign or resize
/// an existing standard app.
#[test]
fn standard_recipe_renders_the_same_manifests_as_formula_0() {
    use shape::{InitMemoryProfile, Recipe, RenderInputs};

    let default_class = cc_init_data::runtime_class();
    for limit in ["512Mi", "1Gi", "1.5Gi", "2Gi", "8Gi"] {
        let mut app = app_with_limit(limit);
        let legacy = rendered_bundle(&app);
        for profile in [InitMemoryProfile::Unknown, InitMemoryProfile::Pbkdf2] {
            app.render = Some(RenderInputs::v1(
                Recipe::Standard,
                profile,
                limit,
                &default_class,
            ));
            enclava_engine::validate::validate_app(&app).expect("standard inputs validate");
            assert_eq!(rendered_bundle(&app), legacy, "limit={limit}");
        }
    }
}

/// The tuned recipe at any size: the small class, its 704Mi baseline, and
/// every container requesting exactly what SNP pins for it, so the scheduler
/// and the quota see the VM's real size.
#[test]
fn tuned_render_at_1gi_and_2gi_requests_what_it_pins() {
    use shape::{InitMemoryProfile, Recipe, RenderInputs};

    let default_class = cc_init_data::runtime_class();
    for (limit, limit_mib, vm_mib) in [("1Gi", 1024u64, 2112u64), ("2Gi", 2048, 3136)] {
        let mut app = app_with_limit(limit);
        app.render = Some(RenderInputs::v1(
            Recipe::Tuned,
            InitMemoryProfile::Pbkdf2,
            limit,
            &default_class,
        ));
        enclava_engine::validate::validate_app(&app).expect("tuned inputs validate");
        let manifests = generate_all_manifests(&app);
        let spec = pod_spec(&manifests.statefulset);

        assert_eq!(
            spec.runtime_class_name.as_deref(),
            Some(shape::SMALL_RUNTIME_CLASS)
        );
        assert_eq!(
            annotation(&manifests.statefulset, "io.containerd.cri.runtime-handler"),
            Some(shape::SMALL_RUNTIME_CLASS)
        );
        assert_eq!(
            annotation(
                &manifests.statefulset,
                "io.katacontainers.config.hypervisor.default_memory"
            ),
            Some("704")
        );
        assert_eq!(memory_of(container(spec, "web")), pair(limit, limit));
        for platform in ["attestation-proxy", "tenant-ingress", "enclava-init"] {
            assert_eq!(
                memory_of(container(spec, platform)),
                pair("128Mi", "128Mi"),
                "{platform}"
            );
        }
        // VM = baseline + every container limit.
        assert_eq!(704 + limit_mib + 3 * 128, vm_mib);
        let hard = quota_of(&manifests);
        assert_eq!(hard["requests.memory"].0, format!("{vm_mib}Mi"));
        assert_eq!(hard["limits.memory"].0, format!("{vm_mib}Mi"));

        let toml = decode_cc_init_data(&manifests.statefulset);
        assert!(toml.contains("runtime_class = \"kata-qemu-snp-small\""));
        verify_runtime_class_binding(&manifests.statefulset, &app)
            .expect("the pod binds the recorded class");
        assert!(!shape::renders_tenant_gateway(&manifests.statefulset));
    }
}

/// A tuned app whose volumes may carry an Argon2id key slot keeps the 768Mi
/// enclava-init, requested in full like everything else on this recipe.
#[test]
fn tuned_render_with_unknown_storage_profile_gives_init_768mi() {
    use shape::{InitMemoryProfile, Recipe, RenderInputs};

    let mut app = app_with_limit("256Mi");
    app.render = Some(RenderInputs::v1(
        Recipe::Tuned,
        InitMemoryProfile::Unknown,
        "256Mi",
        &cc_init_data::runtime_class(),
    ));
    enclava_engine::validate::validate_app(&app).expect("tuned inputs validate");
    let manifests = generate_all_manifests(&app);
    let spec = pod_spec(&manifests.statefulset);

    assert_eq!(
        spec.runtime_class_name.as_deref(),
        Some(shape::SMALL_RUNTIME_CLASS)
    );
    assert_eq!(
        memory_of(container(spec, "enclava-init")),
        pair("768Mi", "768Mi")
    );
    assert_eq!(memory_of(container(spec, "web")), pair("256Mi", "256Mi"));
    // 704 + 256 + 128 + 128 + 768
    let hard = quota_of(&manifests);
    assert_eq!(hard["requests.memory"].0, "1984Mi");
    assert_eq!(hard["limits.memory"].0, "1984Mi");
}

/// No CPU value depends on the recipe: the same application CPU limit boots
/// the same vCPU count and carries the same container CPU on either recipe.
/// Only the class overhead in the quota differs.
#[test]
fn cpu_limit_sum_is_recipe_independent() {
    use shape::{InitMemoryProfile, Recipe, RenderInputs};

    let default_class = cc_init_data::runtime_class();
    let millis = |quantity: &str| shape::cpu_quantity_millis(quantity).expect("cpu quantity");
    let container_cpu = |manifests: &enclava_engine::manifest::GeneratedManifests| {
        pod_spec(&manifests.statefulset)
            .containers
            .iter()
            .map(|c| {
                let resources = c.resources.as_ref().expect("resources");
                (
                    c.name.clone(),
                    resources.requests.as_ref().expect("requests")["cpu"]
                        .0
                        .clone(),
                    resources.limits.as_ref().expect("limits")["cpu"].0.clone(),
                )
            })
            .collect::<Vec<_>>()
    };

    for cpu in ["250m", "0.5", "1", "1.5"] {
        let mut app = app_with_limit("1Gi");
        app.resources.cpu = cpu.to_string();
        let baseline = generate_all_manifests(&app);
        let expected_containers = container_cpu(&baseline);
        let expected_vcpus =
            annotation(&baseline.statefulset, shape::KATA_DEFAULT_VCPUS_ANNOTATION)
                .map(str::to_string);
        let expected_limit_sum: u64 = expected_containers
            .iter()
            .map(|(_, _, limit)| millis(limit))
            .sum();

        for render in [
            RenderInputs::v1(
                Recipe::Standard,
                InitMemoryProfile::Unknown,
                "1Gi",
                &default_class,
            ),
            RenderInputs::v1(
                Recipe::Tuned,
                InitMemoryProfile::Pbkdf2,
                "1Gi",
                &default_class,
            ),
            RenderInputs::v1(
                Recipe::Tuned,
                InitMemoryProfile::Unknown,
                "1Gi",
                &default_class,
            ),
        ] {
            let case = format!("cpu={cpu} recipe={}", render.recipe.as_str());
            let overhead_cpu = millis(&render.rc_overhead.cpu);
            app.render = Some(render);
            let manifests = generate_all_manifests(&app);
            assert_eq!(container_cpu(&manifests), expected_containers, "{case}");
            assert_eq!(
                annotation(&manifests.statefulset, shape::KATA_DEFAULT_VCPUS_ANNOTATION)
                    .map(str::to_string),
                expected_vcpus,
                "{case}"
            );
            assert_eq!(shape::snp_vm_vcpus(cpu, false), Some(4), "{case}");
            assert_eq!(
                millis(&quota_of(&manifests)["limits.cpu"].0),
                expected_limit_sum + overhead_cpu,
                "{case}"
            );
        }
    }
}
