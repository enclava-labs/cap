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
        Some("384")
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

fn resource(container: &Container, kind: &str, name: &str) -> String {
    let resources = container.resources.as_ref().expect("container resources");
    let map = match kind {
        "requests" => resources.requests.as_ref(),
        _ => resources.limits.as_ref(),
    };
    map.and_then(|m| m.get(name))
        .unwrap_or_else(|| panic!("{} {kind}.{name}", container.name))
        .0
        .clone()
}

/// The small shape keeps guest-pulled images on an encrypted block device.
/// Kata mounts that store when the container holding `/dev/trusted_store` is
/// created, so the holder is a native sidecar listed before every other
/// container and is the only one with the device.
#[test]
fn small_app_holds_the_image_store_in_a_first_native_sidecar() {
    let manifests = generate_all_manifests(&small_app());
    let spec = pod_spec(&manifests.statefulset);

    let init_names: Vec<&str> = spec
        .init_containers
        .iter()
        .flatten()
        .map(|c| c.name.as_str())
        .collect();
    assert_eq!(init_names, ["enclava-image-store", "enclava-tools"]);

    let tools = &spec.init_containers.as_ref().unwrap()[1];
    let sidecar = &spec.init_containers.as_ref().unwrap()[0];
    assert_eq!(sidecar.restart_policy.as_deref(), Some("Always"));
    assert_eq!(tools.restart_policy, None);
    assert_eq!(sidecar.image, tools.image);
    assert_eq!(
        sidecar.command.as_deref(),
        Some(
            &[
                "/bin/sh".to_string(),
                "-c".to_string(),
                "while true; do sleep 3600; done".to_string()
            ][..]
        )
    );
    let devices = sidecar.volume_devices.as_ref().expect("volumeDevices");
    assert_eq!(devices.len(), 1);
    assert_eq!(devices[0].name, "image-store");
    assert_eq!(devices[0].device_path, "/dev/trusted_store");
    assert!(sidecar.volume_mounts.is_none());
    for (kind, name, expected) in [
        ("requests", "memory", "16Mi"),
        ("limits", "memory", "16Mi"),
        ("requests", "cpu", "50m"),
        ("limits", "cpu", "50m"),
    ] {
        assert_eq!(resource(sidecar, kind, name), expected, "{kind}.{name}");
    }
    let security = sidecar.security_context.as_ref().expect("securityContext");
    assert_eq!(security, tools.security_context.as_ref().unwrap());
    assert_eq!(security.allow_privilege_escalation, Some(false));
    assert_eq!(security.read_only_root_filesystem, Some(true));
    assert_eq!(security.run_as_user, Some(0));
    assert_eq!(security.run_as_group, Some(0));
    assert_eq!(
        security.capabilities.as_ref().and_then(|c| c.drop.clone()),
        Some(vec!["ALL".to_string()])
    );

    // Exactly one container in the whole pod carries the device.
    let holders = spec
        .init_containers
        .iter()
        .flatten()
        .chain(spec.containers.iter())
        .filter(|c| {
            c.volume_devices
                .iter()
                .flatten()
                .any(|d| d.name == "image-store" || d.device_path == "/dev/trusted_store")
        })
        .count();
    assert_eq!(holders, 1);

    // enclava-init gives up the sidecar's 50m, so the two together still
    // cost the 500m the vCPU model counts for enclava-init.
    let init = container(spec, "enclava-init");
    assert_eq!(resource(init, "limits", "cpu"), "450m");
    assert_eq!(resource(init, "requests", "cpu"), "50m");

    // A third Block claim template, fixed size, same class as the others.
    let vcts = manifests
        .statefulset
        .spec
        .as_ref()
        .and_then(|s| s.volume_claim_templates.as_ref())
        .expect("volumeClaimTemplates");
    let names: Vec<&str> = vcts
        .iter()
        .map(|v| v.metadata.name.as_deref().unwrap())
        .collect();
    assert_eq!(names, ["state", "tls-state", "image-store"]);
    let store = vcts[2].spec.as_ref().unwrap();
    assert_eq!(store.volume_mode.as_deref(), Some("Block"));
    assert_eq!(
        store.storage_class_name,
        vcts[0].spec.as_ref().unwrap().storage_class_name
    );
    assert_eq!(
        store.resources.as_ref().unwrap().requests.as_ref().unwrap()["storage"].0,
        "4Gi"
    );

    // Quota: the tenant volumes (10Gi + 2Gi in the sample app) plus the store.
    let hard = manifests
        .resource_quota
        .spec
        .as_ref()
        .and_then(|s| s.hard.as_ref())
        .expect("quota hard limits");
    assert_eq!(hard["requests.storage"].0, "16Gi");
    // 250 app + 100 + 100 sidecars + 50 init + 50 image store + 500 overhead.
    assert_eq!(hard["requests.cpu"].0, "1050m");
    // 1 app + 500 + 1000 sidecars + 450 init + 50 image store + 500 overhead:
    // what it was before the image store.
    assert_eq!(hard["limits.cpu"].0, "3500m");
}

#[test]
fn standard_app_has_no_image_store() {
    let manifests = generate_all_manifests(&sample_app());
    let spec = pod_spec(&manifests.statefulset);
    let init_names: Vec<&str> = spec
        .init_containers
        .iter()
        .flatten()
        .map(|c| c.name.as_str())
        .collect();
    assert_eq!(init_names, ["enclava-tools"]);
    assert!(
        spec.init_containers
            .iter()
            .flatten()
            .chain(spec.containers.iter())
            .all(|c| c.restart_policy.is_none()
                && c.volume_devices
                    .iter()
                    .flatten()
                    .all(|d| d.name != "image-store"))
    );
    assert_eq!(
        resource(container(spec, "enclava-init"), "limits", "cpu"),
        "500m"
    );
    let vcts = manifests
        .statefulset
        .spec
        .as_ref()
        .and_then(|s| s.volume_claim_templates.as_ref())
        .expect("volumeClaimTemplates");
    let names: Vec<&str> = vcts
        .iter()
        .map(|v| v.metadata.name.as_deref().unwrap())
        .collect();
    assert_eq!(names, ["state", "tls-state"]);
    let hard = manifests
        .resource_quota
        .spec
        .as_ref()
        .and_then(|s| s.hard.as_ref())
        .expect("quota hard limits");
    assert_eq!(hard["requests.storage"].0, "12Gi");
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
    // app 128 + sidecars 128+128 + init 128 + image store 16 + RuntimeClass
    // overhead 384 = 912Mi, the size of the VM.
    let hard = manifests
        .resource_quota
        .spec
        .as_ref()
        .and_then(|s| s.hard.as_ref())
        .expect("quota hard limits");
    assert_eq!(hard.get("requests.memory").unwrap().0, "912Mi");
    assert_eq!(hard.get("limits.memory").unwrap().0, "912Mi");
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
    // 128.5 + 128 + 128 + 128 + 16 + 384 = 912.5Mi -> 913Mi.
    assert_eq!(hard.get("requests.memory").unwrap().0, "913Mi");
}

#[test]
fn mixed_unit_storage_quota_covers_both_claims() {
    // "512Mi" TLS storage + "10Gi" app storage must not collapse to 10Gi:
    // the quota has to admit both PVCs or the second claim is rejected.
    let mut app = sample_app();
    app.storage.tls_data.size = "512Mi".to_string();
    let manifests = generate_all_manifests(&app);
    let hard = manifests
        .resource_quota
        .spec
        .as_ref()
        .and_then(|s| s.hard.as_ref())
        .expect("quota hard limits");
    assert_eq!(hard.get("requests.storage").unwrap().0, "10752Mi");

    // The small shape adds its 4Gi image-store claim to the same sum.
    let mut app = small_app();
    app.storage.tls_data.size = "512Mi".to_string();
    let manifests = generate_all_manifests(&app);
    let hard = manifests
        .resource_quota
        .spec
        .as_ref()
        .and_then(|s| s.hard.as_ref())
        .expect("quota hard limits");
    assert_eq!(hard.get("requests.storage").unwrap().0, "14848Mi");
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
        // A padded pod, one where tenant-ingress has a spare core, and the
        // largest admissible application limit.
        for (cpu, ingress_limit) in [("100m", "500m"), ("1", "1"), ("1.5", "500m")] {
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
            // Restartable init containers (native sidecars) run for the pod's
            // whole life, so their limits add to the pod's and to the sum
            // Kata sizes the VM from.
            let is_native_sidecar = |c: &&Container| c.restart_policy.as_deref() == Some("Always");
            let native_sidecars: Vec<&Container> = spec
                .init_containers
                .iter()
                .flatten()
                .filter(is_native_sidecar)
                .collect();
            let sidecar_names: Vec<&str> =
                native_sidecars.iter().map(|c| c.name.as_str()).collect();
            if memory == "128Mi" {
                assert_eq!(sidecar_names, ["enclava-image-store"], "{case}");
            } else {
                assert!(sidecar_names.is_empty(), "{case}");
            }
            let rendered_millis: u64 = spec
                .containers
                .iter()
                .chain(native_sidecars.iter().copied())
                .map(|c| millis(&cpu_limit(c)))
                .sum();
            let modelled_millis =
                shape::platform_container_cpu_limit_millis(cpu, false) + millis(cpu);
            assert_eq!(rendered_millis, modelled_millis, "{case}");

            // Kubernetes charges the RuntimeClass overhead to the quota on top
            // of the containers, so a quota short of that sum refuses the pod.
            let (rc_cpu, _) = shape::rc_overhead(shape::shape_for_app(&app));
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

            // Regular init containers run before the long-running set (but
            // alongside the native sidecars started before them) and only
            // raise the pod limit when that exceeds the long-running sum.
            let sidecar_millis: u64 = native_sidecars.iter().map(|c| millis(&cpu_limit(c))).sum();
            for init in spec
                .init_containers
                .iter()
                .flatten()
                .filter(|c| !is_native_sidecar(c))
            {
                let limit = init
                    .resources
                    .as_ref()
                    .and_then(|r| r.limits.as_ref())
                    .and_then(|l| l.get("cpu"))
                    .map(|q| millis(&q.0))
                    .unwrap_or(0);
                assert!(
                    limit + sidecar_millis <= rendered_millis,
                    "init container {}",
                    init.name
                );
            }

            assert_eq!(
                shape::snp_vm_vcpus(cpu, false),
                Some(shape::APPROVED_SNP_VM_VCPUS),
                "{case}"
            );
        }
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
