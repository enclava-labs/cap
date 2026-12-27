//! StatefulSet assembly: combines containers, volumes, annotations, and VCTs.

use k8s_openapi::api::apps::v1::{
    StatefulSet, StatefulSetPersistentVolumeClaimRetentionPolicy, StatefulSetSpec,
};
use k8s_openapi::api::core::v1::{
    PodDNSConfig, PodDNSConfigOption, PodSecurityContext, PodSpec, PodTemplateSpec,
};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::{LabelSelector, ObjectMeta};
use std::collections::BTreeMap;

use crate::manifest::cc_init_data;
use crate::manifest::containers::{
    build_app_container, build_attestation_proxy_container, build_caddy_container,
    build_enclava_init_container, build_enclava_tools_init_container, build_image_store_container,
    legacy_bootstrap_enabled,
};
use crate::manifest::volumes::{build_volume_claim_templates, build_volumes, logs_volume_included};
use crate::types::ConfidentialApp;

pub fn generate_statefulset(app: &ConfidentialApp) -> StatefulSet {
    let mut cc_init_data_options = cc_init_data::CcInitDataOptions::from_env();
    // The RuntimeClass is a per-app function of the signed memory limit; bind
    // the resolved value into cc_init_data so the descriptor's expected hash
    // covers exactly what the pod runs under.
    cc_init_data_options.runtime_class = crate::manifest::shape::resolved_runtime_class(app);
    let runtime_class = cc_init_data_options.runtime_class.clone();
    let kbs_url = cc_init_data_options.kbs_url.clone();
    let (cc_init_data_encoded, cc_init_data_hash) =
        cc_init_data::compute_cc_init_data_with_options(app, &cc_init_data_options);

    let mut pod_labels = BTreeMap::new();
    pod_labels.insert("app".to_string(), app.name.clone());
    pod_labels.insert(
        crate::manifest::DEPLOYMENT_ID_LABEL.to_string(),
        app.deployment_id.to_string(),
    );

    let mut annotations = BTreeMap::new();
    annotations.insert(
        "io.containerd.cri.runtime-handler".to_string(),
        runtime_class.clone(),
    );
    annotations.insert(
        "io.katacontainers.config.hypervisor.kernel_params".to_string(),
        format!("agent.aa_kbc_params=cc_kbc::{kbs_url} agent.guest_components_rest_api=all"),
    );
    annotations.insert(
        "io.katacontainers.config.hypervisor.cc_init_data".to_string(),
        cc_init_data_encoded.clone(),
    );
    annotations.insert(
        "io.katacontainers.config.runtime.cc_init_data".to_string(),
        cc_init_data_encoded,
    );
    annotations.insert(
        "storage.enclava.dev/secure-pv-init-data-sha256".to_string(),
        cc_init_data_hash,
    );
    annotations.insert(
        crate::types::TENANT_INSTANCE_ANNOTATION.to_string(),
        app.name.clone(),
    );
    if let Some(baseline) = crate::manifest::shape::vm_baseline_annotation(&app.resources.memory) {
        annotations.insert(
            "io.katacontainers.config.hypervisor.default_memory".to_string(),
            baseline,
        );
    }

    let legacy = legacy_bootstrap_enabled();
    // cap#392: a low CPU limit must not shrink the guest below the vCPU
    // count whose launch measurement is approved. The simulated dev class is
    // not measured and its handler does not allow-list the annotation.
    if runtime_class != cc_init_data::COCO_DEV_RUNTIME_CLASS
        && let Some(baseline) =
            crate::manifest::shape::vm_vcpu_baseline_annotation(&app.resources.cpu, legacy)
    {
        annotations.insert(
            crate::manifest::shape::KATA_DEFAULT_VCPUS_ANNOTATION.to_string(),
            baseline,
        );
    }

    let mut node_selector = BTreeMap::new();
    node_selector.insert(
        "katacontainers.io/kata-runtime".to_string(),
        "true".to_string(),
    );
    node_selector.insert("node.kubernetes.io/worker".to_string(), "true".to_string());

    let mut selector_labels = BTreeMap::new();
    selector_labels.insert("app".to_string(), app.name.clone());

    let mut sts_labels = BTreeMap::new();
    sts_labels.insert(
        "app.kubernetes.io/managed-by".to_string(),
        "enclava-platform".to_string(),
    );
    sts_labels.insert("app".to_string(), app.name.clone());

    // Stateful Kata SEV-SNP pods must not gate workload creation through
    // initContainers. Live validation showed the reliable contract is to start
    // all long-running containers together, let app/caddy wait under
    // `enclava-wait-exec`, then have enclava-init open LUKS and mark ready.
    // Customer workload images are therefore required to include
    // /usr/local/bin/enclava-wait-exec.
    let (init_containers, containers) = if legacy {
        (
            None,
            vec![
                build_app_container(app),
                build_attestation_proxy_container(app),
                build_caddy_container(app),
            ],
        )
    } else {
        let containers = vec![
            build_app_container(app),
            build_attestation_proxy_container(app),
            build_caddy_container(app),
            build_enclava_init_container(app),
        ];
        let mut init_containers = Vec::new();
        // First, before enclava-tools: every image has to be pulled after
        // the image store is mounted, or the store hides it.
        if crate::manifest::shape::renders_image_store(
            crate::manifest::shape::shape_for_app(app),
            legacy,
        ) {
            init_containers.push(build_image_store_container());
        }
        init_containers.push(build_enclava_tools_init_container(logs_volume_included(
            app,
        )));
        (Some(init_containers), containers)
    };

    let volumes = build_volumes(app);
    let volume_claim_templates = build_volume_claim_templates(app);

    StatefulSet {
        metadata: ObjectMeta {
            name: Some(app.name.clone()),
            namespace: Some(app.namespace.clone()),
            labels: Some(sts_labels),
            ..Default::default()
        },
        spec: Some(StatefulSetSpec {
            service_name: Some(app.name.clone()),
            replicas: Some(1),
            persistent_volume_claim_retention_policy: Some(
                StatefulSetPersistentVolumeClaimRetentionPolicy {
                    when_deleted: Some("Retain".to_string()),
                    when_scaled: Some("Retain".to_string()),
                },
            ),
            selector: LabelSelector {
                match_labels: Some(selector_labels),
                ..Default::default()
            },
            template: PodTemplateSpec {
                metadata: Some(ObjectMeta {
                    labels: Some(pod_labels),
                    annotations: Some(annotations),
                    ..Default::default()
                }),
                spec: Some(PodSpec {
                    runtime_class_name: Some(runtime_class),
                    service_account_name: Some(app.service_account.clone()),
                    automount_service_account_token: Some(false),
                    enable_service_links: Some(false),
                    dns_config: Some(PodDNSConfig {
                        options: Some(vec![PodDNSConfigOption {
                            name: Some("ndots".to_string()),
                            value: Some("2".to_string()),
                        }]),
                        ..Default::default()
                    }),
                    share_process_namespace: Some(true),
                    node_selector: Some(node_selector),
                    security_context: Some(PodSecurityContext {
                        fs_group: Some(10001),
                        fs_group_change_policy: Some("OnRootMismatch".to_string()),
                        // Contract v1 (policy-templates#23): the descriptor's
                        // DECLARED list when present, else the platform
                        // baseline. Pod-level only — genpolicy 4.3.1 rejects
                        // container-level supplementalGroups, and fsGroup
                        // and the container-level runAsUser/runAsGroup
                        // profiles stay untouched.
                        supplemental_groups: Some(
                            app.pod_supplemental_groups
                                .clone()
                                .unwrap_or_else(|| vec![0, 6]),
                        ),
                        ..Default::default()
                    }),
                    init_containers,
                    containers,
                    volumes: Some(volumes),
                    ..Default::default()
                }),
            },
            volume_claim_templates: Some(volume_claim_templates),
            ..Default::default()
        }),
        ..Default::default()
    }
}
