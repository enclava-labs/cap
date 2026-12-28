use enclava_engine::manifest::DEPLOYMENT_ID_LABEL;
use enclava_engine::manifest::generate_all_manifests;
use enclava_engine::manifest::verification_material::{APP_LABEL, configmap_name, labels};
use enclava_engine::testutil::sample_app;
use enclava_engine::validate::{ValidationError, validate_app};

#[test]
fn verification_material_is_mounted_only_into_proxy() {
    let mut app = sample_app();
    app.attestation.verification_material = Some(vec![7; 716_800]);
    validate_app(&app).unwrap();
    let manifests = generate_all_manifests(&app);
    let configmap = manifests.verification_material_configmap.unwrap();
    assert_eq!(
        configmap.metadata.name.as_deref(),
        Some(
            enclava_engine::manifest::verification_material::configmap_name(
                "test-app",
                app.deployment_id
            )
            .as_str()
        )
    );
    assert_eq!(
        configmap.binary_data.unwrap()["verification-material.ce"].0,
        vec![7; 716_800]
    );

    let pod = manifests.statefulset.spec.unwrap().template.spec.unwrap();
    let proxy = pod
        .containers
        .iter()
        .find(|container| container.name == "attestation-proxy")
        .unwrap();
    let proxy_mounts = proxy.volume_mounts.as_ref().unwrap();
    assert!(proxy_mounts.iter().any(|mount| {
        mount.name == "verification-material"
            && mount.mount_path == "/etc/enclava-verification"
            && mount.read_only == Some(true)
    }));
    assert!(
        proxy_mounts
            .iter()
            .all(|mount| mount.name != "tls-state-mount")
    );
    assert!(proxy.env.as_ref().unwrap().iter().any(|variable| {
        variable.name == "PROOF_TLS_CERT_PATH"
            && variable.value.as_deref() == Some("/run/enclava/public-tls/certificates/tls.crt")
    }));
    assert!(
        pod.containers
            .iter()
            .filter(|container| container.name != "attestation-proxy")
            .all(
                |container| container.volume_mounts.as_ref().is_none_or(|mounts| mounts
                    .iter()
                    .all(|mount| mount.name != "verification-material"))
            )
    );
}

#[test]
fn oversized_verification_material_is_rejected() {
    let mut app = sample_app();
    app.attestation.verification_material = Some(vec![0; 716_801]);
    assert!(matches!(
        validate_app(&app),
        Err(ValidationError::VerificationMaterialTooLarge)
    ));
}

/// cap#546 (A1): the material ConfigMap is named per deployment generation,
/// so a redeploy that fails at its last step cannot overwrite the material
/// the previous generation's pod is serving.
#[test]
fn verification_material_configmap_is_generation_named() {
    let mut app = sample_app();
    app.attestation.verification_material = Some(vec![7; 716_800]);
    validate_app(&app).unwrap();
    let configmap = generate_all_manifests(&app)
        .verification_material_configmap
        .unwrap();
    assert_eq!(
        configmap.metadata.name.as_deref(),
        Some(configmap_name("test-app", app.deployment_id).as_str())
    );
    assert_eq!(
        configmap.metadata.name.as_deref(),
        Some(format!("test-app-verification-{}", app.deployment_id).as_str())
    );
    // The sweep selects by these labels, never by a name-prefix guess.
    assert_eq!(configmap.metadata.labels, Some(labels(&app)));
    assert_eq!(
        configmap
            .metadata
            .labels
            .as_ref()
            .and_then(|labels| labels.get(APP_LABEL)),
        Some(&"test-app".to_string())
    );
    assert_eq!(
        configmap
            .metadata
            .labels
            .as_ref()
            .and_then(|labels| labels.get(DEPLOYMENT_ID_LABEL)),
        Some(&app.deployment_id.to_string())
    );
    assert_eq!(configmap.metadata.namespace, Some(app.namespace.clone()));
    // A4: the data key and the material bytes are unchanged.
    assert_eq!(
        configmap.binary_data.unwrap()["verification-material.ce"].0,
        vec![7; 716_800]
    );
}

/// cap#546 (A1 + A1b): the StatefulSet pod template references THIS
/// generation's ConfigMap by its exact name. The key is the APPLYING
/// deployment's id, so a rollback — a new deployment row bound to an older
/// artifact's material — renders its own ConfigMap and its own volume.
#[test]
fn statefulset_volume_references_the_generation_material() {
    let mut first = sample_app();
    first.attestation.verification_material = Some(vec![7; 716_800]);
    validate_app(&first).unwrap();
    let first_manifests = generate_all_manifests(&first);
    let first_volume = |manifests: &enclava_engine::manifest::GeneratedManifests| {
        manifests
            .statefulset
            .clone()
            .spec
            .unwrap()
            .template
            .spec
            .unwrap()
            .volumes
            .unwrap()
            .into_iter()
            .find(|volume| volume.name == "verification-material")
            .unwrap()
            .config_map
            .unwrap()
            .name
    };
    assert_eq!(
        first_volume(&first_manifests),
        configmap_name("test-app", first.deployment_id)
    );
    assert_eq!(
        first_manifests
            .verification_material_configmap
            .as_ref()
            .unwrap()
            .metadata
            .name,
        Some(first_volume(&first_manifests))
    );

    // A rollback: a NEW deployment id carrying the OLDER artifact's material.
    let mut rollback = first.clone();
    rollback.deployment_id = uuid::Uuid::new_v4();
    let rollback_manifests = generate_all_manifests(&rollback);
    assert_ne!(rollback.deployment_id, first.deployment_id);
    assert_eq!(
        first_volume(&rollback_manifests),
        configmap_name("test-app", rollback.deployment_id),
        "the rollback's pod must reference the ROLLBACK's ConfigMap"
    );
    assert_ne!(
        first_volume(&rollback_manifests),
        first_volume(&first_manifests),
        "generation 1's ConfigMap is never the rollback pod's volume"
    );
    assert_eq!(
        rollback_manifests
            .verification_material_configmap
            .as_ref()
            .unwrap()
            .binary_data
            .as_ref()
            .unwrap()["verification-material.ce"]
            .0,
        vec![7; 716_800],
        "the rollback's ConfigMap carries generation 1's material"
    );
    // A4: the proxy mount path is unchanged.
    let proxy = rollback_manifests
        .statefulset
        .spec
        .unwrap()
        .template
        .spec
        .unwrap()
        .containers
        .into_iter()
        .find(|container| container.name == "attestation-proxy")
        .unwrap();
    assert!(proxy.volume_mounts.unwrap().iter().any(|mount| {
        mount.name == "verification-material" && mount.mount_path == "/etc/enclava-verification"
    }));
}
