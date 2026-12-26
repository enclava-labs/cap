use std::collections::BTreeMap;

use k8s_openapi::ByteString;
use k8s_openapi::api::core::v1::ConfigMap;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;

use crate::types::ConfidentialApp;

pub const MAX_BYTES: usize = 716_800;
pub const FILE_NAME: &str = "verification-material.ce";

/// Label every generation's material ConfigMap carries with the app's
/// name, so a sweep can select them without guessing at name prefixes.
pub const APP_LABEL: &str = "app";

/// Name of the verification-material ConfigMap of ONE deployment
/// generation: `{app}-verification-{deployment id}`.
///
/// The material is keyed on the APPLYING deployment's id — never on the
/// artifact deployment a rollback is bound to — because the StatefulSet pod
/// template references this exact name, and the renderer stamps the applying
/// deployment's id (`ConfidentialApp::deployment_id`). A rollback is a new
/// deployment row and so gets its own ConfigMap carrying the older artifact's
/// material. A failed redeploy leaves the previous generation's pod serving
/// its own, unchanged ConfigMap instead of material no TEE was launched with
/// (cap#546).
pub fn configmap_name(app_name: &str, deployment_id: uuid::Uuid) -> String {
    format!("{app_name}-verification-{deployment_id}")
}

/// The labels every generation's material ConfigMap carries.
pub fn labels(app: &ConfidentialApp) -> BTreeMap<String, String> {
    BTreeMap::from([
        (APP_LABEL.to_string(), app.name.clone()),
        (
            crate::manifest::DEPLOYMENT_ID_LABEL.to_string(),
            app.deployment_id.to_string(),
        ),
    ])
}

pub fn generate(app: &ConfidentialApp) -> Option<ConfigMap> {
    let material = app.attestation.verification_material.as_ref()?;
    assert!(
        material.len() <= MAX_BYTES,
        "verification material exceeds 700 KiB"
    );
    Some(ConfigMap {
        metadata: ObjectMeta {
            name: Some(configmap_name(&app.name, app.deployment_id)),
            namespace: Some(app.namespace.clone()),
            labels: Some(labels(app)),
            ..Default::default()
        },
        binary_data: Some(BTreeMap::from([(
            FILE_NAME.to_string(),
            ByteString(material.clone()),
        )])),
        ..Default::default()
    })
}
