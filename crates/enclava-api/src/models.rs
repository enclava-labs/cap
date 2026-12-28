use chrono::{DateTime, Utc};
use enclava_engine::types::EgressRule;
use serde::{Deserialize, Serialize};
use sqlx::types::Json;
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, sqlx::Type)]
#[sqlx(type_name = "provider_enum", rename_all = "lowercase")]
#[serde(rename_all = "lowercase")]
pub enum Provider {
    Email,
    Nostr,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, sqlx::Type)]
#[sqlx(type_name = "role_enum", rename_all = "lowercase")]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Owner,
    Admin,
    Member,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, sqlx::Type)]
#[sqlx(type_name = "unlock_enum", rename_all = "lowercase")]
#[serde(rename_all = "lowercase")]
pub enum UnlockMode {
    Auto,
    Password,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, sqlx::Type)]
#[sqlx(type_name = "app_status_enum", rename_all = "lowercase")]
#[serde(rename_all = "lowercase")]
pub enum AppStatus {
    Creating,
    Running,
    Stopped,
    Failed,
    Deleting,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, sqlx::Type)]
#[sqlx(type_name = "trigger_enum", rename_all = "lowercase")]
#[serde(rename_all = "lowercase")]
pub enum Trigger {
    Api,
    Cli,
    Rollback,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, sqlx::Type)]
#[sqlx(type_name = "deploy_status_enum", rename_all = "lowercase")]
#[serde(rename_all = "lowercase")]
pub enum DeployStatus {
    Pending,
    Applying,
    Watching,
    Healthy,
    Failed,
    #[serde(rename = "rolled_back")]
    #[sqlx(rename = "rolled_back")]
    RolledBack,
}

// Wire/database spellings. API responses must use these rather than the
// `Debug` name, which silently diverges for multi-word variants
// (`RolledBack` would render as `rolledback`, not `rolled_back`).
impl Role {
    pub const fn as_str(self) -> &'static str {
        match self {
            Role::Owner => "owner",
            Role::Admin => "admin",
            Role::Member => "member",
        }
    }
}

impl UnlockMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            UnlockMode::Auto => "auto",
            UnlockMode::Password => "password",
        }
    }
}

impl AppStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            AppStatus::Creating => "creating",
            AppStatus::Running => "running",
            AppStatus::Stopped => "stopped",
            AppStatus::Failed => "failed",
            AppStatus::Deleting => "deleting",
        }
    }
}

impl Trigger {
    pub const fn as_str(self) -> &'static str {
        match self {
            Trigger::Api => "api",
            Trigger::Cli => "cli",
            Trigger::Rollback => "rollback",
        }
    }
}

impl DeployStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            DeployStatus::Pending => "pending",
            DeployStatus::Applying => "applying",
            DeployStatus::Watching => "watching",
            DeployStatus::Healthy => "healthy",
            DeployStatus::Failed => "failed",
            DeployStatus::RolledBack => "rolled_back",
        }
    }
}

#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct Organization {
    pub id: Uuid,
    pub name: String,
    pub display_name: Option<String>,
    pub entitlement_class: String,
    pub is_personal: bool,
    pub cust_slug: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct User {
    pub id: Uuid,
    pub display_name: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct UserIdentity {
    pub id: Uuid,
    pub user_id: Uuid,
    pub provider: Provider,
    pub identifier: String,
    pub credential_hash: Option<String>,
    pub is_primary: bool,
    pub verified_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct Membership {
    pub user_id: Uuid,
    pub org_id: Uuid,
    pub role: Role,
    pub created_at: DateTime<Utc>,
    pub removed_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow)]
pub struct App {
    pub id: Uuid,
    pub org_id: Uuid,
    pub name: String,
    pub namespace: String,
    pub instance_id: String,
    pub tenant_id: String,
    pub service_account: String,
    pub bootstrap_owner_pubkey_hash: String,
    pub tenant_instance_identity_hash: String,
    pub unlock_mode: UnlockMode,
    pub domain: String,
    pub tee_domain: Option<String>,
    pub custom_domain: Option<String>,
    pub status: AppStatus,
    pub signer_identity_subject: Option<String>,
    pub signer_identity_issuer: Option<String>,
    pub signer_identity_set_at: Option<DateTime<Utc>>,
    // Live authority metadata must not alter persisted deployment payload hashes.
    #[serde(skip)]
    pub signer_rotation_generation: i64,
    pub source_provider: Option<String>,
    pub source_repository: Option<String>,
    pub egress_allowlist: Json<Vec<EgressRule>>,
    pub egress_mode: String,
    /// Skipped when absent so existing deployment payload hashes do not move.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub health_check: Option<Json<enclava_common::app_health::HealthCheck>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, sqlx::FromRow)]
pub struct AppContainer {
    pub id: Uuid,
    pub app_id: Uuid,
    pub name: String,
    pub image_ref: String,
    pub image_digest: Option<String>,
    pub port: Option<i32>,
    pub command: Option<String>,
    pub storage_paths: Option<Vec<String>>,
    pub workload_security_profile: Option<String>,
    pub is_primary: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, sqlx::FromRow)]
pub struct AppResources {
    pub app_id: Uuid,
    pub cpu_limit: String,
    pub memory_limit: String,
    pub app_data_size: String,
    pub tls_data_size: String,
}

#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct Deployment {
    pub id: Uuid,
    pub org_id: Option<Uuid>,
    pub app_id: Uuid,
    pub trigger: Trigger,
    pub status: DeployStatus,
    pub spec_snapshot: serde_json::Value,
    pub manifest_hash: Option<String>,
    pub image_digest: Option<String>,
    pub error_message: Option<String>,
    pub created_at: DateTime<Utc>,
    pub completed_at: Option<DateTime<Utc>>,
    pub cosign_verified: bool,
    pub provenance_attestation: Option<serde_json::Value>,
    pub sbom: Option<serde_json::Value>,
    pub external_id: Option<String>,
    pub source_provider: Option<String>,
    pub source_repository: Option<String>,
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct ApiKey {
    pub id: Uuid,
    pub org_id: Uuid,
    pub created_by: Uuid,
    pub key_hash: String,
    pub key_prefix: String,
    pub name: String,
    pub scopes: Vec<String>,
    pub last_used_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub expires_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct ConfigMetadata {
    pub id: Uuid,
    pub app_id: Uuid,
    pub key_name: String,
    pub updated_at: DateTime<Utc>,
    pub created_at: DateTime<Utc>,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// cap#402: the CLI classifies template-deployment rows by status, so a
    /// new CAP deploy status must reach the pinned vocabulary fixture and the
    /// CLI classifier sets together. This test pins the enum against the
    /// fixture; `deployment_status_vocabulary_stays_classified` in enclava-cli
    /// pins the fixture against the classifier.
    #[test]
    fn deploy_status_vocabulary_is_pinned_against_the_cli_fixture() {
        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../../enclava-cli/tests/fixtures/template_deployment_status_vocabulary.json"
        ))
        .expect("the pinned status vocabulary fixture parses");
        let statuses = fixture["statuses"]
            .as_array()
            .expect("the fixture lists statuses");
        for (variant, class) in [
            (DeployStatus::Pending, "in_flight"),
            (DeployStatus::Applying, "in_flight"),
            (DeployStatus::Watching, "in_flight"),
            (DeployStatus::Healthy, "terminal"),
            (DeployStatus::Failed, "terminal"),
            (DeployStatus::RolledBack, "terminal"),
        ] {
            let name = serde_json::to_value(variant).expect("status serializes");
            let name = name.as_str().expect("status serializes to a string");
            let entry = statuses
                .iter()
                .find(|entry| entry["status"].as_str() == Some(name))
                .unwrap_or_else(|| {
                    panic!("deploy status `{name}` is not pinned in the vocabulary fixture")
                });
            assert_eq!(
                entry["class"].as_str(),
                Some(class),
                "deploy status `{name}` classification drifted"
            );
        }
    }

    /// `as_str()` is what the API puts on the wire; serde is what the same
    /// enums serialize to everywhere else. They must not diverge.
    #[test]
    fn as_str_matches_the_serde_spelling_for_every_variant() {
        fn serde_name<T: Serialize>(value: T) -> String {
            serde_json::to_value(value)
                .expect("enum serializes")
                .as_str()
                .expect("enum serializes to a string")
                .to_string()
        }

        for role in [Role::Owner, Role::Admin, Role::Member] {
            assert_eq!(role.as_str(), serde_name(role));
        }
        for mode in [UnlockMode::Auto, UnlockMode::Password] {
            assert_eq!(mode.as_str(), serde_name(mode));
        }
        for status in [
            AppStatus::Creating,
            AppStatus::Running,
            AppStatus::Stopped,
            AppStatus::Failed,
            AppStatus::Deleting,
        ] {
            assert_eq!(status.as_str(), serde_name(status));
        }
        for trigger in [Trigger::Api, Trigger::Cli, Trigger::Rollback] {
            assert_eq!(trigger.as_str(), serde_name(trigger));
        }
        for status in [
            DeployStatus::Pending,
            DeployStatus::Applying,
            DeployStatus::Watching,
            DeployStatus::Healthy,
            DeployStatus::Failed,
            DeployStatus::RolledBack,
        ] {
            assert_eq!(status.as_str(), serde_name(status));
        }
        assert_eq!(DeployStatus::RolledBack.as_str(), "rolled_back");
    }
}
