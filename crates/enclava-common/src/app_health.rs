//! App HTTP health observation shared by the API, the engine and enclava-init.
//!
//! The observation is reported on its own: it never gates traffic, restarts a
//! container or changes a deployment status.

use serde::{Deserialize, Serialize};

/// Loopback port where enclava-init answers with its latest sample.
pub const APP_HEALTH_REPORT_PORT: u16 = 8083;
/// Public path tenant-ingress routes to [`APP_HEALTH_REPORT_PORT`].
pub const APP_HEALTH_REPORT_PATH: &str = "/.well-known/confidential/app-health";

/// The `[health]` settings of an app.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthCheck {
    pub path: String,
    pub interval_seconds: u32,
    pub timeout_seconds: u32,
}

impl HealthCheck {
    pub fn validate(&self) -> Result<(), &'static str> {
        if !self.path.starts_with('/')
            || self.path.len() > 256
            || !self.path.bytes().all(|b| b.is_ascii_graphic() && b != b'#')
        {
            return Err(
                "health path must start with '/' and be at most 256 visible ASCII characters without '#'",
            );
        }
        if !(5..=3600).contains(&self.interval_seconds) {
            return Err("health interval must be between 5 and 3600 seconds");
        }
        if !(1..=60).contains(&self.timeout_seconds) || self.timeout_seconds > self.interval_seconds
        {
            return Err(
                "health timeout must be between 1 and 60 seconds and not exceed the interval",
            );
        }
        Ok(())
    }
}

/// The `[health]` table of enclava-init's config.toml.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct GuestHealthConfig {
    /// The app port on loopback.
    pub port: u16,
    /// The app's public hostname, sent as `Host`.
    pub host: String,
    pub path: String,
    pub interval_seconds: u32,
    pub timeout_seconds: u32,
    /// The deployment this guest was rendered for, echoed in every sample.
    pub deployment_id: String,
}

impl GuestHealthConfig {
    pub fn check(&self) -> HealthCheck {
        HealthCheck {
            path: self.path.clone(),
            interval_seconds: self.interval_seconds,
            timeout_seconds: self.timeout_seconds,
        }
    }
}

/// The latest result as enclava-init reports it. No response body or header is
/// ever part of it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthSample {
    pub deployment_id: String,
    pub passing: bool,
    /// Absent when no HTTP status line arrived (refused, timed out).
    pub status_code: Option<u16>,
    /// Age rather than a timestamp, so guest and API clocks need not agree.
    pub age_seconds: u64,
}
