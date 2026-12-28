//! App HTTP health observation shared by the API, the engine and enclava-init.
//!
//! The observation is reported on its own: it never gates traffic, restarts a
//! container or changes a deployment status.

use serde::{Deserialize, Serialize};

/// Unix socket, on the runtime mount that enclava-init and tenant-ingress
/// share, where enclava-init answers with its latest sample.
pub const APP_HEALTH_REPORT_SOCKET: &str = "/run/enclava/app-health.sock";
/// Public path tenant-ingress routes to [`APP_HEALTH_REPORT_SOCKET`].
pub const APP_HEALTH_REPORT_PATH: &str = "/.well-known/confidential/app-health";
/// cc_init_data `[data]` key holding a [`SignedHealthCheck`] as JSON. The
/// customer-signed init-data hash covers it; readers that do not know the key
/// ignore it.
pub const APP_HEALTH_CLAIM: &str = "app_health_json";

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

/// Everything the guest needs to make the request. Field order is the byte
/// order of the signed claim: do not reorder.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedHealthCheck {
    /// The app's platform hostname, sent as `Host`.
    pub host: String,
    pub interval_seconds: u32,
    pub path: String,
    /// The app port on loopback.
    pub port: u16,
    pub timeout_seconds: u32,
}

impl SignedHealthCheck {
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
