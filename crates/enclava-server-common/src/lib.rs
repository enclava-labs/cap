//! Server modules shared by the enclava-paas and enclava-ai-platform
//! servers. Both servers consume this crate by git rev instead of keeping
//! forked copies.
//!
//! Modules here must stay free of app-specific types (tables, roles, config
//! structs); anything that needs those stays forked in the consuming server.

pub mod coupons;
pub mod idempotency;
pub mod nostr_profile;
pub mod oidc;
pub mod session;
