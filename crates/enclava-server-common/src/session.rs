use sha2::{Digest, Sha256};
use thiserror::Error;

pub fn hash_opaque_token(token: &str) -> Result<String, SessionError> {
    if token.trim().is_empty() {
        return Err(SessionError::EmptyToken);
    }
    Ok(format!("sha256:{}", hash_hex(token.as_bytes())))
}

pub fn csrf_binding_hash(session_id: &str, csrf_token: &str) -> Result<String, SessionError> {
    if session_id.trim().is_empty() || csrf_token.trim().is_empty() {
        return Err(SessionError::EmptyToken);
    }
    let mut hasher = Sha256::new();
    hasher.update(session_id.as_bytes());
    hasher.update(b":");
    hasher.update(csrf_token.as_bytes());
    Ok(format!("sha256:{}", hex::encode(hasher.finalize())))
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SessionCookie {
    pub name: String,
    pub value: String,
    pub max_age_seconds: u64,
}

impl SessionCookie {
    pub fn new(
        name: impl Into<String>,
        value: impl Into<String>,
        max_age_seconds: u64,
    ) -> Result<Self, SessionError> {
        let name = name.into();
        let value = value.into();
        if name.trim().is_empty() || value.trim().is_empty() {
            return Err(SessionError::EmptyToken);
        }
        Ok(Self {
            name,
            value,
            max_age_seconds,
        })
    }

    pub fn to_set_cookie_header(&self, secure: bool) -> String {
        let secure_attribute = if secure { "; Secure" } else { "" };
        format!(
            "{}={}; Max-Age={}; Path=/; HttpOnly{}; SameSite=Lax",
            self.name, self.value, self.max_age_seconds, secure_attribute
        )
    }
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum SessionError {
    #[error("session token must not be empty")]
    EmptyToken,
}

fn hash_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opaque_session_tokens_are_hashed_and_prefixed() {
        let hash = hash_opaque_token("raw-session-token").unwrap();

        assert!(hash.starts_with("sha256:"));
        assert_ne!(hash, "raw-session-token");
        assert_eq!(hash.len(), "sha256:".len() + 64);
    }

    #[test]
    fn csrf_hash_is_bound_to_session() {
        let first = csrf_binding_hash("session-a", "csrf").unwrap();
        let second = csrf_binding_hash("session-b", "csrf").unwrap();

        assert_ne!(first, second);
    }

    #[test]
    fn session_cookie_has_security_attributes() {
        let cookie = SessionCookie::new("__Host-app", "token", 3600).unwrap();
        let header = cookie.to_set_cookie_header(true);

        assert!(header.contains("HttpOnly"));
        assert!(header.contains("Secure"));
        assert!(header.contains("SameSite=Lax"));
        assert!(header.contains("Path=/"));
        assert!(header.contains("Max-Age=3600"));
    }

    #[test]
    fn session_cookie_can_omit_secure_for_http_local_development() {
        let cookie = SessionCookie::new("app", "token", 3600).unwrap();
        let header = cookie.to_set_cookie_header(false);

        assert!(header.contains("HttpOnly"));
        assert!(!header.contains("Secure"));
        assert!(header.contains("SameSite=Lax"));
    }
}
