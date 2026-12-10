use std::collections::HashMap;

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use hmac::{Hmac, Mac};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use thiserror::Error;
use url::Url;

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Error, Eq, PartialEq)]
pub enum OidcError {
    #[error("PKCE verifier must be 43-128 characters of RFC 7636 unreserved text")]
    InvalidPkceVerifier,
    #[error("OIDC state must not be empty")]
    EmptyState,
    #[error("OIDC nonce must not be empty")]
    EmptyNonce,
    #[error("OIDC auth transaction already exists")]
    DuplicateState,
    #[error("OIDC auth transaction was not found")]
    TransactionNotFound,
    #[error("OIDC auth transaction expired")]
    TransactionExpired,
    #[error("OIDC auth transaction was already consumed")]
    TransactionConsumed,
    #[error("OIDC nonce mismatch")]
    NonceMismatch,
    #[error("JWKS key was not found")]
    JwkNotFound,
    #[error("ID token issuer mismatch")]
    IssuerMismatch,
    #[error("ID token audience mismatch")]
    AudienceMismatch,
    #[error("ID token subject is missing")]
    MissingSubject,
    #[error("ID token is expired")]
    TokenExpired,
    #[error("ID token is not valid yet")]
    TokenNotYetValid,
    #[error("ID token authentication time is missing")]
    MissingAuthenticationTime,
    #[error("ID token authentication time is stale")]
    AuthenticationTooOld,
    #[error("ID token authentication time is in the future")]
    AuthenticationTimeInFuture,
    #[error("OIDC profile is missing email")]
    MissingEmail,
    #[error("OIDC userinfo subject mismatch")]
    UserInfoSubjectMismatch,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PkcePair {
    pub verifier: String,
    pub challenge: String,
}

impl PkcePair {
    pub fn from_verifier(verifier: impl Into<String>) -> Result<Self, OidcError> {
        let verifier = verifier.into();
        let challenge = pkce_s256_challenge(&verifier)?;
        Ok(Self {
            verifier,
            challenge,
        })
    }
}

pub fn pkce_s256_challenge(verifier: &str) -> Result<String, OidcError> {
    if !is_valid_pkce_verifier(verifier) {
        return Err(OidcError::InvalidPkceVerifier);
    }
    let digest = Sha256::digest(verifier.as_bytes());
    Ok(URL_SAFE_NO_PAD.encode(digest))
}

fn is_valid_pkce_verifier(value: &str) -> bool {
    (43..=128).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~'))
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthorizationRequest {
    pub authorization_url: Url,
    pub state_hash: String,
    pub nonce_hash: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OidcClientConfig {
    pub issuer: String,
    pub authorization_endpoint: Url,
    pub client_id: String,
    pub redirect_uri: Url,
    pub scopes: Vec<String>,
}

impl OidcClientConfig {
    pub fn authorization_request(
        &self,
        state: &str,
        nonce: &str,
        pkce_challenge: &str,
    ) -> Result<AuthorizationRequest, OidcError> {
        validate_secret("state", state)?;
        validate_secret("nonce", nonce)?;

        let mut authorization_url = self.authorization_endpoint.clone();
        authorization_url
            .query_pairs_mut()
            .append_pair("response_type", "code")
            .append_pair("client_id", &self.client_id)
            .append_pair("redirect_uri", self.redirect_uri.as_str())
            .append_pair("scope", &self.scopes.join(" "))
            .append_pair("state", state)
            .append_pair("nonce", nonce)
            .append_pair("code_challenge", pkce_challenge)
            .append_pair("code_challenge_method", "S256");

        Ok(AuthorizationRequest {
            authorization_url,
            state_hash: hash_secret(state)?,
            nonce_hash: hash_secret(nonce)?,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OidcAuthTransaction {
    pub state_hash: String,
    pub nonce_hash: String,
    pub pkce_verifier_ciphertext: Vec<u8>,
    pub kek_version: u32,
    pub redirect_after: Option<String>,
    pub expires_at_epoch: u64,
    pub consumed_at_epoch: Option<u64>,
}

impl OidcAuthTransaction {
    pub fn new(
        state: &str,
        nonce: &str,
        pkce_verifier_ciphertext: Vec<u8>,
        kek_version: u32,
        redirect_after: Option<String>,
        expires_at_epoch: u64,
    ) -> Result<Self, OidcError> {
        validate_secret("state", state)?;
        validate_secret("nonce", nonce)?;
        Ok(Self {
            state_hash: hash_secret(state)?,
            nonce_hash: hash_secret(nonce)?,
            pkce_verifier_ciphertext,
            kek_version,
            redirect_after,
            expires_at_epoch,
            consumed_at_epoch: None,
        })
    }
}

#[derive(Default)]
pub struct InMemoryOidcTransactionStore {
    by_state_hash: HashMap<String, OidcAuthTransaction>,
}

impl InMemoryOidcTransactionStore {
    pub fn reserve(&mut self, transaction: OidcAuthTransaction) -> Result<(), OidcError> {
        if self.by_state_hash.contains_key(&transaction.state_hash) {
            return Err(OidcError::DuplicateState);
        }
        self.by_state_hash
            .insert(transaction.state_hash.clone(), transaction);
        Ok(())
    }

    pub fn consume(
        &mut self,
        state: &str,
        nonce: &str,
        now_epoch: u64,
    ) -> Result<OidcAuthTransaction, OidcError> {
        let state_hash = hash_secret(state)?;
        let nonce_hash = hash_secret(nonce)?;
        let transaction = self
            .by_state_hash
            .get_mut(&state_hash)
            .ok_or(OidcError::TransactionNotFound)?;

        if transaction.consumed_at_epoch.is_some() {
            return Err(OidcError::TransactionConsumed);
        }
        if now_epoch >= transaction.expires_at_epoch {
            return Err(OidcError::TransactionExpired);
        }
        if !constant_time_secret_eq(&transaction.nonce_hash, &nonce_hash) {
            return Err(OidcError::NonceMismatch);
        }

        transaction.consumed_at_epoch = Some(now_epoch);
        Ok(transaction.clone())
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
pub struct Jwks {
    pub keys: Vec<Jwk>,
}

impl Jwks {
    pub fn select(&self, kid: &str, alg: &str) -> Result<&Jwk, OidcError> {
        self.keys
            .iter()
            .find(|key| {
                key.kid.as_deref() == Some(kid)
                    && key.alg.as_deref().is_none_or(|candidate| candidate == alg)
            })
            .ok_or(OidcError::JwkNotFound)
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
pub struct Jwk {
    pub kty: String,
    pub kid: Option<String>,
    pub alg: Option<String>,
    #[serde(rename = "use")]
    pub key_use: Option<String>,
    pub n: Option<String>,
    pub e: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExpectedIdToken<'a> {
    pub issuer: &'a str,
    pub audience: &'a str,
    pub now_epoch: u64,
    pub clock_skew_seconds: u64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
pub struct IdTokenClaims {
    #[serde(rename = "iss")]
    pub issuer: String,
    #[serde(rename = "aud")]
    pub audience: AudienceClaim,
    #[serde(rename = "sub")]
    pub subject: String,
    pub nonce: String,
    #[serde(rename = "exp")]
    pub expires_at_epoch: u64,
    #[serde(rename = "nbf")]
    pub not_before_epoch: Option<u64>,
    #[serde(rename = "iat")]
    pub issued_at_epoch: Option<u64>,
    #[serde(rename = "auth_time")]
    pub authenticated_at_epoch: Option<u64>,
    /// Authentication methods ZITADEL verified for this sign-in. `mfa` is
    /// present when two factors were verified (password plus a second factor,
    /// or a user-verified passkey).
    #[serde(default)]
    pub amr: Vec<String>,
    pub email: Option<String>,
    pub email_verified: Option<bool>,
    pub name: Option<String>,
    pub preferred_username: Option<String>,
}

impl IdTokenClaims {
    pub fn validate(&self, expected: &ExpectedIdToken<'_>) -> Result<(), OidcError> {
        if self.issuer != expected.issuer {
            return Err(OidcError::IssuerMismatch);
        }
        if !self.audience.contains(expected.audience) {
            return Err(OidcError::AudienceMismatch);
        }
        if self.subject.trim().is_empty() {
            return Err(OidcError::MissingSubject);
        }
        if expected.now_epoch
            > self
                .expires_at_epoch
                .saturating_add(expected.clock_skew_seconds)
        {
            return Err(OidcError::TokenExpired);
        }
        if self.not_before_epoch.is_some_and(|not_before| {
            expected
                .now_epoch
                .saturating_add(expected.clock_skew_seconds)
                < not_before
        }) {
            return Err(OidcError::TokenNotYetValid);
        }
        Ok(())
    }

    /// Whether the identity provider verified two factors for this sign-in.
    pub fn multi_factor_verified(&self) -> bool {
        self.amr.iter().any(|method| method == "mfa")
    }

    /// Whether this sign-in checked a password. ZITADEL reports no `amr`
    /// value for a sign-in through an external identity provider.
    pub fn password_verified(&self) -> bool {
        self.amr.iter().any(|method| method == "pwd")
    }

    pub fn validate_recent_authentication(
        &self,
        now_epoch: u64,
        max_age_seconds: u64,
        clock_skew_seconds: u64,
    ) -> Result<u64, OidcError> {
        let authenticated_at = self
            .authenticated_at_epoch
            .ok_or(OidcError::MissingAuthenticationTime)?;
        if authenticated_at > now_epoch.saturating_add(clock_skew_seconds) {
            return Err(OidcError::AuthenticationTimeInFuture);
        }
        if now_epoch
            > authenticated_at
                .saturating_add(max_age_seconds)
                .saturating_add(clock_skew_seconds)
        {
            return Err(OidcError::AuthenticationTooOld);
        }
        Ok(authenticated_at)
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(untagged)]
pub enum AudienceClaim {
    Single(String),
    Many(Vec<String>),
}

impl AudienceClaim {
    fn contains(&self, expected: &str) -> bool {
        match self {
            Self::Single(audience) => audience == expected,
            Self::Many(audiences) => audiences.iter().any(|audience| audience == expected),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
pub struct UserInfoClaims {
    #[serde(rename = "sub")]
    pub subject: String,
    pub email: Option<String>,
    pub email_verified: Option<bool>,
    pub name: Option<String>,
    pub preferred_username: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResolvedUserProfile {
    pub subject: String,
    pub email: Option<String>,
    pub email_verified: bool,
    pub display_name: Option<String>,
}

impl ResolvedUserProfile {
    pub fn from_claims(
        id_token: &IdTokenClaims,
        userinfo: Option<&UserInfoClaims>,
    ) -> Result<Self, OidcError> {
        if let Some(userinfo) = userinfo
            && userinfo.subject != id_token.subject
        {
            return Err(OidcError::UserInfoSubjectMismatch);
        }
        let id_token_email = id_token.email.as_deref().and_then(contact_email);
        let userinfo_email = userinfo
            .and_then(|claims| claims.email.as_deref())
            .and_then(contact_email);
        let (email, email_verified) = if let Some(email) = id_token_email {
            (Some(email), id_token.email_verified.unwrap_or(false))
        } else if let Some(email) = userinfo_email {
            (
                Some(email),
                userinfo
                    .and_then(|claims| claims.email_verified)
                    .unwrap_or(false),
            )
        } else {
            (None, false)
        };
        let display_name = id_token
            .name
            .clone()
            .or_else(|| id_token.preferred_username.clone())
            .or_else(|| userinfo.and_then(|claims| claims.name.clone()))
            .or_else(|| userinfo.and_then(|claims| claims.preferred_username.clone()));
        Ok(Self {
            subject: id_token.subject.clone(),
            email,
            email_verified,
            display_name,
        })
    }
}

fn contact_email(value: &str) -> Option<String> {
    let value = value.trim();
    if value.is_empty()
        || value
            .rsplit_once('@')
            .is_some_and(|(_, domain)| domain.eq_ignore_ascii_case("users.invalid"))
    {
        return None;
    }
    Some(value.to_string())
}

pub fn hash_secret(value: &str) -> Result<String, OidcError> {
    validate_secret("secret", value)?;
    let mut hasher = Sha256::new();
    hasher.update(value.as_bytes());
    Ok(format!("sha256:{}", hex::encode(hasher.finalize())))
}

fn validate_secret(kind: &str, value: &str) -> Result<(), OidcError> {
    if value.trim().is_empty() {
        return match kind {
            "state" => Err(OidcError::EmptyState),
            "nonce" => Err(OidcError::EmptyNonce),
            _ => Err(OidcError::EmptyState),
        };
    }
    Ok(())
}

fn constant_time_secret_eq(expected: &str, actual: &str) -> bool {
    if expected.is_empty() || actual.is_empty() {
        return false;
    }
    let mut expected_mac =
        <HmacSha256 as Mac>::new_from_slice(b"enclava-secret-compare").expect("HMAC key is valid");
    expected_mac.update(expected.as_bytes());
    let expected_tag = expected_mac.finalize().into_bytes();

    let mut actual_mac =
        <HmacSha256 as Mac>::new_from_slice(b"enclava-secret-compare").expect("HMAC key is valid");
    actual_mac.update(actual.as_bytes());
    actual_mac.verify_slice(&expected_tag).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    const RFC7636_VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    const RFC7636_CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

    #[test]
    fn pkce_s256_matches_rfc_vector() {
        let pair = PkcePair::from_verifier(RFC7636_VERIFIER).unwrap();

        assert_eq!(pair.challenge, RFC7636_CHALLENGE);
    }

    #[test]
    fn authorization_url_includes_state_nonce_scope_and_pkce() {
        let config = OidcClientConfig {
            issuer: "https://id.example.test".to_string(),
            authorization_endpoint: Url::parse("https://id.example.test/oauth/v2/authorize")
                .unwrap(),
            client_id: "client".to_string(),
            redirect_uri: Url::parse("https://app.example.test/auth/callback").unwrap(),
            scopes: vec![
                "openid".to_string(),
                "email".to_string(),
                "profile".to_string(),
            ],
        };

        let request = config
            .authorization_request("state-1", "nonce-1", RFC7636_CHALLENGE)
            .unwrap();
        let query = request.authorization_url.query().unwrap();

        assert!(query.contains("response_type=code"));
        assert!(query.contains("scope=openid+email+profile"));
        assert!(query.contains("state=state-1"));
        assert!(query.contains("nonce=nonce-1"));
        assert!(query.contains("code_challenge_method=S256"));
        assert_eq!(request.state_hash, hash_secret("state-1").unwrap());
        assert_eq!(request.nonce_hash, hash_secret("nonce-1").unwrap());
    }

    #[test]
    fn auth_transaction_is_one_time_and_expiry_checked() {
        let mut store = InMemoryOidcTransactionStore::default();
        let transaction = OidcAuthTransaction::new(
            "state-1",
            "nonce-1",
            b"ciphertext".to_vec(),
            2,
            Some("/dashboard".to_string()),
            100,
        )
        .unwrap();
        store.reserve(transaction).unwrap();

        let consumed = store.consume("state-1", "nonce-1", 90).unwrap();

        assert_eq!(consumed.kek_version, 2);
        assert_eq!(consumed.consumed_at_epoch, Some(90));
        assert_eq!(
            store.consume("state-1", "nonce-1", 91),
            Err(OidcError::TransactionConsumed)
        );
    }

    #[test]
    fn auth_transaction_rejects_expired_or_wrong_nonce() {
        let mut store = InMemoryOidcTransactionStore::default();
        store
            .reserve(
                OidcAuthTransaction::new("state-1", "nonce-1", Vec::new(), 1, None, 100).unwrap(),
            )
            .unwrap();

        assert_eq!(
            store.consume("state-1", "other-nonce", 90),
            Err(OidcError::NonceMismatch)
        );
        assert_eq!(
            store.consume("state-1", "nonce-1", 100),
            Err(OidcError::TransactionExpired)
        );
    }

    #[test]
    fn jwks_selects_matching_kid_and_alg() {
        let jwks = Jwks {
            keys: vec![
                Jwk {
                    kty: "RSA".to_string(),
                    kid: Some("old".to_string()),
                    alg: Some("RS256".to_string()),
                    key_use: Some("sig".to_string()),
                    n: None,
                    e: None,
                },
                Jwk {
                    kty: "RSA".to_string(),
                    kid: Some("current".to_string()),
                    alg: Some("RS256".to_string()),
                    key_use: Some("sig".to_string()),
                    n: None,
                    e: None,
                },
            ],
        };

        assert_eq!(
            jwks.select("current", "RS256").unwrap().kid.as_deref(),
            Some("current")
        );
        assert_eq!(jwks.select("current", "ES256"), Err(OidcError::JwkNotFound));
    }

    #[test]
    fn id_token_claim_validation_rejects_mismatches() {
        let claims = valid_claims();
        let expected = ExpectedIdToken {
            issuer: "https://id.example.test",
            audience: "client",
            now_epoch: 100,
            clock_skew_seconds: 5,
        };

        claims.validate(&expected).unwrap();

        assert_eq!(
            claims.validate(&ExpectedIdToken {
                issuer: "https://evil.example.test",
                ..expected
            }),
            Err(OidcError::IssuerMismatch)
        );
        assert_eq!(
            claims.validate(&ExpectedIdToken {
                audience: "other-client",
                ..expected
            }),
            Err(OidcError::AudienceMismatch)
        );
        assert_eq!(
            claims.validate(&ExpectedIdToken {
                now_epoch: 1100,
                ..expected
            }),
            Err(OidcError::TokenExpired)
        );
    }

    #[test]
    fn step_up_authentication_time_is_required_and_bounded() {
        let mut claims = valid_claims();
        claims.authenticated_at_epoch = None;
        assert_eq!(
            claims.validate_recent_authentication(400, 300, 60),
            Err(OidcError::MissingAuthenticationTime)
        );

        claims.authenticated_at_epoch = Some(39);
        assert_eq!(
            claims.validate_recent_authentication(400, 300, 60),
            Err(OidcError::AuthenticationTooOld)
        );
        claims.authenticated_at_epoch = Some(38);
        assert_eq!(
            claims.validate_recent_authentication(400, 300, 60),
            Err(OidcError::AuthenticationTooOld)
        );
        claims.authenticated_at_epoch = Some(40);
        assert_eq!(claims.validate_recent_authentication(400, 300, 60), Ok(40));
        claims.authenticated_at_epoch = Some(460);
        assert_eq!(claims.validate_recent_authentication(400, 300, 60), Ok(460));
        claims.authenticated_at_epoch = Some(461);
        assert_eq!(
            claims.validate_recent_authentication(400, 300, 60),
            Err(OidcError::AuthenticationTimeInFuture)
        );
    }

    #[test]
    fn ordinary_id_token_validation_does_not_require_authentication_time_or_use_iat() {
        let without_auth_time: IdTokenClaims = serde_json::from_value(serde_json::json!({
            "iss": "https://id.example.test",
            "aud": "client",
            "sub": "zitadel-user-1",
            "nonce": "nonce-1",
            "exp": 1000
        }))
        .unwrap();
        assert_eq!(without_auth_time.authenticated_at_epoch, None);

        let mut claims = valid_claims();
        claims.authenticated_at_epoch = None;
        claims.issued_at_epoch = Some(400);
        claims
            .validate(&ExpectedIdToken {
                issuer: "https://id.example.test",
                audience: "client",
                now_epoch: 400,
                clock_skew_seconds: 60,
            })
            .unwrap();
        assert_eq!(
            claims.validate_recent_authentication(400, 300, 60),
            Err(OidcError::MissingAuthenticationTime),
            "iat cannot substitute for auth_time"
        );
    }

    #[test]
    fn profile_uses_userinfo_fallback() {
        let mut claims = valid_claims();
        claims.email = None;
        claims.name = None;
        claims.preferred_username = None;

        let profile = ResolvedUserProfile::from_claims(
            &claims,
            Some(&UserInfoClaims {
                subject: "zitadel-user-1".to_string(),
                email: Some("dev@example.test".to_string()),
                email_verified: Some(true),
                name: Some("Dev User".to_string()),
                preferred_username: None,
            }),
        )
        .unwrap();

        assert_eq!(profile.email.as_deref(), Some("dev@example.test"));
        assert_eq!(profile.display_name.as_deref(), Some("Dev User"));
        assert!(profile.email_verified);
    }

    #[test]
    fn profile_rejects_userinfo_subject_mismatch() {
        let mut claims = valid_claims();
        claims.email = None;

        assert!(
            ResolvedUserProfile::from_claims(
                &claims,
                Some(&UserInfoClaims {
                    subject: "different-zitadel-user".to_string(),
                    email: Some("dev@example.test".to_string()),
                    email_verified: Some(true),
                    name: Some("Dev User".to_string()),
                    preferred_username: None,
                }),
            )
            .is_err()
        );
    }

    #[test]
    fn profile_ignores_reserved_technical_email_contact_semantics() {
        let mut claims = valid_claims();
        claims.email = Some("0123456789abcdef@users.invalid".to_string());
        claims.email_verified = Some(true);

        let profile = ResolvedUserProfile::from_claims(&claims, None).unwrap();

        assert_eq!(profile.email, None);
        assert!(!profile.email_verified);
    }

    #[test]
    fn profile_can_fall_back_from_technical_id_token_email_to_real_userinfo_email() {
        let mut claims = valid_claims();
        claims.email = Some("0123456789abcdef@users.invalid".to_string());
        claims.email_verified = Some(true);

        let profile = ResolvedUserProfile::from_claims(
            &claims,
            Some(&UserInfoClaims {
                subject: claims.subject.clone(),
                email: Some("dev@example.test".to_string()),
                email_verified: Some(true),
                name: None,
                preferred_username: None,
            }),
        )
        .unwrap();

        assert_eq!(profile.email.as_deref(), Some("dev@example.test"));
        assert!(profile.email_verified);
    }

    fn valid_claims() -> IdTokenClaims {
        IdTokenClaims {
            issuer: "https://id.example.test".to_string(),
            audience: AudienceClaim::Many(vec!["client".to_string(), "other".to_string()]),
            subject: "zitadel-user-1".to_string(),
            nonce: "nonce-1".to_string(),
            expires_at_epoch: 1000,
            not_before_epoch: Some(90),
            issued_at_epoch: Some(95),
            authenticated_at_epoch: Some(95),
            amr: vec!["pwd".to_string(), "otp".to_string(), "mfa".to_string()],
            email: Some("dev@example.test".to_string()),
            email_verified: Some(true),
            name: Some("Dev User".to_string()),
            preferred_username: Some("dev".to_string()),
        }
    }
}
