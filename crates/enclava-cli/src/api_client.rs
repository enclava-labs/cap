use crate::api_types::*;
use reqwest::header::{AUTHORIZATION, HeaderMap, HeaderValue};
use sha2::{Digest, Sha256};

/// Typed HTTP client for the Enclava Platform API.
///
/// `Clone` is cheap (the underlying `reqwest::Client` is an `Arc`) and shares
/// one connection pool; detached background requests (e.g. the deployment
/// history feed in the deploy waits) clone the client to move it into a task.
#[derive(Clone)]
pub struct ApiClient {
    base_url: String,
    origin: String,
    /// Scheme, host, port, and path. Resume files are scoped by this, not by
    /// `origin`, so `https://host/v1` and `https://host/v2` do not share state.
    api_base: String,
    http: reqwest::Client,
    auth_token: Option<String>,
    org_hint: Option<String>,
    /// Whether this platform reported `runtime_class_resolution_supported`
    /// in its deployment context. Shared by clones of the client. It only
    /// changes which hint a runtime-class refusal is printed with: where the
    /// platform decides the class, advice to change the memory limit is not
    /// advice.
    resolves_runtime_class: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

#[derive(Debug, thiserror::Error)]
pub enum ApiError {
    #[error("HTTP error: {0}")]
    Http(#[from] reqwest::Error),
    #[error("API error ({status}): {message}")]
    Api {
        status: u16,
        code: Option<String>,
        message: String,
        /// `completed` / `deferred` from the error body, or `None` when the
        /// server did not stamp an idempotency completion boundary.
        idempotency_disposition: Option<String>,
    },
    #[error("response body decode failed: {0}")]
    Decode(#[from] serde_json::Error),
    #[error("API response body exceeds the {0}-byte safety cap")]
    ResponseTooLarge(usize),
    #[error("not authenticated -- run `enclava login` first")]
    NotAuthenticated,
}

/// How long `deploy` keeps replaying an accepted-but-unsettled hosted
/// operation before handing the still-unsettled response to the command
/// layer, always within one command invocation: the signed request is
/// built once per invocation (a fresh deploy id and timestamp), so a
/// RE-run is a new deployment, not a replay. The settle window is the
/// platform's CAP observation (observed live to exceed a 60-second span
/// on the dev custom-domain certificate redeploy), not the deployment
/// job itself, so this stays far below the deploy health timeout.
/// Passed by the production call site (the deploy command, a separate
/// crate from this lib, so the constant is `pub`); tests inject their own
/// values through `ApiClient::deploy`'s parameters.
pub const DEPLOY_SETTLE_RETRY_WINDOW: std::time::Duration = std::time::Duration::from_secs(300);
/// Poll spacing between settle replays; each replay is an idempotent
/// hosted-operation lookup, not a new deployment. Passed by the production
/// call site; tests inject their own values.
pub const DEPLOY_SETTLE_RETRY_INTERVAL: std::time::Duration = std::time::Duration::from_secs(3);
/// How many consecutive transport errors the settle-replay loop tolerates
/// on RETRIES of the same request (never the first request) before handing
/// back the last accepted response, so the command ends on the same
/// durable-operation guidance as the window expiry instead of a raw
/// transport error while the operation is still settling.
const DEPLOY_SETTLE_TRANSPORT_RETRY_CAP: u32 = 3;

/// A transport-category wire failure (connection reset, connect failure,
/// timeout, or a request/body-stream error): the only errors the
/// settle-replay tolerance matches. A decode failure of a 2xx body
/// (`ApiError::Decode`) and every non-2xx answer (`ApiError::Api`) are
/// different categories and never match this predicate.
fn is_settle_transport_error(error: &reqwest::Error) -> bool {
    error.is_connect() || error.is_request() || error.is_timeout() || error.is_body()
}

impl ApiClient {
    /// Create a new API client.
    pub fn new(base_url: &str, auth_token: Option<String>) -> Self {
        // The bearer token must only transit TLS. Plain http remains possible
        // only for loopback development endpoints (a local API server),
        // decided on the *parsed* host: a string-prefix test would let
        // `http://localhost@evil.example` (userinfo) or
        // `http://localhost.evil.example` (subdomain) send credentials to a
        // remote host over cleartext.
        let http = http_client_for(base_url);

        let base_url = base_url.trim_end_matches('/').to_string();
        let origin = reqwest::Url::parse(&base_url)
            .ok()
            .filter(|url| url.host().is_some())
            .map(|url| url.origin().ascii_serialization())
            .unwrap_or_else(|| base_url.clone());
        let api_base = normalized_api_base(&base_url);

        Self {
            base_url,
            origin,
            api_base,
            http,
            auth_token,
            org_hint: None,
            resolves_runtime_class: Default::default(),
        }
    }

    /// The API origin (scheme://host[:port]) used as the key for per-API
    /// state such as the platform-release baseline.
    pub fn origin(&self) -> &str {
        &self.origin
    }

    /// Normalized API base (scheme, host, port, and path) this client actually
    /// calls. Unlike [`origin`](Self::origin), a discovered base path such as
    /// `https://host/v1` is kept. Template-deploy resume state is scoped by
    /// this so two APIs on one host cannot replay each other's signed request.
    pub fn api_base(&self) -> &str {
        &self.api_base
    }

    /// Create a client from CLI config and credentials.
    pub fn from_config(
        config: &crate::config::CliConfig,
        creds: &crate::config::Credentials,
    ) -> Self {
        let mut client = Self::new(&config.api_url, creds.auth_token().map(|s| s.to_string()));
        client.org_hint = config
            .org
            .as_ref()
            .map(|org| org.trim().to_string())
            .filter(|org| !org.is_empty());
        client
    }

    fn url(&self, path: &str) -> String {
        format!("{}{}", self.base_url, path)
    }

    fn auth_headers(&self) -> Result<HeaderMap, ApiError> {
        let token = self.auth_token.as_ref().ok_or(ApiError::NotAuthenticated)?;
        let mut headers = HeaderMap::new();
        headers.insert(
            AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {token}")).map_err(|e| ApiError::Api {
                status: 0,
                code: None,
                message: format!("invalid auth token: {e}"),
                idempotency_disposition: None,
            })?,
        );
        if let Some(org) = &self.org_hint {
            headers.insert(
                "X-Enclava-Org",
                HeaderValue::from_str(org).map_err(|e| ApiError::Api {
                    status: 0,
                    code: None,
                    message: format!("invalid org header: {e}"),
                    idempotency_disposition: None,
                })?,
            );
        }
        Ok(headers)
    }

    async fn check_response(&self, resp: reqwest::Response) -> Result<reqwest::Response, ApiError> {
        if resp.status().is_success() {
            Ok(resp)
        } else {
            Err(response_error(resp, self.platform_resolves_runtime_class())
                .await
                .0)
        }
    }

    fn platform_resolves_runtime_class(&self) -> bool {
        self.resolves_runtime_class
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    // --- Auth ---

    pub async fn signup(&self, req: &SignupRequest) -> Result<AuthResponse, ApiError> {
        let resp = self
            .http
            .post(self.url("/auth/signup"))
            .json(req)
            .send()
            .await?;
        let resp = self.check_response(resp).await?;
        read_bounded_json(resp).await
    }

    pub async fn login(&self, req: &LoginRequest) -> Result<AuthResponse, ApiError> {
        let resp = self
            .http
            .post(self.auth_login_url())
            .json(req)
            .send()
            .await?;
        let resp = self.check_response(resp).await?;
        read_bounded_json(resp).await
    }

    pub fn auth_login_url(&self) -> String {
        self.url("/auth/login")
    }

    pub async fn auth_discovery(&self) -> Result<AuthDiscoveryResponse, ApiError> {
        let resp = self
            .http
            .get(self.url("/.well-known/enclava"))
            .send()
            .await?;
        let resp = self.check_response(resp).await?;
        read_bounded_json(resp).await
    }

    pub async fn start_device_login(
        &self,
        req: &DeviceLoginStartRequest,
    ) -> Result<DeviceLoginStartResponse, ApiError> {
        self.start_device_login_at(&self.url("/auth/device/start"), req)
            .await
    }

    pub async fn start_device_login_at(
        &self,
        endpoint_url: &str,
        req: &DeviceLoginStartRequest,
    ) -> Result<DeviceLoginStartResponse, ApiError> {
        let endpoint_url = validated_device_endpoint(endpoint_url)?;
        let http = if loopback_http_url(endpoint_url) {
            http_client_for(endpoint_url)
        } else {
            self.http.clone()
        };
        let resp = http.post(endpoint_url).json(req).send().await?;
        let resp = self.check_response(resp).await?;
        read_bounded_json(resp).await
    }

    pub async fn poll_device_login(
        &self,
        req: &DeviceLoginPollRequest,
    ) -> Result<DeviceLoginPollResponse, ApiError> {
        self.poll_device_login_at(&self.url("/auth/device/poll"), req)
            .await
    }

    pub async fn poll_device_login_at(
        &self,
        endpoint_url: &str,
        req: &DeviceLoginPollRequest,
    ) -> Result<DeviceLoginPollResponse, ApiError> {
        let endpoint_url = validated_device_endpoint(endpoint_url)?;
        let http = if loopback_http_url(endpoint_url) {
            http_client_for(endpoint_url)
        } else {
            self.http.clone()
        };
        let resp = http.post(endpoint_url).json(req).send().await?;
        let resp = self.check_response(resp).await?;
        read_bounded_json(resp).await
    }

    pub async fn get_current_user(&self) -> Result<CurrentUserResponse, ApiError> {
        let resp = self
            .http
            .get(self.url("/users/me"))
            .headers(self.auth_headers()?)
            .send()
            .await?;
        let resp = self.check_response(resp).await?;
        read_bounded_json(resp).await
    }

    // --- Apps ---

    pub async fn create_app(&self, req: &CreateAppRequest) -> Result<AppResponse, ApiError> {
        let idempotency_key = hosted_mutation_idempotency_key("create-app");
        let resp = self
            .http
            .post(self.url("/apps"))
            .headers(self.auth_headers()?)
            .header("Idempotency-Key", &idempotency_key)
            .json(req)
            .send()
            .await?;
        let resp = self.check_response(resp).await?;
        read_bounded_json(resp).await
    }

    pub async fn list_apps(&self) -> Result<Vec<AppResponse>, ApiError> {
        let resp = self
            .http
            .get(self.url("/apps"))
            .headers(self.auth_headers()?)
            .send()
            .await?;
        let resp = self.check_response(resp).await?;
        read_bounded_json(resp).await
    }

    pub async fn get_app(&self, name: &str) -> Result<AppResponse, ApiError> {
        let resp = self
            .http
            .get(self.url(&format!("/apps/{name}")))
            .headers(self.auth_headers()?)
            .send()
            .await?;
        let resp = self.check_response(resp).await?;
        read_bounded_json(resp).await
    }

    pub async fn set_signer(
        &self,
        app_name: &str,
        req: &SetSignerRequest,
    ) -> Result<serde_json::Value, ApiError> {
        // paas#447/cap#422: the signer PATCH (set and rotate share it) rides
        // CAP's deferred-409 contract. One CLI-minted Idempotency-Key per
        // invocation, reused by every retry, so the publication checkpoint
        // is reclaimed by the same key instead of re-executing the commit;
        // a later invocation mints a fresh key. A deferred 409 retries the
        // SAME request after the server's retry_after hint, at most
        // SIGNER_DEFERRED_MAX_RETRIES times; a still-deferred response and
        // every terminal result (superseded conflict, 400/403, any
        // non-deferred error) surface unchanged. The ~30 s retry budget
        // counts sleeps only - each request itself rides the client's
        // request timeout.
        let idempotency_key = signer_idempotency_key();
        let mut deferred_retries: u32 = 0;
        loop {
            let resp = self
                .http
                .patch(self.url(&format!("/apps/{app_name}/signer")))
                .headers(self.auth_headers()?)
                .header("Idempotency-Key", &idempotency_key)
                .json(req)
                .send()
                .await?;
            if resp.status().is_success() {
                return read_bounded_json(resp).await;
            }
            let (error, retry_after) =
                response_error(resp, self.platform_resolves_runtime_class()).await;
            if !is_deferred_idempotency_in_progress(&error)
                || deferred_retries >= SIGNER_DEFERRED_MAX_RETRIES
            {
                return Err(error);
            }
            let seconds = retry_after
                .unwrap_or(SIGNER_DEFERRED_RETRY_AFTER_DEFAULT_SECONDS)
                .clamp(
                    SIGNER_DEFERRED_RETRY_AFTER_MIN_SECONDS,
                    SIGNER_DEFERRED_RETRY_AFTER_MAX_SECONDS,
                );
            tokio::time::sleep(std::time::Duration::from_secs(seconds as u64)).await;
            deferred_retries += 1;
        }
    }

    pub async fn issue_signer_rotation_token(
        &self,
        app_name: &str,
        req: &SignerRotationTokenRequest,
    ) -> Result<SignerRotationTokenResponse, ApiError> {
        let idempotency_key = hosted_mutation_idempotency_key("rotation-token");
        let resp = self
            .http
            .post(self.url(&format!("/apps/{app_name}/signer/rotation-token")))
            .headers(self.auth_headers()?)
            .header("Idempotency-Key", &idempotency_key)
            .json(req)
            .send()
            .await?;
        let resp = self.check_response(resp).await?;
        read_bounded_json(resp).await
    }

    pub async fn delete_app(&self, name: &str) -> Result<Option<DestroyAccepted>, ApiError> {
        self.delete_app_with_options(name, false).await
    }

    /// Destroy an app, optionally waiving the TEE teardown (`--abandon-teardown`).
    ///
    /// #460, OPS-01 PR-2: the hosted platform's destroy lane is re-anchored
    /// here over the #292-era "2xx means nothing to report" reading. A
    /// destroy that lands while another op holds the app's mutation lane is
    /// deliberately delete-wins on the server (a stuck deploy must never
    /// prevent cleanup): it answers 202 `accepted` with the durable
    /// operation's id, and the app is removed when the in-flight predecessor
    /// settles, bounded by the park grace (paas#474). The 202 body is read
    /// into `DestroyAccepted` so the command layer can tell the operator the
    /// queue truth instead of a silent success. An older platform still
    /// answers 204 with no body: that stays the silent success it always was
    /// (`Ok(None)`).
    pub async fn delete_app_with_options(
        &self,
        name: &str,
        abandon_teardown: bool,
    ) -> Result<Option<DestroyAccepted>, ApiError> {
        let idempotency_key = hosted_mutation_idempotency_key("delete-app");
        let mut request = self.http.delete(self.url(&format!("/apps/{name}")));
        if abandon_teardown {
            request = request.json(&serde_json::json!({ "abandon_teardown": true }));
        }
        let resp = request
            .headers(self.auth_headers()?)
            .header("Idempotency-Key", &idempotency_key)
            .send()
            .await?;
        let resp = self.check_response(resp).await?;
        // Only the 202 is the accepted-and-queued answer. Every other 2xx
        // is a confirmed destroy and stays the silent success it always
        // was: an older platform answers 204 with no body, and the settled
        // relay answers 200 with a `{"status": "deleted"}`-shaped body
        // that is not the accepted shape (paas `cap_delete_relay_body`).
        if resp.status() != reqwest::StatusCode::ACCEPTED {
            return Ok(None);
        }
        let accepted: DestroyAccepted = read_bounded_json(resp).await?;
        Ok(Some(accepted))
    }

    // --- Deployments ---

    pub async fn deploy(
        &self,
        app_name: &str,
        req: &DeployRequest,
        settle_window: std::time::Duration,
        settle_interval: std::time::Duration,
    ) -> Result<DeployResponse, ApiError> {
        // A hosted platform answers a deploy whose CAP observation is still
        // settling with HTTP 202 and an accepted body that has no
        // `deployment_id` (it carries `operation_id` instead). The operation
        // is durable and the identical request replays the settled outcome,
        // so re-POST the same body until it settles or the retry window
        // expires, then return the (possibly still-unsettled) response for
        // the command layer to handle.
        //
        // Transport-error tolerance, replay path only (cap#445 F3): a
        // transient mid-loop transport failure (connection reset or timeout
        // while polling the settle) used to abort the command although the
        // durable operation was still settling and an identical retry
        // replays the settled outcome. A transport-category error on a
        // RETRY of the same request is tolerated, at most
        // DEPLOY_SETTLE_TRANSPORT_RETRY_CAP times at the existing poll
        // spacing: never the first request, never a non-2xx answer (a
        // settled failure arrives non-2xx and must surface verbatim, as
        // today), and never a decode failure of a 2xx body (a different
        // error category, never matched here). When the cap is exhausted
        // the last accepted body is returned so the command ends on the
        // same durable-operation guidance as the window expiry.
        let deadline = std::time::Instant::now() + settle_window;
        // One key per deploy invocation: every settle-replay POST in the
        // loop below reuses it, so a checkpointed CAP deferral is reclaimed
        // under the same lease instead of a fresh one per replay.
        let idempotency_key = hosted_mutation_idempotency_key("deploy");
        let mut transport_retries: u32 = 0;
        let mut completed_attempts: u32 = 0;
        let mut last_accepted: Option<DeployResponse> = None;
        loop {
            let attempt: Result<(bool, DeployResponse), ApiError> = async {
                let resp = self
                    .http
                    .post(self.url(&format!("/apps/{app_name}/deploy")))
                    .headers(self.auth_headers()?)
                    .header("Idempotency-Key", &idempotency_key)
                    .json(req)
                    .send()
                    .await?;
                let accepted = resp.status() == reqwest::StatusCode::ACCEPTED;
                let resp = self.check_response(resp).await?;
                let decoded: DeployResponse = read_bounded_json(resp).await?;
                Ok((accepted, decoded))
            }
            .await;
            let (accepted, decoded) =
                match attempt {
                    Ok(attempt) => attempt,
                    Err(ApiError::Http(error))
                        if completed_attempts > 0 && is_settle_transport_error(&error) =>
                    {
                        if transport_retries >= DEPLOY_SETTLE_TRANSPORT_RETRY_CAP {
                            // The cap is exhausted: the durable operation is
                            // still settling, so hand back the last accepted
                            // body - the surface the window expiry returns -
                            // instead of a raw transport error. A retry always
                            // follows an accepted decode, so it is in hand.
                            return Ok(last_accepted
                                .expect("a transport retry follows an accepted decode"));
                        }
                        transport_retries += 1;
                        // Same deadline discipline as a normal replay: never
                        // sleep once the window has passed, and re-check after
                        // sleeping so a slow sleep cannot launch a late retry
                        // either.
                        if std::time::Instant::now() >= deadline {
                            return Ok(last_accepted
                                .expect("a transport retry follows an accepted decode"));
                        }
                        tokio::time::sleep(settle_interval).await;
                        if std::time::Instant::now() >= deadline {
                            return Ok(last_accepted
                                .expect("a transport retry follows an accepted decode"));
                        }
                        continue;
                    }
                    Err(error) => return Err(error),
                };
            completed_attempts += 1;
            if !accepted || decoded.deployment_id.is_some() {
                return Ok(decoded);
            }
            // The last accepted response is already in hand: never sleep
            // or start another replay once the window has passed, and
            // re-check after sleeping so a slow sleep cannot launch a
            // late replay either.
            if std::time::Instant::now() >= deadline {
                return Ok(decoded);
            }
            tokio::time::sleep(settle_interval).await;
            if std::time::Instant::now() >= deadline {
                return Ok(decoded);
            }
            last_accepted = Some(decoded);
        }
    }

    pub async fn list_deployments(&self, app_name: &str) -> Result<Vec<DeploymentEntry>, ApiError> {
        let resp = self
            .http
            .get(self.url(&format!("/apps/{app_name}/deployments")))
            .headers(self.auth_headers()?)
            .send()
            .await?;
        let resp = self.check_response(resp).await?;
        read_bounded_json(resp).await
    }

    pub async fn rollback(
        &self,
        app_name: &str,
        req: &RollbackRequest,
    ) -> Result<RollbackResponse, ApiError> {
        let idempotency_key = hosted_mutation_idempotency_key("rollback");
        let resp = self
            .http
            .post(self.url(&format!("/apps/{app_name}/rollback")))
            .headers(self.auth_headers()?)
            .header("Idempotency-Key", &idempotency_key)
            .json(req)
            .send()
            .await?;
        let resp = self.check_response(resp).await?;
        read_bounded_json(resp).await
    }

    pub async fn generate_agent_policy(
        &self,
        app_name: &str,
        req: &AgentPolicyRequest,
    ) -> Result<AgentPolicyResponse, ApiError> {
        let idempotency_key = hosted_mutation_idempotency_key("agent-policy");
        let resp = self
            .http
            .post(self.url(&format!("/apps/{app_name}/agent-policy")))
            .headers(self.auth_headers()?)
            .header("Idempotency-Key", &idempotency_key)
            .json(req)
            .send()
            .await?;
        let resp = self.check_response(resp).await?;
        read_bounded_json(resp).await
    }

    pub async fn deployment_context(&self) -> Result<DeploymentContextResponse, ApiError> {
        let resp = self
            .http
            .get(self.url("/platform/deployment-context"))
            .headers(self.auth_headers()?)
            .send()
            .await?;
        let resp = self.check_response(resp).await?;
        let context: DeploymentContextResponse = read_bounded_json(resp).await?;
        self.resolves_runtime_class.store(
            context.runtime_class_resolution_supported,
            std::sync::atomic::Ordering::Relaxed,
        );
        Ok(context)
    }

    // --- Hosted Templates ---

    pub async fn list_templates(&self) -> Result<Vec<HostedTemplate>, ApiError> {
        let resp = self
            .http
            .get(self.url("/templates"))
            .headers(self.auth_headers()?)
            .send()
            .await?;
        let resp = self.check_response(resp).await?;
        read_bounded_json(resp).await
    }

    pub async fn create_template_instance(
        &self,
        req: &CreateTemplateInstanceRequest,
    ) -> Result<TemplateInstanceResponse, ApiError> {
        let idempotency_key = template_instance_idempotency_key(req);
        let resp = self
            .http
            .post(self.url("/template-instances"))
            .headers(self.auth_headers()?)
            .header("Idempotency-Key", idempotency_key)
            .json(req)
            .send()
            .await?;
        let resp = self.check_response(resp).await?;
        read_bounded_json(resp).await
    }

    pub async fn get_template_ssh_command(
        &self,
        app_name: &str,
    ) -> Result<SshCommandResponse, ApiError> {
        let app_name = path_segment(app_name);
        let resp = self
            .http
            .get(self.url(&format!("/apps/{app_name}/ssh-command")))
            .headers(self.auth_headers()?)
            .send()
            .await?;
        let resp = self.check_response(resp).await?;
        read_bounded_json(resp).await
    }

    pub async fn release_template_customer_config_roll(
        &self,
        app_name: &str,
        deployment_id: &str,
    ) -> Result<(), ApiError> {
        let app_name = path_segment(app_name);
        let deployment_id = path_segment(deployment_id);
        let idempotency_key = hosted_mutation_idempotency_key("release-config-roll");
        let resp = self
            .http
            .post(self.url(&format!(
                "/apps/{app_name}/deployments/{deployment_id}/customer-config-released"
            )))
            .headers(self.auth_headers()?)
            .header("Idempotency-Key", &idempotency_key)
            .json(&serde_json::json!({}))
            .send()
            .await?;
        self.check_response(resp).await?;
        Ok(())
    }

    pub async fn deliver_managed_template_config(
        &self,
        app_name: &str,
    ) -> Result<ManagedConfigDeliveryResponse, ApiError> {
        let app_name = path_segment(app_name);
        let idempotency_key = hosted_mutation_idempotency_key("managed-config-deliver");
        let resp = self
            .http
            .post(self.url(&format!("/apps/{app_name}/managed-config/deliver")))
            .headers(self.auth_headers()?)
            .header("Idempotency-Key", &idempotency_key)
            .send()
            .await?;
        let resp = self.check_response(resp).await?;
        read_bounded_json(resp).await
    }

    pub async fn managed_config_delivery_status(
        &self,
        app_name: &str,
        delivery_id: &str,
    ) -> Result<ManagedConfigDeliveryStatusResponse, ApiError> {
        let app_name = path_segment(app_name);
        let delivery_id = path_segment(delivery_id);
        let resp = self
            .http
            .get(self.url(&format!(
                "/apps/{app_name}/managed-config/delivery/{delivery_id}"
            )))
            .headers(self.auth_headers()?)
            .send()
            .await?;
        let resp = self.check_response(resp).await?;
        read_bounded_json(resp).await
    }

    // --- Status ---

    pub async fn get_status(&self, app_name: &str) -> Result<AppStatus, ApiError> {
        let resp = self
            .http
            .get(self.url(&format!("/apps/{app_name}/status")))
            .headers(self.auth_headers()?)
            .send()
            .await?;
        let resp = self.check_response(resp).await?;
        read_bounded_json(resp).await
    }

    pub async fn get_deployment_diagnostics(
        &self,
        app_name: &str,
    ) -> Result<DeploymentDiagnostics, ApiError> {
        let resp = self
            .http
            .get(self.url(&format!("/apps/{app_name}/deployment/diagnostics")))
            .headers(self.auth_headers()?)
            .send()
            .await?;
        let resp = self.check_response(resp).await?;
        read_bounded_json(resp).await
    }

    pub async fn get_logs(
        &self,
        app_name: &str,
        follow: bool,
    ) -> Result<reqwest::Response, ApiError> {
        let mut url = self.url(&format!("/apps/{app_name}/logs"));
        if follow {
            url.push_str("?follow=true");
        }
        let streaming_http = follow.then(|| {
            http_client_builder_for(&self.base_url)
                .build()
                .expect("failed to build HTTP client")
        });
        let http = streaming_http.as_ref().unwrap_or(&self.http);
        let request = async {
            let resp = http.get(&url).headers(self.auth_headers()?).send().await?;
            self.check_response(resp).await
        };
        if follow {
            tokio::time::timeout(
                std::time::Duration::from_secs(API_REQUEST_TIMEOUT_SECONDS),
                request,
            )
            .await
            .map_err(|_| ApiError::Api {
                status: 0,
                code: Some("request_timeout".to_string()),
                message: "HTTP request timed out".to_string(),
                idempotency_disposition: None,
            })?
        } else {
            request.await
        }
    }

    pub async fn list_log_keys(&self, app_name: &str) -> Result<LogEncryptionKeyList, ApiError> {
        let app_name = path_segment(app_name);
        let resp = self
            .http
            .get(self.url(&format!("/apps/{app_name}/logs/keys")))
            .headers(self.auth_headers()?)
            .send()
            .await?;
        let resp = self.check_response(resp).await?;
        read_bounded_json(resp).await
    }

    pub async fn register_log_key(
        &self,
        app_name: &str,
        req: &RegisterLogEncryptionKeyRequest,
    ) -> Result<LogEncryptionKey, ApiError> {
        let app_name = path_segment(app_name);
        let idempotency_key = hosted_mutation_idempotency_key("register-log-key");
        let resp = self
            .http
            .post(self.url(&format!("/apps/{app_name}/logs/keys")))
            .headers(self.auth_headers()?)
            .header("Idempotency-Key", &idempotency_key)
            .json(req)
            .send()
            .await?;
        let resp = self.check_response(resp).await?;
        read_bounded_json(resp).await
    }

    pub async fn select_log_key(
        &self,
        app_name: &str,
        key_id: &str,
    ) -> Result<LogEncryptionKey, ApiError> {
        let app_name = path_segment(app_name);
        let key_id = path_segment(key_id);
        let idempotency_key = hosted_mutation_idempotency_key("select-log-key");
        let resp = self
            .http
            .put(self.url(&format!("/apps/{app_name}/logs/keys/{key_id}/active")))
            .headers(self.auth_headers()?)
            .header("Idempotency-Key", &idempotency_key)
            .send()
            .await?;
        let resp = self.check_response(resp).await?;
        read_bounded_json(resp).await
    }

    pub async fn revoke_log_key(
        &self,
        app_name: &str,
        key_id: &str,
    ) -> Result<RevokeLogEncryptionKeyResponse, ApiError> {
        let app_name = path_segment(app_name);
        let key_id = path_segment(key_id);
        let idempotency_key = hosted_mutation_idempotency_key("revoke-log-key");
        let resp = self
            .http
            .delete(self.url(&format!("/apps/{app_name}/logs/keys/{key_id}")))
            .headers(self.auth_headers()?)
            .header("Idempotency-Key", &idempotency_key)
            .send()
            .await?;
        let resp = self.check_response(resp).await?;
        read_bounded_json(resp).await
    }

    pub async fn list_org_log_keys(&self) -> Result<OrgLogEncryptionKeyList, ApiError> {
        let resp = self
            .http
            .get(self.url("/log-keys"))
            .headers(self.auth_headers()?)
            .send()
            .await?;
        let resp = self.check_response(resp).await?;
        read_bounded_json(resp).await
    }

    pub async fn revoke_org_log_key(
        &self,
        key_id: &str,
    ) -> Result<RevokeOrgLogEncryptionKeyResponse, ApiError> {
        let key_id = path_segment(key_id);
        let resp = self
            .http
            .delete(self.url(&format!("/log-keys/{key_id}")))
            .headers(self.auth_headers()?)
            .send()
            .await?;
        let resp = self.check_response(resp).await?;
        read_bounded_json(resp).await
    }

    // --- Config ---

    pub async fn get_config_token(&self, app_name: &str) -> Result<ConfigTokenResponse, ApiError> {
        let idempotency_key = hosted_mutation_idempotency_key("config-token");
        self.get_config_token_with_idempotency_key(app_name, &idempotency_key)
            .await
    }

    /// The bounded-retry caller owns the key: template deploy's config
    /// token refresh loop reuses ONE key across its retries, so a
    /// deferred (checkpointed) issuance is reclaimed under the same lease
    /// instead of restarted -- CAP's receipt fallback and preflight both
    /// look the request up by key.
    pub async fn get_config_token_with_idempotency_key(
        &self,
        app_name: &str,
        idempotency_key: &str,
    ) -> Result<ConfigTokenResponse, ApiError> {
        let resp = self
            .http
            .post(self.url(&format!("/apps/{app_name}/config-token")))
            .headers(self.auth_headers()?)
            .header("Idempotency-Key", idempotency_key)
            .send()
            .await?;
        let resp = self.check_response(resp).await?;
        read_bounded_json(resp).await
    }

    pub async fn list_config_keys(&self, app_name: &str) -> Result<ConfigKeysResponse, ApiError> {
        let resp = self
            .http
            .get(self.url(&format!("/apps/{app_name}/config")))
            .headers(self.auth_headers()?)
            .send()
            .await?;
        let resp = self.check_response(resp).await?;
        read_bounded_json(resp).await
    }

    pub async fn sync_config_key(
        &self,
        app_name: &str,
        key: &str,
        deleted: bool,
    ) -> Result<(), ApiError> {
        let app_name = path_segment(app_name);
        let idempotency_key = hosted_mutation_idempotency_key("config-sync");
        let resp = self
            .http
            .post(self.url(&format!("/apps/{app_name}/config/sync")))
            .headers(self.auth_headers()?)
            .header("Idempotency-Key", &idempotency_key)
            .json(&serde_json::json!({
                "key_name": key,
                "deleted": deleted,
            }))
            .send()
            .await?;
        self.check_response(resp).await?;
        Ok(())
    }

    pub async fn delete_config_meta(&self, app_name: &str, key: &str) -> Result<(), ApiError> {
        let idempotency_key = hosted_mutation_idempotency_key("delete-config-meta");
        let resp = self
            .http
            .delete(self.url(&format!("/apps/{app_name}/config/{key}/meta")))
            .headers(self.auth_headers()?)
            .header("Idempotency-Key", &idempotency_key)
            .send()
            .await?;
        self.check_response(resp).await?;
        Ok(())
    }

    // --- Domains ---

    pub async fn create_domain_challenge(
        &self,
        app_name: &str,
        req: &CreateChallengeRequest,
    ) -> Result<ChallengeResponse, ApiError> {
        let idempotency_key = hosted_mutation_idempotency_key("domain-challenge");
        let resp = self
            .http
            .post(self.url(&format!("/apps/{app_name}/domains")))
            .headers(self.auth_headers()?)
            .header("Idempotency-Key", &idempotency_key)
            .json(req)
            .send()
            .await?;
        let resp = self.check_response(resp).await?;
        read_bounded_json(resp).await
    }

    pub async fn verify_domain(
        &self,
        app_name: &str,
        domain: &str,
        replace: bool,
    ) -> Result<VerifyResponse, ApiError> {
        // cap F1: `?replace=true` only when passed — the parameter is
        // additive, so the pre-F1 wire shape is byte-identical.
        let url = if replace {
            self.url(&format!(
                "/apps/{app_name}/domains/{domain}/verify?replace=true"
            ))
        } else {
            self.url(&format!("/apps/{app_name}/domains/{domain}/verify"))
        };
        let idempotency_key = hosted_mutation_idempotency_key("verify-domain");
        let resp = self
            .http
            .post(url)
            .headers(self.auth_headers()?)
            .header("Idempotency-Key", &idempotency_key)
            .send()
            .await?;
        let resp = self.check_response(resp).await?;
        read_bounded_json(resp).await
    }

    pub async fn get_domain(&self, app_name: &str) -> Result<DomainResponse, ApiError> {
        let resp = self
            .http
            .get(self.url(&format!("/apps/{app_name}/domain")))
            .headers(self.auth_headers()?)
            .send()
            .await?;
        let resp = self.check_response(resp).await?;
        read_bounded_json(resp).await
    }

    pub async fn delete_custom_domain(&self, app_name: &str, domain: &str) -> Result<(), ApiError> {
        let idempotency_key = hosted_mutation_idempotency_key("delete-domain");
        let resp = self
            .http
            .delete(self.url(&format!("/apps/{app_name}/domains/{domain}")))
            .headers(self.auth_headers()?)
            .header("Idempotency-Key", &idempotency_key)
            .send()
            .await?;
        self.check_response(resp).await?;
        Ok(())
    }

    // --- Unlock ---

    pub async fn get_unlock_endpoint(
        &self,
        app_name: &str,
    ) -> Result<UnlockEndpointResponse, ApiError> {
        let resp = self
            .http
            .get(self.url(&format!("/apps/{}/unlock/endpoint", path_segment(app_name))))
            .headers(self.auth_headers()?)
            .send()
            .await?;
        let resp = self.check_response(resp).await?;
        read_bounded_json(resp).await
    }

    pub async fn get_unlock_status(
        &self,
        app_name: &str,
    ) -> Result<UnlockStatusResponse, ApiError> {
        let resp = self
            .http
            .get(self.url(&format!("/apps/{}/unlock/status", path_segment(app_name))))
            .headers(self.auth_headers()?)
            .send()
            .await?;
        let resp = self.check_response(resp).await?;
        read_bounded_json(resp).await
    }

    pub async fn update_unlock_mode(
        &self,
        app_name: &str,
        req: &UpdateUnlockModeRequest,
    ) -> Result<UpdateUnlockModeResponse, ApiError> {
        let idempotency_key = hosted_mutation_idempotency_key("unlock-mode");
        let resp = self
            .http
            .put(self.url(&format!("/apps/{app_name}/unlock/mode")))
            .headers(self.auth_headers()?)
            .header("Idempotency-Key", &idempotency_key)
            .json(req)
            .send()
            .await?;
        let resp = self.check_response(resp).await?;
        read_bounded_json(resp).await
    }

    /// Clear the app's pinned TEE chip (cap#379): the next attested
    /// unlock-mode transition re-pins.
    pub async fn clear_tee_chip_pin(&self, app_name: &str) -> Result<serde_json::Value, ApiError> {
        let idempotency_key = hosted_mutation_idempotency_key("clear-tee-chip-pin");
        let resp = self
            .http
            .delete(self.url(&format!("/apps/{}/tee-chip-pin", path_segment(app_name))))
            .headers(self.auth_headers()?)
            .header("Idempotency-Key", &idempotency_key)
            .send()
            .await?;
        let resp = self.check_response(resp).await?;
        read_bounded_json(resp).await
    }

    // --- Orgs ---

    pub async fn create_org(&self, req: &CreateOrgRequest) -> Result<OrgResponse, ApiError> {
        let resp = self
            .http
            .post(self.url("/orgs"))
            .headers(self.auth_headers()?)
            .json(req)
            .send()
            .await?;
        let resp = self.check_response(resp).await?;
        read_bounded_json(resp).await
    }

    pub async fn list_orgs(&self) -> Result<Vec<OrgResponse>, ApiError> {
        let resp = self
            .http
            .get(self.url("/orgs"))
            .headers(self.auth_headers()?)
            .send()
            .await?;
        let resp = self.check_response(resp).await?;
        read_bounded_json(resp).await
    }

    pub async fn invite_member(&self, org_name: &str, req: &InviteRequest) -> Result<(), ApiError> {
        let resp = self
            .http
            .post(self.url(&format!("/orgs/{org_name}/invite")))
            .headers(self.auth_headers()?)
            .json(req)
            .send()
            .await?;
        self.check_response(resp).await?;
        Ok(())
    }

    pub async fn list_members(&self, org_name: &str) -> Result<Vec<MemberResponse>, ApiError> {
        let resp = self
            .http
            .get(self.url(&format!("/orgs/{org_name}/members")))
            .headers(self.auth_headers()?)
            .send()
            .await?;
        let resp = self.check_response(resp).await?;
        read_bounded_json(resp).await
    }

    pub async fn register_public_key(
        &self,
        req: &RegisterPublicKeyRequest,
    ) -> Result<RegisterPublicKeyResponse, ApiError> {
        let resp = self
            .http
            .post(self.url("/users/me/public-keys"))
            .headers(self.auth_headers()?)
            .json(req)
            .send()
            .await?;
        let resp = self.check_response(resp).await?;
        read_bounded_json(resp).await
    }

    pub async fn put_org_keyring(
        &self,
        org_name: &str,
        req: &PutOrgKeyringRequest,
    ) -> Result<OrgKeyringResponse, ApiError> {
        let resp = self
            .http
            .put(self.url(&format!("/orgs/{org_name}/keyring")))
            .headers(self.auth_headers()?)
            .json(req)
            .send()
            .await?;
        let resp = self.check_response(resp).await?;
        read_bounded_json(resp).await
    }

    pub async fn get_org_keyring(&self, org_name: &str) -> Result<OrgKeyringResponse, ApiError> {
        let resp = self
            .http
            .get(self.url(&format!("/orgs/{org_name}/keyring")))
            .headers(self.auth_headers()?)
            .send()
            .await?;
        let resp = self.check_response(resp).await?;
        read_bounded_json(resp).await
    }

    pub async fn bootstrap_signing_service_owner(
        &self,
        org_name: &str,
        req: &BootstrapSigningServiceRequest,
    ) -> Result<BootstrapSigningServiceResponse, ApiError> {
        let resp = self
            .http
            .post(self.url(&format!(
                "/orgs/{org_name}/keyring/bootstrap-signing-service"
            )))
            .headers(self.auth_headers()?)
            .json(req)
            .send()
            .await?;
        let resp = self.check_response(resp).await?;
        read_bounded_json(resp).await
    }

    pub async fn rotate_org_owner(
        &self,
        org_name: &str,
        req: &RotateOrgOwnerRequest,
    ) -> Result<RotateOrgOwnerResponse, ApiError> {
        let resp = self
            .http
            .post(self.url(&format!("/orgs/{org_name}/keyring/rotate-owner")))
            .headers(self.auth_headers()?)
            .json(req)
            .send()
            .await?;
        let resp = self.check_response(resp).await?;
        read_bounded_json(resp).await
    }
}

/// Shared per-request timeout for CAP API calls. Generous by design -- it
/// matches the CLI's maximum deploy health budget -- so legitimately slow
/// deploy/setup calls are never cut, while a stalled response can no longer
/// hold a wait loop open indefinitely (the terminal-diagnostic probes were
/// already budgeted; this bounds the surrounding wait-loop API calls too).
const API_REQUEST_TIMEOUT_SECONDS: u64 = 900;

/// Upper bound for a single JSON response body read from the CAP API. Real
/// responses are a few KiB; 16 MiB is a generous ceiling that still stops a
/// hostile or compromised API from streaming an unbounded body into CLI
/// memory. Checked against `content-length` and again per chunk, so streaming
/// bodies without a declared length cannot bypass the limit.
pub const MAX_API_RESPONSE_BODY_BYTES: usize = 16 * 1024 * 1024;

/// Error bodies carry a short code/message envelope; anything larger is not
/// a legitimate error payload.
const MAX_API_ERROR_BODY_BYTES: usize = 64 * 1024;

/// Deferred-409 same-key retry bounds for the signer PATCH (set + rotate):
/// at most two retries (~30 s total budget), each sleep clamped to the
/// window around the server's `retry_after` hint (missing hint -> default).
const SIGNER_DEFERRED_MAX_RETRIES: u32 = 2;
const SIGNER_DEFERRED_RETRY_AFTER_MIN_SECONDS: i64 = 1;
const SIGNER_DEFERRED_RETRY_AFTER_MAX_SECONDS: i64 = 15;
const SIGNER_DEFERRED_RETRY_AFTER_DEFAULT_SECONDS: i64 = 5;

/// One fresh `Idempotency-Key` per signer command invocation: CAP's
/// idempotency lease binds the request to the key and the deferred
/// publication checkpoint is reclaimed only by a SAME-key retry, so every
/// retry of one invocation reuses it while a later invocation starts a new
/// lease. Random, not derived from the body -- a deterministic key would
/// let a later invocation replay an old lease.
fn signer_idempotency_key() -> String {
    format!("cli-signer:{}", uuid::Uuid::new_v4())
}

/// One fresh `Idempotency-Key` per CLI invocation for every hosted app
/// mutation that has no more specific key pattern -- the cap#437 signer
/// rule. Random, not derived from the body (a deterministic key would let
/// a later invocation replay an old lease), minted once per invocation so
/// the invocation's own bounded retries (the deploy 202-settle replays)
/// reuse it and reclaim a checkpointed CAP deferral by construction: the
/// PaaS relay prefers a client-sent key over its per-request mint
/// (`cli_cap_idempotency_key`, cap_proxy.rs).
pub fn hosted_mutation_idempotency_key(op: &str) -> String {
    format!("cli-{op}:{}", uuid::Uuid::new_v4())
}

/// CAP's deferred-409 contract: the request is deferred under a live or
/// reapplied idempotency lease and the caller must retry with the same key
/// (`idempotency_disposition: "deferred"`; the legacy `disposition`
/// field carries the same statement). The CLI acts on it only for the
/// signer PATCH; everything else -- including a legacy in-progress 409
/// without the deferred stamp -- passes through untouched.
pub fn is_deferred_idempotency_in_progress(error: &ApiError) -> bool {
    let ApiError::Api {
        status,
        code,
        idempotency_disposition,
        ..
    } = error
    else {
        return false;
    };
    *status == 409
        && code.as_deref() == Some("idempotency_request_in_progress")
        && idempotency_disposition.as_deref() == Some("deferred")
}

/// Convert a non-success response into its `ApiError` and, separately, the
/// raw `retry_after` seconds the body carried. The hint is already folded
/// into the composed message; it is surfaced on its own so callers that
/// ACT on the server's lease hint (the deferred-409 same-key retry) do not
/// parse prose back out of the display string.
async fn response_error(
    resp: reqwest::Response,
    platform_resolves_runtime_class: bool,
) -> (ApiError, Option<i64>) {
    let status_code = resp.status().as_u16();
    // Bound the error-body read too: a hostile API must not be able
    // to stream an unbounded "error" body into CLI memory either.
    let (composed, retry_after) = match read_bounded_body(resp, MAX_API_ERROR_BODY_BYTES).await {
        Ok(bytes) => match serde_json::from_slice::<ApiErrorBody>(&bytes) {
            Ok(body) => {
                let retry_after = body.retry_after;
                (
                    compose_api_error_for(status_code, body, platform_resolves_runtime_class),
                    retry_after,
                )
            }
            Err(_) => (ComposedApiError::plain(format!("HTTP {status_code}")), None),
        },
        Err(ApiError::ResponseTooLarge(cap)) => (
            ComposedApiError::plain(format!(
                "HTTP {status_code} (error body exceeded {cap}-byte cap)"
            )),
            None,
        ),
        Err(_) => (ComposedApiError::plain(format!("HTTP {status_code}")), None),
    };
    (
        ApiError::Api {
            status: status_code,
            code: composed.code,
            message: composed.message,
            idempotency_disposition: composed.idempotency_disposition,
        },
        retry_after,
    )
}

fn http_client_for(url: &str) -> reqwest::Client {
    http_client_builder_for(url)
        .timeout(std::time::Duration::from_secs(API_REQUEST_TIMEOUT_SECONDS))
        .build()
        .expect("failed to build HTTP client")
}

fn http_client_builder_for(url: &str) -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        .user_agent(format!("enclava-cli/{}", env!("CARGO_PKG_VERSION")))
        .https_only(!loopback_http_url(url))
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(std::time::Duration::from_secs(API_REQUEST_TIMEOUT_SECONDS))
        .read_timeout(std::time::Duration::from_secs(API_REQUEST_TIMEOUT_SECONDS))
}

/// Bounded body read shared by every JSON decode: the declared
/// `content-length` is checked first and each streamed chunk is checked
/// again, so a body without a declared length cannot bypass the cap.
pub async fn read_bounded_body(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>, ApiError> {
    if resp
        .content_length()
        .is_some_and(|length| length > max_bytes as u64)
    {
        return Err(ApiError::ResponseTooLarge(max_bytes));
    }
    let mut body = Vec::new();
    while let Some(chunk) = resp.chunk().await? {
        if chunk.len() > max_bytes.saturating_sub(body.len()) {
            return Err(ApiError::ResponseTooLarge(max_bytes));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// Read one API JSON response, bounded by `MAX_API_RESPONSE_BODY_BYTES`.
async fn read_bounded_json<T: serde::de::DeserializeOwned>(
    resp: reqwest::Response,
) -> Result<T, ApiError> {
    let bytes = read_bounded_body(resp, MAX_API_RESPONSE_BODY_BYTES).await?;
    Ok(serde_json::from_slice(&bytes)?)
}

fn path_segment(value: &str) -> String {
    let mut encoded = String::with_capacity(value.len());
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                encoded.push(byte as char)
            }
            _ => encoded.push_str(&format!("%{byte:02X}")),
        }
    }
    encoded
}

pub(crate) fn template_instance_idempotency_key(req: &CreateTemplateInstanceRequest) -> String {
    let mut value = serde_json::json!({
        "template_slug": req.template_slug,
        "instance_name": req.instance_name,
        "config": req.config,
        "bootstrap_pubkey_hash": req.bootstrap_pubkey_hash,
        "customer_descriptor_blob_sha256": optional_sha256_hex(req.customer_descriptor_blob.as_deref()),
        "org_keyring_blob_sha256": optional_sha256_hex(req.org_keyring_blob.as_deref()),
        "signed_policy_artifact_sha256": optional_sha256_hex(req.signed_policy_artifact.as_deref()),
    });
    if let Some(seconds) = req.customer_config_roll_hold_seconds {
        value["customer_config_roll_hold_seconds"] = serde_json::json!(seconds);
    }
    let body = serde_json::to_vec(&value).unwrap_or_else(|_| {
        format!(
            "{}:{}:{}:{}:{}:{}:{}:{}",
            req.template_slug,
            req.instance_name,
            req.config,
            req.bootstrap_pubkey_hash.as_deref().unwrap_or(""),
            optional_sha256_hex(req.customer_descriptor_blob.as_deref()).unwrap_or_default(),
            optional_sha256_hex(req.org_keyring_blob.as_deref()).unwrap_or_default(),
            optional_sha256_hex(req.signed_policy_artifact.as_deref()).unwrap_or_default(),
            req.customer_config_roll_hold_seconds
                .map(|seconds| seconds.to_string())
                .unwrap_or_default()
        )
        .into_bytes()
    });
    let digest = Sha256::digest(body);
    format!(
        "template-instance-{}-{}-{}",
        req.template_slug,
        req.instance_name,
        &hex::encode(digest)[..16]
    )
}

fn optional_sha256_hex(value: Option<&str>) -> Option<String> {
    value.map(|value| hex::encode(Sha256::digest(value.as_bytes())))
}

/// Compose the display code/message pair from a structured API error body.
/// Pure so the in-band lane-hint suffix format -- a cross-repo display
/// surface -- stays pinned by unit tests. The `label: message` prefix is
/// decided before the parenthetical suffixes so a body that carries only a
/// code (the Busy/defer shapes) prints the label once, not twice.
struct ComposedApiError {
    code: Option<String>,
    message: String,
    idempotency_disposition: Option<String>,
}

impl ComposedApiError {
    fn plain(message: String) -> Self {
        Self {
            code: None,
            message,
            idempotency_disposition: None,
        }
    }
}

/// PaaS keeps only these two stamps. Any other value is upstream noise and
/// must not decide whether a stored template-deploy request is discarded.
fn accepted_idempotency_disposition(value: Option<String>) -> Option<String> {
    value.filter(|value| matches!(value.as_str(), "completed" | "deferred"))
}

/// The one actionable line for the small-shape admission refusals, or
/// `None` for every other `reason` (and for a body without one).
///
/// Where the platform decides each app's runtime class
/// (`platform_resolves_runtime_class`), the class is not a function of the
/// memory limit: an app on the small class stays on it at any size, so the
/// line does not suggest a memory change. Against every other platform the
/// lines are the ones this CLI has always printed.
fn small_shape_refusal_hint(
    reason: Option<&str>,
    platform_resolves_runtime_class: bool,
) -> Option<&'static str> {
    match (reason, platform_resolves_runtime_class) {
        (Some("small_runtime_class_unavailable"), false) => Some(
            "memory below 512Mi needs the runtime class kata-qemu-snp-small, which this \
             installation does not have: raise memory to 512Mi or above, or ask the \
             installation operator for the class",
        ),
        (Some("runtime_class_unreadable"), false) => Some(
            "memory below 512Mi needs the runtime class kata-qemu-snp-small, which could not \
             be read from the cluster; retry or raise memory to 512Mi or above",
        ),
        (Some("small_runtime_class_unavailable"), true) => Some(
            "this deployment needs the runtime class kata-qemu-snp-small, which this \
             installation does not have: ask the installation operator for the class",
        ),
        (Some("runtime_class_unreadable"), true) => Some(
            "the runtime class kata-qemu-snp-small could not be read from the cluster; retry \
             the deployment",
        ),
        _ => None,
    }
}

/// The one actionable line for the refusals of an app's workload recipe,
/// or `None` for every other `reason`. The server's own sentence says what
/// happened; this says what to do.
fn recipe_refusal_hint(reason: Option<&str>) -> Option<&'static str> {
    match reason {
        Some("image_too_large_for_recipe") => Some(
            "this app only takes small images: deploy a smaller image, or create a new app \
             with memory 512Mi or above, which takes any image",
        ),
        Some("image_size_unreadable") => Some(
            "the platform could not read the image's size from its registry: retry if the \
             registry was unreachable or busy; an image the platform is refused cannot be used \
             by this app",
        ),
        Some("image_manifest_unsupported") => {
            Some("publish the image with a linux/amd64 image manifest and deploy that digest")
        }
        Some("recipe_requires_read_only_root") => Some(
            "the rootful-sudo profile needs memory 512Mi or above on an app created for it: \
             create a new app with that memory, or use a profile with a read-only root",
        ),
        Some("runtime_class_mismatch") => {
            Some("upgrade the enclava CLI to the current release and deploy again")
        }
        Some("signing_service_outdated") => Some(
            "the platform's policy signing service is older than its API; nothing was \
             deployed. Report this to the installation operator",
        ),
        _ => None,
    }
}

/// [`compose_api_error_for`] against a platform that does not decide runtime
/// classes: the composition this CLI has always produced.
#[cfg(test)]
fn compose_api_error(status_code: u16, body: ApiErrorBody) -> ComposedApiError {
    compose_api_error_for(status_code, body, false)
}

fn compose_api_error_for(
    status_code: u16,
    body: ApiErrorBody,
    platform_resolves_runtime_class: bool,
) -> ComposedApiError {
    let idempotency_disposition = accepted_idempotency_disposition(body.idempotency_disposition);
    let code = body.code.or_else(|| body.error.clone());
    let label = code
        .clone()
        .unwrap_or_else(|| format!("HTTP {status_code}"));
    let mut message = body
        .message
        .or(body.detail)
        .unwrap_or_else(|| label.clone());
    let prefixed = message != label;
    // Read before the generic append below moves the field.
    let small_shape_hint =
        small_shape_refusal_hint(body.reason.as_deref(), platform_resolves_runtime_class)
            .or_else(|| recipe_refusal_hint(body.reason.as_deref()));
    if let Some(reason) = body.reason {
        message = format!("{message} ({reason})");
    }
    if let Some(cause) = body.cause {
        message = format!("{message} (cause: {cause})");
    }
    // The masked upstream failure behind a recovery-required receipt
    // (cap#422): the status and code-shaped error the API kept when the
    // 5xx was converted. Old servers omit the field entirely.
    if let Some(upstream) = body.outcome_cause {
        let code = upstream.error.as_deref().unwrap_or("unavailable");
        message = format!("{message} (upstream: {code}, HTTP {})", upstream.status);
    }
    // Carry the lane hints in-band so every surface
    // (deploy, destroy, config, domains) shows them without
    // per-command plumbing; old servers simply omit them.
    if let Some(held_by) = body.held_by {
        message = format!("{message} (held by: {held_by})");
    }
    if let Some(retry_after) = body.retry_after {
        message = format!("{message} (retry after ~{retry_after}s)");
    }
    // Same client-side remediation pattern: the expected ACME delegation
    // pair travels only with this code and is actionable, not hostile,
    // text.
    if code.as_deref() == Some("acme_delegation_missing")
        && let (Some(name), Some(target)) = (&body.acme_cname_name, &body.acme_cname_target)
    {
        message = format!("{message} (publish CNAME {name} -> {target})");
    }
    // The small-shape admission refusal (enclava-labs/cap#545) carries its
    // remediation the same way: matched on the `reason` FIELD value, never
    // on message text, and printed as one actionable line.
    if let Some(line) = small_shape_hint {
        message = format!("{message}\nhint: {line}");
    }
    // Contract v1 (policy-templates#23): the typed guest-pull group
    // errors carry the missing groups — actionable remediation text, not
    // hostile provider output.
    if matches!(
        code.as_deref(),
        Some("genpolicy_guest_pull_groups_required") | Some("pod_supplemental_groups_insufficient")
    ) && let Some(groups) = &body.missing_pod_supplemental_groups
    {
        let rendered = groups
            .iter()
            .map(|g| g.to_string())
            .collect::<Vec<_>>()
            .join(", ");
        message = format!("{message} (missing pod supplemental groups: {rendered})");
    }
    // The hosted sanitizer drops provider message text by design, so this one
    // known code carries its remediation client-side.
    if code.as_deref() == Some("stale_owner_seed") {
        message = format!(
            "{message} (a previous instance's teardown is incomplete: ask the platform operator to erase the stale owner seed in KBS and clear the recorded waiver, or choose a different app name)"
        );
    }
    // Hosted proxy keeps the allowlisted code and drops `detail`
    // (enclava-paas `sanitize_cap_observation` allowlists
    // `signed_artifact_mismatch` and collapses only unknown codes to
    // `cap_operation_rejected`). A bare mismatch after a CLI or platform
    // upgrade is the engine-contract brick (cap#196): name the pin and the
    // fix even when the hashes never arrive. Direct CAP clients get `detail`
    // instead, so this branch must not fire when a diagnostic was forwarded.
    if code.as_deref() == Some("signed_artifact_mismatch") && !prefixed {
        let pinned = enclava_engine::manifest::cc_init_data::CC_INIT_DATA_CONTRACT_VERSION;
        message = format!(
            "{message} (the hosted proxy omitted the field diagnostic, so this message cannot name which signed field mismatched; this CLI pins cc_init_data contract {pinned}. If this deploy failed after a CLI or platform upgrade, the usual cause is engine-contract skew: upgrade this CLI from a trusted source if the platform was upgraded, or wait for the platform rollout if you upgraded the CLI first)"
        );
    }
    if prefixed {
        ComposedApiError {
            code,
            message: format!("{label}: {message}"),
            idempotency_disposition,
        }
    } else {
        ComposedApiError {
            code,
            message,
            idempotency_disposition,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn follow_logs_outlives_the_regular_request_deadline() {
        use std::time::Duration;
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base_url = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            for _ in 0..2 {
                let (stream, _) = listener.accept().await.unwrap();
                let mut reader = BufReader::new(stream);
                let mut line = String::new();
                while reader.read_line(&mut line).await.unwrap() != 0 {
                    if line == "\r\n" {
                        break;
                    }
                    line.clear();
                }
                let mut stream = reader.into_inner();
                stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 13\r\nConnection: close\r\n\r\nfirst\n").await.unwrap();
                tokio::time::sleep(Duration::from_millis(200)).await;
                let _ = stream.write_all(b"second\n").await;
            }
        });
        let mut client = ApiClient::new(&base_url, Some("test-session".to_string()));
        client.http = reqwest::Client::builder()
            .timeout(Duration::from_millis(50))
            .build()
            .unwrap();

        let response = client.get_logs("test-app", true).await.unwrap();
        assert_eq!(response.text().await.unwrap(), "first\nsecond\n");
        let response = client.get_logs("test-app", false).await;
        let error = match response {
            Ok(response) => response.bytes().await.unwrap_err(),
            Err(ApiError::Http(error)) => error,
            Err(error) => panic!("unexpected request error: {error}"),
        };
        assert!(error.is_timeout());
        server.await.unwrap();
    }

    #[tokio::test]
    async fn follow_error_body_has_a_total_deadline_despite_trickling_data() {
        use std::time::Duration;
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base_url = format!("http://{}", listener.local_addr().unwrap());
        let (headers_sent, headers_received) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            stream.set_nodelay(true).unwrap();
            let mut reader = BufReader::new(stream);
            let mut line = String::new();
            while reader.read_line(&mut line).await.unwrap() != 0 {
                if line == "\r\n" {
                    break;
                }
                line.clear();
            }
            let mut stream = reader.into_inner();
            stream.write_all(b"HTTP/1.1 403 Forbidden\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n").await.unwrap();
            headers_sent.send(()).unwrap();
            loop {
                tokio::time::sleep(Duration::from_secs(1)).await;
                if stream.write_all(b"1\r\nx\r\n").await.is_err() {
                    break;
                }
            }
        });
        let client = ApiClient::new(&base_url, Some("test-session".to_string()));
        let request = tokio::spawn(async move { client.get_logs("test-app", true).await });
        headers_received.await.unwrap();
        tokio::time::pause();
        let started = tokio::time::Instant::now();
        let error = request.await.unwrap().unwrap_err();
        server.abort();
        let _ = server.await;
        assert!(
            matches!(error, ApiError::Api { status: 0, code: Some(code), .. } if code == "request_timeout")
        );
        assert!(started.elapsed() < Duration::from_secs(API_REQUEST_TIMEOUT_SECONDS * 2));
    }

    /// Serve exactly one HTTP request on `listener`, answering with
    /// `response`, then close. The destroy tests below use raw sockets so
    /// the status line and body bytes are exactly what the test asserts on.
    async fn serve_once(listener: tokio::net::TcpListener, response: Vec<u8>) {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        let (stream, _) = listener.accept().await.unwrap();
        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        while reader.read_line(&mut line).await.unwrap() != 0 {
            if line == "\r\n" {
                break;
            }
            line.clear();
        }
        let mut stream = reader.into_inner();
        stream.write_all(&response).await.unwrap();
    }

    async fn delete_test_client() -> (ApiClient, tokio::net::TcpListener) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base_url = format!("http://{}", listener.local_addr().unwrap());
        let client = ApiClient::new(&base_url, Some("test-session".to_string()));
        (client, listener)
    }

    /// #460: the 202 accepted body the hosted paas answers for a queued
    /// destroy (field names verbatim from `hosted_operation_accepted_response`).
    async fn answer_delete(
        client: ApiClient,
        listener: tokio::net::TcpListener,
        status_and_body: Vec<u8>,
    ) -> Result<Option<DestroyAccepted>, ApiError> {
        let server = tokio::spawn(serve_once(listener, status_and_body));
        let result = client.delete_app("test-app").await;
        server.await.unwrap();
        result
    }

    #[tokio::test]
    async fn delete_reads_the_202_destroy_body() {
        let (client, listener) = delete_test_client().await;
        let body = concat!(
            "HTTP/1.1 202 Accepted\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n",
            "{\"status\":\"accepted\",\"operation_id\":\"op_202\",\"operation_kind\":\"app_delete\",",
            "\"app_name\":\"test-app\",\"message\":\"Hosted operation accepted and is still settling; ",
            "the app's status read reports its progress, and retrying the same request after it settles replays the settled outcome\"}"
        );
        let accepted = answer_delete(client, listener, body.bytes().collect())
            .await
            .expect("the 202 body must decode")
            .expect("the 202 answer carries the operation body");
        assert_eq!(accepted.status, "accepted");
        assert_eq!(accepted.operation_id, "op_202");
        assert_eq!(accepted.operation_kind, "app_delete");
        assert_eq!(accepted.app_name, "test-app");
        assert_eq!(
            accepted.message,
            "Hosted operation accepted and is still settling; the app's status read reports its progress, and retrying the same request after it settles replays the settled outcome"
        );
    }

    #[tokio::test]
    async fn delete_treats_the_204_of_an_older_platform_as_a_silent_success() {
        let (client, listener) = delete_test_client().await;
        let response = b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n".to_vec();
        let accepted = answer_delete(client, listener, response)
            .await
            .expect("the 204 must succeed");
        assert!(accepted.is_none(), "the 204 carries no body to report");
    }

    #[tokio::test]
    async fn delete_treats_the_settled_200_relay_as_a_silent_success() {
        let (client, listener) = delete_test_client().await;
        let body = concat!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n",
            "{\"status\":\"deleted\"}"
        );
        let accepted = answer_delete(client, listener, body.bytes().collect())
            .await
            .expect("the settled 200 must succeed");
        assert!(
            accepted.is_none(),
            "the settled relay body is not the accepted shape: nothing to queue-report"
        );
    }

    #[tokio::test]
    async fn delete_parses_a_202_body_with_unknown_extra_fields() {
        let (client, listener) = delete_test_client().await;
        let body = concat!(
            "HTTP/1.1 202 Accepted\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n",
            "{\"status\":\"accepted\",\"operation_id\":\"op_9\",\"operation_kind\":\"app_delete\",",
            "\"app_name\":\"test-app\",\"message\":\"queued\",\"queue_position\":7}"
        );
        let accepted = answer_delete(client, listener, body.bytes().collect())
            .await
            .expect("unknown fields must not reject the body")
            .expect("the 202 answer carries the operation body");
        assert_eq!(accepted.operation_id, "op_9");
        assert_eq!(accepted.message, "queued");
    }

    #[test]
    fn api_error_message_carries_lane_hints_in_band() {
        let body: ApiErrorBody = serde_json::from_value(serde_json::json!({
            "error": "app mutation already in progress",
            "held_by": "app_delete",
            "retry_after": 42
        }))
        .expect("busy body decodes");
        let ComposedApiError { code, message, .. } = compose_api_error(409, body);
        assert_eq!(code.as_deref(), Some("app mutation already in progress"));
        assert_eq!(
            message,
            "app mutation already in progress (held by: app_delete) (retry after ~42s)"
        );
    }

    #[test]
    fn api_error_message_prints_code_only_bodies_once() {
        let body: ApiErrorBody = serde_json::from_value(serde_json::json!({
            "error": "idempotency_request_in_progress"
        }))
        .expect("defer body decodes");
        let ComposedApiError { code, message, .. } = compose_api_error(409, body);
        assert_eq!(code.as_deref(), Some("idempotency_request_in_progress"));
        assert_eq!(message, "idempotency_request_in_progress");
    }

    #[test]
    fn recovery_required_receipt_carries_the_masked_upstream_cause() {
        // cap#422: the API's recovery-required 409 carries the masked 5xx's
        // status and code-shaped error; the CLI renders it so the user can
        // act on the real failure.
        let body: ApiErrorBody = serde_json::from_value(serde_json::json!({
            "error": "idempotency_recovery_required",
            "retryable": false,
            "disposition": "reconcile_then_retry_with_new_key",
            "idempotency_disposition": "completed",
            "outcome_cause": {
                "status": 502,
                "error": "edge_route_backend_unavailable"
            }
        }))
        .expect("recovery receipt decodes");
        let ComposedApiError { code, message, .. } = compose_api_error(409, body);
        assert_eq!(code.as_deref(), Some("idempotency_recovery_required"));
        assert_eq!(
            message,
            "idempotency_recovery_required (upstream: edge_route_backend_unavailable, HTTP 502)"
        );

        // A degraded cause (no code-shaped error) still renders a fixed code.
        let body: ApiErrorBody = serde_json::from_value(serde_json::json!({
            "error": "idempotency_recovery_required",
            "outcome_cause": { "status": 500 }
        }))
        .expect("degraded cause decodes");
        let ComposedApiError { message, .. } = compose_api_error(409, body);
        assert_eq!(
            message,
            "idempotency_recovery_required (upstream: unavailable, HTTP 500)"
        );

        // An old server without the field: the bare code still composes.
        let body: ApiErrorBody = serde_json::from_value(serde_json::json!({
            "error": "idempotency_recovery_required"
        }))
        .expect("legacy receipt decodes");
        let ComposedApiError { message, .. } = compose_api_error(409, body);
        assert_eq!(message, "idempotency_recovery_required");
    }

    #[test]
    fn delegation_missing_error_carries_the_cname_pair() {
        let body: ApiErrorBody = serde_json::from_value(serde_json::json!({
            "error": "acme_delegation_missing",
            "acme_cname_name": "_acme-challenge.app.example.com",
            "acme_cname_target": "app.example.com.acme.managed.test"
        }))
        .unwrap();
        let composed = compose_api_error(422, body);
        assert_eq!(composed.code.as_deref(), Some("acme_delegation_missing"));
        assert_eq!(
            composed.message,
            "acme_delegation_missing (publish CNAME _acme-challenge.app.example.com -> app.example.com.acme.managed.test)"
        );

        // Without the pair (older server): the bare code still composes.
        let body: ApiErrorBody = serde_json::from_value(serde_json::json!({
            "error": "acme_delegation_missing"
        }))
        .unwrap();
        let composed = compose_api_error(422, body);
        assert_eq!(composed.message, "acme_delegation_missing");

        // Other codes never print a CNAME remediation.
        let body: ApiErrorBody = serde_json::from_value(serde_json::json!({
            "error": "app_not_found",
            "acme_cname_name": "_acme-challenge.app.example.com",
            "acme_cname_target": "app.example.com.acme.managed.test"
        }))
        .unwrap();
        let composed = compose_api_error(404, body);
        assert_eq!(composed.message, "app_not_found");
    }

    #[test]
    fn small_shape_refusal_prints_one_actionable_line() {
        // cap#545: the API answers 422 in the existing validation shape
        // plus the additive `reason`; the CLI prints exactly one actionable
        // line, matched on the FIELD value.
        let compose = |reason: Option<&str>| {
            let mut body = serde_json::json!({
                "error": "deployment_validation_error",
                "detail": "memory limits below 512Mi render with the RuntimeClass kata-qemu-snp-small"
            });
            if let Some(reason) = reason {
                body["reason"] = serde_json::json!(reason);
            }
            compose_api_error(422, serde_json::from_value(body).unwrap())
        };
        let composed = compose(Some("small_runtime_class_unavailable"));
        assert_eq!(
            composed.code.as_deref(),
            Some("deployment_validation_error")
        );
        assert_eq!(
            composed.message,
            "deployment_validation_error: memory limits below 512Mi render with the RuntimeClass \
             kata-qemu-snp-small (small_runtime_class_unavailable)\nhint: memory below 512Mi needs \
             the runtime class kata-qemu-snp-small, which this installation does not have: raise \
             memory to 512Mi or above, or ask the installation operator for the class"
        );
        let composed = compose(Some("runtime_class_unreadable"));
        assert_eq!(
            composed.message,
            "deployment_validation_error: memory limits below 512Mi render with the RuntimeClass \
             kata-qemu-snp-small (runtime_class_unreadable)\nhint: memory below 512Mi needs the \
             runtime class kata-qemu-snp-small, which could not be read from the cluster; retry or \
             raise memory to 512Mi or above"
        );
        // The workload-recipe refusals each carry one line saying what to
        // do, matched on the FIELD value like the two above.
        for (reason, hint) in [
            (
                "image_too_large_for_recipe",
                "this app only takes small images: deploy a smaller image, or create a new app \
                 with memory 512Mi or above, which takes any image",
            ),
            (
                "image_size_unreadable",
                "the platform could not read the image's size from its registry: retry if the \
                 registry was unreachable or busy; an image the platform is refused cannot be \
                 used by this app",
            ),
            (
                "image_manifest_unsupported",
                "publish the image with a linux/amd64 image manifest and deploy that digest",
            ),
            (
                "recipe_requires_read_only_root",
                "the rootful-sudo profile needs memory 512Mi or above on an app created for it: \
                 create a new app with that memory, or use a profile with a read-only root",
            ),
            (
                "runtime_class_mismatch",
                "upgrade the enclava CLI to the current release and deploy again",
            ),
            (
                "signing_service_outdated",
                "the platform's policy signing service is older than its API; nothing was \
                 deployed. Report this to the installation operator",
            ),
        ] {
            assert_eq!(
                compose(Some(reason)).message,
                format!(
                    "deployment_validation_error: memory limits below 512Mi render with the \
                     RuntimeClass kata-qemu-snp-small ({reason})\nhint: {hint}"
                ),
                "{reason}"
            );
        }
        // Against a platform that decides the runtime class itself, the two
        // class refusals keep their text and lose the memory advice: there
        // an app on the small class stays on it at any size. Everything
        // else is composed identically.
        let compose_resolving = |reason: &str| {
            compose_api_error_for(
                422,
                serde_json::from_value(serde_json::json!({
                    "error": "deployment_validation_error",
                    "detail": "this deployment renders with the RuntimeClass kata-qemu-snp-small",
                    "reason": reason,
                }))
                .unwrap(),
                true,
            )
            .message
        };
        assert_eq!(
            compose_resolving("small_runtime_class_unavailable"),
            "deployment_validation_error: this deployment renders with the RuntimeClass \
             kata-qemu-snp-small (small_runtime_class_unavailable)\nhint: this deployment needs \
             the runtime class kata-qemu-snp-small, which this installation does not have: ask \
             the installation operator for the class"
        );
        assert_eq!(
            compose_resolving("runtime_class_unreadable"),
            "deployment_validation_error: this deployment renders with the RuntimeClass \
             kata-qemu-snp-small (runtime_class_unreadable)\nhint: the runtime class \
             kata-qemu-snp-small could not be read from the cluster; retry the deployment"
        );
        for reason in [
            "small_runtime_class_unavailable",
            "runtime_class_unreadable",
        ] {
            assert!(!compose_resolving(reason).contains("512Mi"), "{reason}");
        }
        assert_eq!(
            compose_resolving("image_size_unreadable"),
            "deployment_validation_error: this deployment renders with the RuntimeClass \
             kata-qemu-snp-small (image_size_unreadable)\nhint: the platform could not read \
             the image's size from its registry: retry if the registry was unreachable or \
             busy; an image the platform is refused cannot be used by this app"
        );
        assert_eq!(
            compose_resolving("something_else"),
            "deployment_validation_error: this deployment renders with the RuntimeClass \
             kata-qemu-snp-small (something_else)"
        );
        // Every other reason, and no reason at all, render exactly as today.
        assert_eq!(
            compose(Some("something_else")).message,
            "deployment_validation_error: memory limits below 512Mi render with the RuntimeClass \
             kata-qemu-snp-small (something_else)"
        );
        assert_eq!(
            compose(None).message,
            "deployment_validation_error: memory limits below 512Mi render with the RuntimeClass \
             kata-qemu-snp-small"
        );
        // The line is matched on the field, never on text: the same words in
        // the detail without the field print no hint.
        assert!(!compose(None).message.contains("hint:"));
    }

    /// The hint follows what the platform said about itself: a client that
    /// read a deployment context reporting class resolution prints the
    /// class refusals without memory advice, and a client that read one
    /// without the flag prints them as before.
    #[tokio::test]
    async fn class_refusal_hint_follows_the_platforms_deployment_context() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        async fn platform(resolves_runtime_class: bool) -> ApiClient {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            tokio::spawn(async move {
                let mut context = serde_json::json!({
                    "api_signing_pubkey": "pubkey",
                    "tls_certificate_broker_url": null,
                    "log_spool_state_bind_supported": false,
                    "cc_init_data_contract_version": 1,
                    "pod_supplemental_groups_supported": false,
                });
                if resolves_runtime_class {
                    context["runtime_class_resolution_supported"] = serde_json::json!(true);
                }
                let refusal = serde_json::json!({
                    "error": "deployment_validation_error",
                    "detail": "the RuntimeClass could not be read from the cluster",
                    "reason": "runtime_class_unreadable",
                });
                for (status, body) in [("200 OK", context), ("422 Unprocessable Entity", refusal)] {
                    let (mut stream, _) = listener.accept().await.unwrap();
                    let mut head = Vec::new();
                    let mut chunk = [0u8; 1024];
                    while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                        let read = stream.read(&mut chunk).await.unwrap();
                        if read == 0 {
                            break;
                        }
                        head.extend_from_slice(&chunk[..read]);
                    }
                    let body = body.to_string();
                    let response = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    stream.write_all(response.as_bytes()).await.unwrap();
                }
            });
            ApiClient::new(&format!("http://{addr}"), Some("test-token".to_string()))
        }

        let refusal_after_context = |resolves_runtime_class: bool| async move {
            let api = platform(resolves_runtime_class).await;
            let context = api.deployment_context().await.expect("deployment context");
            assert_eq!(
                context.runtime_class_resolution_supported,
                resolves_runtime_class
            );
            match api.list_templates().await {
                Err(ApiError::Api { message, .. }) => message,
                other => panic!("expected the refusal, got {other:?}"),
            }
        };

        assert_eq!(
            refusal_after_context(true).await,
            "deployment_validation_error: the RuntimeClass could not be read from the cluster \
             (runtime_class_unreadable)\nhint: the runtime class kata-qemu-snp-small could not \
             be read from the cluster; retry the deployment"
        );
        assert_eq!(
            refusal_after_context(false).await,
            "deployment_validation_error: the RuntimeClass could not be read from the cluster \
             (runtime_class_unreadable)\nhint: memory below 512Mi needs the runtime class \
             kata-qemu-snp-small, which could not be read from the cluster; retry or raise \
             memory to 512Mi or above"
        );
    }

    #[test]
    fn api_error_message_carries_stale_seed_remediation() {
        let body: ApiErrorBody = serde_json::from_value(serde_json::json!({
            "error": "stale_owner_seed"
        }))
        .expect("stale-seed body decodes");
        let ComposedApiError { code, message, .. } = compose_api_error(409, body);
        assert_eq!(code.as_deref(), Some("stale_owner_seed"));
        assert!(message.starts_with("stale_owner_seed"), "{message}");
        assert!(message.contains("erase the stale owner seed"), "{message}");
    }

    #[test]
    fn api_error_message_names_engine_contract_remedy_when_detail_is_stripped() {
        let body: ApiErrorBody = serde_json::from_value(serde_json::json!({
            "error": "signed_artifact_mismatch"
        }))
        .expect("sanitized mismatch body decodes");
        let ComposedApiError { code, message, .. } = compose_api_error(400, body);
        assert_eq!(code.as_deref(), Some("signed_artifact_mismatch"));
        assert!(message.contains("cc_init_data contract"), "{message}");
        assert!(
            message.contains("upgrade this CLI from a trusted source"),
            "{message}"
        );
        assert!(
            message.contains("wait for the platform rollout"),
            "{message}"
        );

        let detailed: ApiErrorBody = serde_json::from_value(serde_json::json!({
            "error": "signed_artifact_mismatch",
            "detail": "expected_cc_init_data_hash mismatch: signed aa, platform rendered bb"
        }))
        .expect("direct mismatch body decodes");
        let ComposedApiError { message, .. } = compose_api_error(400, detailed);
        assert!(message.contains("signed aa"), "{message}");
        assert!(message.contains("platform rendered bb"), "{message}");
        assert!(
            !message.contains("hosted proxy omitted"),
            "a forwarded diagnostic must not be replaced by the stripped-proxy remedy: {message}"
        );
    }

    #[test]
    fn api_error_message_carries_missing_pod_group_remediation() {
        // Contract v1 (policy-templates#23): both typed guest-pull codes
        // render the missing groups the API sent for remediation.
        for code in [
            "genpolicy_guest_pull_groups_required",
            "pod_supplemental_groups_insufficient",
        ] {
            let body: ApiErrorBody = serde_json::from_value(serde_json::json!({
                "error": code,
                "missing_pod_supplemental_groups": [0, 6, 27]
            }))
            .expect("typed guest-pull body decodes");
            let ComposedApiError {
                code: parsed,
                message,
                ..
            } = compose_api_error(400, body);
            assert_eq!(parsed.as_deref(), Some(code));
            assert!(message.starts_with(code), "{message}");
            assert!(
                message.contains("missing pod supplemental groups: 0, 6, 27"),
                "the remediation names the groups: {message}"
            );
        }
        // Negatives: the bare code without the field, and an unrelated
        // code carrying the field — no remediation text either way.
        let bare: ApiErrorBody = serde_json::from_value(serde_json::json!({
            "error": "genpolicy_guest_pull_groups_required"
        }))
        .expect("bare body decodes");
        let ComposedApiError { message, .. } = compose_api_error(400, bare);
        assert_eq!(message, "genpolicy_guest_pull_groups_required");

        let unrelated: ApiErrorBody = serde_json::from_value(serde_json::json!({
            "error": "app_delete_teardown_unavailable",
            "missing_pod_supplemental_groups": [27]
        }))
        .expect("unrelated body decodes");
        let ComposedApiError { message, .. } = compose_api_error(502, unrelated);
        assert_eq!(message, "app_delete_teardown_unavailable");
    }

    #[test]
    fn api_error_message_prefixes_distinct_message_text() {
        let body: ApiErrorBody = serde_json::from_value(serde_json::json!({
            "code": "app_delete_teardown_unavailable",
            "message": "the confidential workload teardown did not complete",
            "cause": "app_delete_teardown_unavailable"
        }))
        .expect("teardown body decodes");
        let ComposedApiError { code, message, .. } = compose_api_error(502, body);
        assert_eq!(code.as_deref(), Some("app_delete_teardown_unavailable"));
        assert_eq!(
            message,
            "app_delete_teardown_unavailable: the confidential workload teardown did not complete (cause: app_delete_teardown_unavailable)"
        );
    }

    #[test]
    fn api_error_keeps_only_completed_and_deferred_dispositions() {
        for (raw, expected) in [
            (Some("completed"), Some("completed")),
            (Some("deferred"), Some("deferred")),
            (Some("Completed"), None),
            (Some("consumed"), None),
            (None, None),
        ] {
            let mut body = serde_json::json!({"error": "template_policy_rejected"});
            if let Some(value) = raw {
                body["idempotency_disposition"] = serde_json::json!(value);
            }
            let parsed: ApiErrorBody = serde_json::from_value(body).expect("error body decodes");
            let composed = compose_api_error(422, parsed);
            assert_eq!(composed.code.as_deref(), Some("template_policy_rejected"));
            assert_eq!(
                composed.idempotency_disposition.as_deref(),
                expected,
                "raw disposition {raw:?}"
            );
        }
    }

    fn template_request(endpoint: &str) -> CreateTemplateInstanceRequest {
        CreateTemplateInstanceRequest {
            template_slug: "debian-ssh-ngrok".to_string(),
            instance_name: "shell".to_string(),
            config: serde_json::json!({
                "NGROK_TCP_URL": endpoint
            }),
            bootstrap_pubkey_hash: Some("11".repeat(32)),
            customer_descriptor_blob: None,
            org_keyring_blob: None,
            signed_policy_artifact: None,
            customer_config_roll_hold_seconds: None,
        }
    }

    #[test]
    fn template_instance_idempotency_key_binds_stable_endpoint_request() {
        let first = template_request("6.tcp.eu.ngrok.io:17958");
        let retry = template_request("6.tcp.eu.ngrok.io:17958");
        let changed_endpoint = template_request("6.tcp.eu.ngrok.io:17959");

        assert_eq!(
            template_instance_idempotency_key(&first),
            template_instance_idempotency_key(&retry),
            "retries of the exact same stable SSH request must use the same idempotency key"
        );
        assert_ne!(
            template_instance_idempotency_key(&first),
            template_instance_idempotency_key(&changed_endpoint),
            "changing the reserved stable SSH endpoint must use a different idempotency key"
        );
    }

    #[test]
    fn template_instance_idempotency_key_binds_signed_artifacts() {
        let mut first = template_request("6.tcp.eu.ngrok.io:17958");
        first.customer_descriptor_blob = Some("descriptor-a".to_string());
        first.org_keyring_blob = Some("keyring-a".to_string());
        first.signed_policy_artifact = Some("policy-a".to_string());
        let retry = CreateTemplateInstanceRequest {
            template_slug: first.template_slug.clone(),
            instance_name: first.instance_name.clone(),
            config: first.config.clone(),
            bootstrap_pubkey_hash: first.bootstrap_pubkey_hash.clone(),
            customer_descriptor_blob: first.customer_descriptor_blob.clone(),
            org_keyring_blob: first.org_keyring_blob.clone(),
            signed_policy_artifact: first.signed_policy_artifact.clone(),
            customer_config_roll_hold_seconds: first.customer_config_roll_hold_seconds,
        };
        let mut changed_descriptor = CreateTemplateInstanceRequest {
            template_slug: first.template_slug.clone(),
            instance_name: first.instance_name.clone(),
            config: first.config.clone(),
            bootstrap_pubkey_hash: first.bootstrap_pubkey_hash.clone(),
            customer_descriptor_blob: first.customer_descriptor_blob.clone(),
            org_keyring_blob: first.org_keyring_blob.clone(),
            signed_policy_artifact: first.signed_policy_artifact.clone(),
            customer_config_roll_hold_seconds: first.customer_config_roll_hold_seconds,
        };
        changed_descriptor.customer_descriptor_blob = Some("descriptor-b".to_string());

        assert_eq!(
            template_instance_idempotency_key(&first),
            template_instance_idempotency_key(&retry),
            "retries of the same signed template request must use the same idempotency key"
        );
        assert_ne!(
            template_instance_idempotency_key(&first),
            template_instance_idempotency_key(&changed_descriptor),
            "new signed descriptors for a destroyed/recreated app name must use a new idempotency key"
        );
    }
}

/// Scheme, host, port, and path, with the same host canonicalization as
/// `origin()` (lowercase host, default ports omitted) plus the request path.
/// A trailing slash is not part of the base. Unparseable input is returned
/// unchanged so a client that could be constructed still has a stable key.
fn normalized_api_base(base_url: &str) -> String {
    let Ok(url) = reqwest::Url::parse(base_url) else {
        return base_url.to_string();
    };
    if url.host().is_none() {
        return base_url.to_string();
    }
    let mut normalized = url.origin().ascii_serialization();
    let path = url.path().trim_end_matches('/');
    if !path.is_empty() {
        normalized.push_str(path);
    }
    normalized
}

/// True only for http URLs whose parsed host is exactly `localhost` or a
/// loopback IP. Anything else — including https URLs and unparseable input —
/// forces TLS.
pub fn loopback_http_url(raw: &str) -> bool {
    let Ok(url) = reqwest::Url::parse(raw) else {
        return false;
    };
    if url.scheme() != "http" {
        return false;
    }
    match url.host_str() {
        Some(host) => {
            host.eq_ignore_ascii_case("localhost")
                || host
                    .trim_start_matches('[')
                    .trim_end_matches(']')
                    .parse::<std::net::IpAddr>()
                    .is_ok_and(|ip| ip.is_loopback())
        }
        None => false,
    }
}

fn validated_auth_url(raw: &str, label: &str) -> Result<reqwest::Url, ApiError> {
    let parsed = reqwest::Url::parse(raw).map_err(|_| ApiError::Api {
        status: 0,
        code: Some("invalid_auth_discovery".to_string()),
        message: format!("{label} is not a valid absolute URL"),
        idempotency_disposition: None,
    })?;
    if parsed.host().is_none()
        || (parsed.scheme() != "https" && !loopback_http_url(raw))
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.fragment().is_some()
    {
        return Err(ApiError::Api {
            status: 0,
            code: Some("invalid_auth_discovery".to_string()),
            message: format!(
                "{label} must use HTTPS (or loopback HTTP) without credentials or a fragment"
            ),
            idempotency_disposition: None,
        });
    }
    Ok(parsed)
}

fn validated_device_endpoint(raw: &str) -> Result<&str, ApiError> {
    validated_auth_url(raw, "device endpoint")?;
    Ok(raw)
}

pub fn validated_discovered_api_url(raw: &str) -> Result<&str, ApiError> {
    let parsed = validated_auth_url(raw, "discovered API URL")?;
    if parsed.query().is_some() {
        return Err(ApiError::Api {
            status: 0,
            code: Some("invalid_auth_discovery".to_string()),
            message: "discovered API URL must not contain a query".to_string(),
            idempotency_disposition: None,
        });
    }
    Ok(raw)
}

#[cfg(test)]
mod loopback_tests {
    use super::{ApiClient, loopback_http_url, validated_discovered_api_url};

    #[test]
    fn only_exact_loopback_hosts_are_plain_http() {
        for ok in [
            "http://127.0.0.1:8080",
            "http://localhost",
            "http://LOCALHOST:3000",
            "http://[::1]:9090",
            "http://127.8.9.10",
        ] {
            assert!(loopback_http_url(ok), "{ok}");
        }
        for evil in [
            "http://localhost.evil.example",
            "http://localhost@evil.example",
            "http://127.0.0.1.evil.example",
            "http://evil.example",
            "https://evil.example",
            "not a url",
            "",
        ] {
            assert!(!loopback_http_url(evil), "{evil}");
        }
    }

    #[test]
    fn api_base_keeps_a_discovered_path_and_canonicalizes_the_origin() {
        for (configured, expected) in [
            ("https://EXAMPLE.com:443/", "https://example.com"),
            ("https://example.com", "https://example.com"),
            ("https://example.com/v1", "https://example.com/v1"),
            ("https://example.com/v1/", "https://example.com/v1"),
            (
                "https://example.com:8443/api",
                "https://example.com:8443/api",
            ),
        ] {
            assert_eq!(
                ApiClient::new(configured, None).api_base(),
                expected,
                "{configured}"
            );
        }
        assert_ne!(
            ApiClient::new("https://host.example/v1", None).api_base(),
            ApiClient::new("https://host.example/v2", None).api_base(),
            "two base paths on one host must not share resume state"
        );
        assert_eq!(
            ApiClient::new("https://example.com", None).api_base(),
            ApiClient::new("https://example.com", None).origin(),
            "a path-less base stays equal to the origin so existing resume files still match"
        );
    }

    #[test]
    fn api_origin_is_canonicalized_for_security_state() {
        for (configured, expected) in [
            ("https://EXAMPLE.com:443/", "https://example.com"),
            ("https://example.com", "https://example.com"),
            ("https://example.com:8443/api", "https://example.com:8443"),
        ] {
            assert_eq!(ApiClient::new(configured, None).origin(), expected);
        }
    }

    #[test]
    fn discovered_api_url_requires_a_safe_absolute_base() {
        assert!(validated_discovered_api_url("https://api.example.test/v1").is_ok());
        assert!(validated_discovered_api_url("http://127.0.0.1:8080").is_ok());
        for invalid in [
            "http://api.example.test",
            "https://user@api.example.test",
            "https://api.example.test/#fragment",
            "https://api.example.test/?query=value",
        ] {
            assert!(validated_discovered_api_url(invalid).is_err(), "{invalid}");
        }
    }
}

#[cfg(test)]
mod signer_deferred_tests {
    use super::*;

    #[test]
    fn signer_idempotency_key_is_fresh_per_invocation() {
        let first = signer_idempotency_key();
        let second = signer_idempotency_key();
        assert!(first.starts_with("cli-signer:"), "got: {first}");
        assert_ne!(
            first, second,
            "two invocations must not share an idempotency lease"
        );
    }

    #[test]
    fn deferred_409_predicate_discriminates_the_contract() {
        let deferred = ApiError::Api {
            status: 409,
            code: Some("idempotency_request_in_progress".to_string()),
            message: "idempotency_request_in_progress (retry after ~5s)".to_string(),
            idempotency_disposition: Some("deferred".to_string()),
        };
        assert!(is_deferred_idempotency_in_progress(&deferred));

        // A legacy in-progress 409 without the deferred stamp is not the
        // same-key contract: no client-side retry, no committed-rotation
        // hint.
        let legacy = ApiError::Api {
            status: 409,
            code: Some("idempotency_request_in_progress".to_string()),
            message: "idempotency_request_in_progress".to_string(),
            idempotency_disposition: None,
        };
        assert!(!is_deferred_idempotency_in_progress(&legacy));

        // Terminal results never match, even as a 409.
        let superseded = ApiError::Api {
            status: 409,
            code: Some("signer_rotation_superseded".to_string()),
            message: "signer_rotation_superseded".to_string(),
            idempotency_disposition: None,
        };
        assert!(!is_deferred_idempotency_in_progress(&superseded));

        let rejected = ApiError::Api {
            status: 403,
            code: Some("forbidden".to_string()),
            message: "forbidden".to_string(),
            idempotency_disposition: None,
        };
        assert!(!is_deferred_idempotency_in_progress(&rejected));

        assert!(!is_deferred_idempotency_in_progress(
            &ApiError::NotAuthenticated
        ));
    }
}
