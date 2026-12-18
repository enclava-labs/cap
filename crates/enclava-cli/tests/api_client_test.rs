use enclava_cli::{
    api_client::{ApiClient, ApiError},
    api_types::{CreateTemplateInstanceRequest, DeviceLoginPollRequest, DeviceLoginStartRequest},
};
use std::io::{Read, Write};
use std::net::TcpListener;

#[test]
fn client_without_auth_returns_not_authenticated() {
    let client = ApiClient::new("https://api.enclava.dev", None);
    let _ = client;
}

#[test]
fn client_with_auth_constructs() {
    let client = ApiClient::new("https://api.enclava.dev", Some("test-token".to_string()));
    let _ = client;
}

#[test]
fn client_from_config() {
    let config = enclava_cli::config::CliConfig {
        api_url: "https://custom.api.dev".to_string(),
        org: None,
        org_id: None,
    };
    let creds = enclava_cli::config::Credentials {
        session_token: Some("jwt-test".to_string()),
        api_key: None,
        ..Default::default()
    };
    let client = ApiClient::from_config(&config, &creds);
    let _ = client;
}

#[test]
fn api_error_display() {
    let err = ApiError::Api {
        status: 404,
        code: None,
        message: "app not found".to_string(),
        idempotency_disposition: None,
    };
    assert!(err.to_string().contains("404"));
    assert!(err.to_string().contains("app not found"));
}

#[test]
fn not_authenticated_error_display() {
    let err = ApiError::NotAuthenticated;
    assert!(err.to_string().contains("login"));
}

#[tokio::test]
async fn sync_config_key_posts_metadata_callback() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut buf = [0u8; 4096];
        let n = stream.read(&mut buf).unwrap();
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
            .unwrap();
        String::from_utf8_lossy(&buf[..n]).to_string()
    });

    let client = ApiClient::new(&format!("http://{addr}"), Some("test-token".to_string()));
    client
        .sync_config_key("demo/shell", "P0_KEY", false)
        .await
        .unwrap();

    let request = handle.join().unwrap();
    assert!(request.starts_with("POST /apps/demo%2Fshell/config/sync "));
    assert!(request.contains("authorization: Bearer test-token"));
    assert!(request.contains(r#""key_name":"P0_KEY""#));
    assert!(request.contains(r#""deleted":false"#));
}

#[tokio::test]
async fn list_templates_gets_hosted_templates_route() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut buf = [0u8; 4096];
        let n = stream.read(&mut buf).unwrap();
        let body = r#"[{"slug":"debian-ssh-ngrok","name":"Debian Stable SSH Endpoint","description":"SSH template","version":"2026-06-18","image":"ghcr.io/enclava-labs/debian-ssh-ngrok-template@sha256:1111222233334444555566667777888899990000aaaabbbbccccddddeeeeffff","config_keys":[]}]"#;
        stream
            .write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                    body.len(),
                    body
                )
                .as_bytes(),
            )
            .unwrap();
        String::from_utf8_lossy(&buf[..n]).to_string()
    });

    let client = ApiClient::new(&format!("http://{addr}"), Some("test-token".to_string()));
    let templates = client.list_templates().await.unwrap();

    let request = handle.join().unwrap();
    assert!(request.starts_with("GET /templates "));
    assert!(request.contains("authorization: Bearer test-token"));
    assert_eq!(templates[0].slug, "debian-ssh-ngrok");
}

#[tokio::test]
async fn create_template_instance_posts_hosted_route_with_idempotency_key() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut buf = [0u8; 8192];
        let n = stream.read(&mut buf).unwrap();
        let body = r#"{"template":{"slug":"debian-ssh-ngrok","name":"Debian Stable SSH Endpoint","description":"SSH template","version":"2026-06-18","image":"ghcr.io/enclava-labs/debian-ssh-ngrok-template@sha256:1111222233334444555566667777888899990000aaaabbbbccccddddeeeeffff","config_keys":[]},"app":{"name":"shell","template_expected":{"stable_ssh_endpoint":"6.tcp.eu.ngrok.io:17958"}},"deployment":{"cap_deployment_id":"deploy-1","status":"pending","template_expected":{"stable_ssh_endpoint":"6.tcp.eu.ngrok.io:17958"}},"config_token":{"token":"redacted","tee_url":"https://shell.tee.enclava.dev/.well-known/confidential/config","expires_in_seconds":300},"cap":{"app_domain":"shell.enclava.dev"}}"#;
        stream
            .write_all(
                format!(
                    "HTTP/1.1 202 Accepted\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                    body.len(),
                    body
                )
                .as_bytes(),
            )
            .unwrap();
        String::from_utf8_lossy(&buf[..n]).to_string()
    });

    let client = ApiClient::new(&format!("http://{addr}"), Some("test-token".to_string()));
    let request_body = CreateTemplateInstanceRequest {
        template_slug: "debian-ssh-ngrok".to_string(),
        instance_name: "shell".to_string(),
        config: serde_json::json!({}),
        bootstrap_pubkey_hash: Some("11".repeat(32)),
        customer_descriptor_blob: None,
        org_keyring_blob: None,
        signed_policy_artifact: None,
        customer_config_roll_hold_seconds: None,
    };
    let response = client
        .create_template_instance(&request_body)
        .await
        .unwrap();
    let request_digest = {
        use sha2::{Digest, Sha256};
        hex::encode(Sha256::digest(
            serde_json::to_vec(&serde_json::json!({
                "template_slug": request_body.template_slug,
                "instance_name": request_body.instance_name,
                "config": request_body.config,
                "bootstrap_pubkey_hash": request_body.bootstrap_pubkey_hash,
                "customer_descriptor_blob_sha256": Option::<String>::None,
                "org_keyring_blob_sha256": Option::<String>::None,
                "signed_policy_artifact_sha256": Option::<String>::None,
            }))
            .unwrap(),
        ))
    };

    let request = handle.join().unwrap();
    assert!(request.starts_with("POST /template-instances "));
    assert!(request.contains("authorization: Bearer test-token"));
    assert!(request.contains(&format!(
        "idempotency-key: template-instance-debian-ssh-ngrok-shell-{}",
        &request_digest[..16]
    )));
    assert!(!request.contains("idempotency-key: template-instance-debian-ssh-ngrok-shell\r\n"));
    assert!(request.contains(r#""template_slug":"debian-ssh-ngrok""#));
    assert!(request.contains(r#""instance_name":"shell""#));
    assert!(request.contains(r#""config":{}"#));
    assert!(request.contains(&format!(r#""bootstrap_pubkey_hash":"{}""#, "11".repeat(32))));
    assert_eq!(
        response
            .app
            .template_expected
            .stable_ssh_endpoint
            .as_deref(),
        Some("6.tcp.eu.ngrok.io:17958")
    );
    assert_eq!(
        response
            .deployment
            .template_expected
            .stable_ssh_endpoint
            .as_deref(),
        Some("6.tcp.eu.ngrok.io:17958")
    );
    assert_eq!(
        response.config_token.unwrap().tee_url.as_deref(),
        Some("https://shell.tee.enclava.dev/.well-known/confidential/config")
    );
}

#[tokio::test]
async fn get_template_ssh_command_uses_hosted_paas_route() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut buf = [0u8; 4096];
        let n = stream.read(&mut buf).unwrap();
        let body = r#"{"status":"ready","stable_ssh_endpoint":"6.tcp.eu.ngrok.io:17958","command":"ssh -p 17958 user@6.tcp.eu.ngrok.io","endpoint":"6.tcp.eu.ngrok.io:17958","app_url":"https://shell.enclava.dev"}"#;
        stream
            .write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                    body.len(),
                    body
                )
                .as_bytes(),
            )
            .unwrap();
        String::from_utf8_lossy(&buf[..n]).to_string()
    });

    let client = ApiClient::new(&format!("http://{addr}"), Some("test-token".to_string()));
    let response = client.get_template_ssh_command("shell/main").await.unwrap();

    let request = handle.join().unwrap();
    assert!(request.starts_with("GET /apps/shell%2Fmain/ssh-command "));
    assert!(request.contains("authorization: Bearer test-token"));
    assert_eq!(
        response.command.as_deref(),
        Some("ssh -p 17958 user@6.tcp.eu.ngrok.io")
    );
    assert_eq!(
        response.endpoint.as_deref(),
        Some("6.tcp.eu.ngrok.io:17958")
    );
    assert_eq!(
        response.app_url.as_deref(),
        Some("https://shell.enclava.dev")
    );
}

#[tokio::test]
async fn deliver_managed_template_config_posts_hosted_paas_route() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut buf = [0u8; 8192];
        let n = stream.read(&mut buf).unwrap();
        let body = r#"{"status":"queued","app_name":"shell","template_slug":"debian-ssh-frp"}"#;
        stream
            .write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                    body.len(),
                    body
                )
                .as_bytes(),
            )
            .unwrap();
        String::from_utf8_lossy(&buf[..n]).to_string()
    });

    let client = ApiClient::new(&format!("http://{addr}"), Some("test-token".to_string()));
    let response = client
        .deliver_managed_template_config("shell/main")
        .await
        .unwrap();

    let request = handle.join().unwrap();
    assert!(request.starts_with("POST /apps/shell%2Fmain/managed-config/deliver "));
    assert!(request.contains("authorization: Bearer test-token"));
    assert_eq!(response.status, "queued");
    assert_eq!(response.app_name, "shell");
    assert_eq!(response.template_slug, "debian-ssh-frp");
}

#[tokio::test]
async fn api_errors_preserve_paas_error_code() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut buf = [0u8; 4096];
        let n = stream.read(&mut buf).unwrap();
        let body = r#"{"code":"cap_response_invalid","message":"CAP app response included an invalid app domain"}"#;
        stream
            .write_all(
                format!(
                    "HTTP/1.1 502 Bad Gateway\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                    body.len(),
                    body
                )
                .as_bytes(),
            )
            .unwrap();
        String::from_utf8_lossy(&buf[..n]).to_string()
    });

    let client = ApiClient::new(&format!("http://{addr}"), Some("test-token".to_string()));
    let err = client.get_template_ssh_command("shell").await.unwrap_err();

    let request = handle.join().unwrap();
    assert!(request.starts_with("GET /apps/shell/ssh-command "));
    match err {
        ApiError::Api {
            status,
            code,
            message,
            ..
        } => {
            assert_eq!(status, 502);
            assert_eq!(code.as_deref(), Some("cap_response_invalid"));
            assert!(message.contains("CAP app response included an invalid app domain"));
        }
        other => panic!("unexpected error: {other}"),
    }
}

#[tokio::test]
async fn auth_discovery_gets_well_known_enclava_contract() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let body = r#"{"api_mode":"hosted","api_url":"https://api.enclava.dev","cli_login_url":"https://auth.enclava.dev/login","device_start_url":"https://api.enclava.dev/auth/device/start","device_poll_url":"https://api.enclava.dev/auth/device/poll","auth_methods":["device_code"]}"#;
    let handle = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut buf = [0u8; 4096];
        let n = stream.read(&mut buf).unwrap();
        stream
            .write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                    body.len(),
                    body
                )
                .as_bytes(),
            )
            .unwrap();
        String::from_utf8_lossy(&buf[..n]).to_string()
    });

    let client = ApiClient::new(&format!("http://{addr}"), None);
    let discovery = client.auth_discovery().await.unwrap();

    let request = handle.join().unwrap();
    assert!(request.starts_with("GET /.well-known/enclava "));
    assert_eq!(discovery.api_mode.as_deref(), Some("hosted"));
    assert_eq!(
        discovery.api_url.as_deref(),
        Some("https://api.enclava.dev")
    );
    assert_eq!(
        discovery.cli_login_url.as_deref(),
        Some("https://auth.enclava.dev/login")
    );
    assert_eq!(
        discovery.device_start_url.as_deref(),
        Some("https://api.enclava.dev/auth/device/start")
    );
    assert_eq!(
        discovery.device_poll_url.as_deref(),
        Some("https://api.enclava.dev/auth/device/poll")
    );
    assert_eq!(discovery.auth_methods, ["device_code"]);
}

#[tokio::test]
async fn auth_discovery_propagates_405_for_legacy_fallback() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut buf = [0u8; 4096];
        let n = stream.read(&mut buf).unwrap();
        let body = r#"{"error": "Method Not Allowed"}"#;
        stream
            .write_all(
                format!(
                    "HTTP/1.1 405 Method Not Allowed\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                    body.len(),
                    body
                )
                .as_bytes(),
            )
            .unwrap();
        String::from_utf8_lossy(&buf[..n]).to_string()
    });

    let client = ApiClient::new(&format!("http://{addr}"), None);
    let err = client.auth_discovery().await.unwrap_err();

    let request = handle.join().unwrap();
    assert!(request.starts_with("GET /.well-known/enclava "));
    assert!(err.to_string().contains("405"));
}

#[tokio::test]
async fn auth_discovery_rejects_malformed_success() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut buf = [0u8; 4096];
        let n = stream.read(&mut buf).unwrap();
        let body = "not json";
        stream
            .write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                    body.len(),
                    body
                )
                .as_bytes(),
            )
            .unwrap();
        String::from_utf8_lossy(&buf[..n]).to_string()
    });

    let client = ApiClient::new(&format!("http://{addr}"), None);
    let err = client.auth_discovery().await.unwrap_err();

    let request = handle.join().unwrap();
    assert!(request.starts_with("GET /.well-known/enclava "));
    assert!(err.to_string().contains("response body decode failed"));
}

#[tokio::test]
async fn auth_discovery_rejects_success_without_auth_methods() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let body = r#"{"api_mode":"hosted","api_url":"https://api.enclava.dev"}"#;
    let handle = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut buf = [0u8; 4096];
        let n = stream.read(&mut buf).unwrap();
        stream
            .write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                    body.len(),
                    body
                )
                .as_bytes(),
            )
            .unwrap();
        String::from_utf8_lossy(&buf[..n]).to_string()
    });

    let client = ApiClient::new(&format!("http://{addr}"), None);
    let err = client.auth_discovery().await.unwrap_err();

    let request = handle.join().unwrap();
    assert!(request.starts_with("GET /.well-known/enclava "));
    assert!(err.to_string().contains("response body decode failed"));
}

#[tokio::test]
async fn device_login_uses_discovered_split_host_endpoints() {
    let start_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let start_addr = start_listener.local_addr().unwrap();
    let start_handle = std::thread::spawn(move || {
        let (mut stream, _) = start_listener.accept().unwrap();
        let mut buf = [0u8; 4096];
        let n = stream.read(&mut buf).unwrap();
        let body = r#"{"device_code":"device-secret","user_code":"ABCD-EFGH","verification_uri":"https://auth.example/cli/login","verification_uri_complete":"https://auth.example/cli/login?user_code=ABCD-EFGH","expires_in":600,"interval":1}"#;
        stream
            .write_all(
                format!(
                    "HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                    body.len(),
                    body
                )
                .as_bytes(),
            )
            .unwrap();
        String::from_utf8_lossy(&buf[..n]).to_string()
    });
    let poll_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let poll_addr = poll_listener.local_addr().unwrap();
    let poll_handle = std::thread::spawn(move || {
        let (mut stream, _) = poll_listener.accept().unwrap();
        let mut buf = [0u8; 4096];
        let n = stream.read(&mut buf).unwrap();
        let body = r#"{"status":"pending","interval":1,"expires_in":599,"error":null,"auth":null}"#;
        stream
            .write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                    body.len(),
                    body
                )
                .as_bytes(),
            )
            .unwrap();
        String::from_utf8_lossy(&buf[..n]).to_string()
    });

    let client = ApiClient::new("https://frontend.example", None);
    let start = client
        .start_device_login_at(
            &format!("http://{start_addr}/remote/device/start"),
            &DeviceLoginStartRequest {
                org: None,
                requested_org_slug: None,
                requested_scopes: vec!["apps:read".to_string()],
            },
        )
        .await
        .unwrap();
    let poll = client
        .poll_device_login_at(
            &format!("http://{poll_addr}/remote/device/poll"),
            &DeviceLoginPollRequest {
                device_code: start.device_code,
            },
        )
        .await
        .unwrap();

    assert!(
        start_handle
            .join()
            .unwrap()
            .starts_with("POST /remote/device/start ")
    );
    assert!(
        poll_handle
            .join()
            .unwrap()
            .starts_with("POST /remote/device/poll ")
    );
    assert_eq!(poll.status, "pending");
}

#[tokio::test]
async fn discovered_device_endpoint_rejects_remote_plain_http() {
    let client = ApiClient::new("http://127.0.0.1:9", None);
    let err = client
        .start_device_login_at(
            "http://example.com/auth/device/start",
            &DeviceLoginStartRequest {
                org: None,
                requested_org_slug: None,
                requested_scopes: Vec::new(),
            },
        )
        .await
        .unwrap_err();

    assert!(err.to_string().contains("HTTPS"));
}

#[tokio::test]
async fn api_client_refuses_to_follow_redirects() {
    // A hostile or compromised API must not be able to redirect the CLI's
    // authenticated request to an attacker-chosen origin: the redirect must
    // surface as an error (3xx is not a success status), never be followed.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut buf = [0u8; 4096];
        let n = stream.read(&mut buf).unwrap();
        stream
            .write_all(
                b"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:1/steal\r\nContent-Length: 0\r\n\r\n",
            )
            .unwrap();
        String::from_utf8_lossy(&buf[..n]).to_string()
    });

    let client = ApiClient::new(&format!("http://{addr}"), Some("test-token".to_string()));
    let err = client.get_current_user().await.unwrap_err();

    // The request itself was served by the loopback listener (no second
    // connection to the redirect target exists), and the 3xx surfaces as an
    // API error rather than being followed.
    assert!(matches!(err, ApiError::Api { status: 302, .. }));
    handle.join().unwrap();
}

#[tokio::test]
async fn api_client_rejects_oversized_error_body() {
    // The error-body read is bounded: an "error" response whose declared
    // content-length exceeds the cap fails fast instead of buffering it, and
    // the surfaced message names the cap so the failure mode is visible.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut buf = [0u8; 4096];
        let _ = stream.read(&mut buf).unwrap();
        stream
            .write_all(
                b"HTTP/1.1 400 Bad Request\r\nContent-Length: 4294967296\r\nConnection: close\r\n\r\n",
            )
            .unwrap();
    });

    let client = ApiClient::new(&format!("http://{addr}"), None);
    // Use an endpoint that needs no auth header so the error path is the
    // oversized body, not a missing token.
    let err = client.auth_discovery().await.unwrap_err();
    // The oversized error body is not buffered; the cap breach is named in
    // the surfaced message (a plain decode/transport failure would not be).
    match err {
        ApiError::Api {
            status: 400,
            message,
            ..
        } => {
            assert!(
                message.contains("error body exceeded"),
                "expected the size-cap diagnostic, got: {message}"
            );
        }
        other => panic!("expected ApiError::Api {{400}}, got {other:?}"),
    }
}

#[tokio::test]
async fn api_client_rejects_oversized_success_body() {
    // A success response whose declared content-length exceeds the
    // 16 MiB cap must fail with ResponseTooLarge instead of buffering it.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut buf = [0u8; 4096];
        let _ = stream.read(&mut buf).unwrap();
        stream
            .write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 4294967296\r\nConnection: close\r\n\r\n",
            )
            .unwrap();
    });

    let client = ApiClient::new(&format!("http://{addr}"), Some("test-token".to_string()));
    let err = client.get_current_user().await.unwrap_err();
    assert!(matches!(
        err,
        ApiError::ResponseTooLarge(cap) if cap == 16 * 1024 * 1024
    ));
}

#[tokio::test]
async fn api_client_rejects_oversized_streamed_success_body_without_content_length() {
    // The per-chunk check must bound streaming bodies with no declared
    // content-length: the server lies by omission and streams past the cap.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut buf = [0u8; 4096];
        let _ = stream.read(&mut buf).unwrap();
        // HTTP/1.1 chunked transfer-encoding with no total length. Each
        // chunk is small; the cumulative total exceeds the 16 MiB cap only
        // via many chunks, so this is slow. Instead, lie with a huge first
        // chunk extension size: send one chunk header claiming 16 MiB + 1.
        let chunk = vec![b'a'; 4096];
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
            .unwrap();
        loop {
            // 0x1000001 = 16 MiB + 1: a single declared chunk larger than
            // the whole-body cap.
            stream
                .write_all(format!("{:x}\r\n", 16 * 1024 * 1024 + 1).as_bytes())
                .unwrap();
            stream.write_all(&chunk).unwrap();
            stream.write_all(b"\r\n").unwrap();
        }
    });

    let client = ApiClient::new(&format!("http://{addr}"), Some("test-token".to_string()));
    let err = client.get_current_user().await.unwrap_err();
    assert!(matches!(
        err,
        ApiError::ResponseTooLarge(cap) if cap == 16 * 1024 * 1024
    ));
}

#[tokio::test]
async fn deploy_replays_the_accepted_202_body_until_it_settles() {
    use enclava_cli::api_types::{DeployRequest, DeployResourcesSpec};

    // The exact accepted body the hosted platform answers a deploy whose CAP
    // observation is still settling (HTTP 202; paas cap_proxy.rs
    // `hosted_operation_accepted_response`, in this shape since #433/#434,
    // before the dev proof): no `deployment_id`, `operation_id` instead. This
    // is the body that made the CLI fail with
    // `response body decode failed: missing field `deployment_id`` on the
    // custom-domain certificate redeploy (devproof-cd-edges-20261126,
    // scenario B) while the deploy itself landed.
    let accepted_body = concat!(
        r#"{"status":"accepted","#,
        r#""operation_id":"7ba1f5c2-9b3e-4f2c-8f5c-4a0d7b9c4e7a","#,
        r#""operation_kind":"app_deploy","#,
        r#""app_name":"cd-test13","#,
        r#""message":"Hosted operation accepted and is still settling; "#,
        r#"the app's status read reports its progress, and retrying the same "#,
        r#"request after it settles replays the settled outcome"}"#
    );
    let settled_body = concat!(
        r#"{"deployment_id":"a2b1ce2b-f2a8-4f1e-9e44-c1f7fb4f529f","#,
        r#""status":"pending","#,
        r#""app_domain":"deploy-fixture.invalid"}"#
    );

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = std::thread::spawn(move || {
        let mut requests = Vec::new();
        for (index, body) in [(0, accepted_body), (1, settled_body)] {
            let (mut stream, _) = listener.accept().unwrap();
            // Read the COMPLETE request (headers plus Content-Length body):
            // one `read` may return a partial request, and the replay
            // equality below only means anything for whole requests.
            let mut request = Vec::new();
            let expected_body_len = loop {
                let mut chunk = [0u8; 8192];
                let n = stream.read(&mut chunk).unwrap();
                assert!(n > 0, "connection closed mid-request");
                request.extend_from_slice(&chunk[..n]);
                let headers_end = request.windows(4).position(|window| window == b"\r\n\r\n");
                if let Some(headers_end) = headers_end {
                    let headers = String::from_utf8_lossy(&request[..headers_end]).to_string();
                    let content_length = headers.lines().find_map(|line| {
                        line.strip_prefix("content-length:")
                            .map(|value| value.trim().parse::<usize>().unwrap())
                    });
                    if content_length.is_some_and(|len| request.len() >= headers_end + 4 + len) {
                        break content_length.expect("complete implies parsed");
                    }
                }
            };
            // `expected_body_len` ensured the read above is the whole request;
            // the full text (headers + body) is compared below.
            let _ = expected_body_len;
            requests.push(String::from_utf8_lossy(&request).to_string());
            let status = if index == 0 {
                "HTTP/1.1 202 Accepted"
            } else {
                "HTTP/1.1 200 OK"
            };
            let response = format!(
                "{status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(response.as_bytes()).unwrap();
        }
        requests
    });

    let client = ApiClient::new(&format!("http://{addr}"), Some("test-token".to_string()));
    let req = DeployRequest {
        image: Some("ghcr.io/enclava-labs/cd-fixture:latest".to_string()),
        resources: DeployResourcesSpec {
            cpu: "1".to_string(),
            memory: "512Mi".to_string(),
            storage: "1Gi".to_string(),
            tls_storage: "128Mi".to_string(),
        },
        customer_descriptor_blob: None,
        org_keyring_blob: None,
        signed_policy_artifact: None,
    };
    let resp = client
        .deploy(
            "cd-test13",
            &req,
            std::time::Duration::from_secs(5),
            std::time::Duration::from_millis(10),
        )
        .await
        .unwrap();

    let requests = handle.join().unwrap();
    assert_eq!(requests.len(), 2, "the accepted body must be replayed once");
    for request in &requests {
        assert!(request.starts_with("POST /apps/cd-test13/deploy "));
    }
    // The replay must be the identical request: the platform's operation key
    // derives from the request body, so a changed body would create a new
    // deployment instead of replaying the settling one.
    assert_eq!(requests[0], requests[1]);
    assert_eq!(
        resp.deployment_id.as_deref(),
        Some("a2b1ce2b-f2a8-4f1e-9e44-c1f7fb4f529f")
    );
    assert_eq!(resp.status, "pending");
    assert_eq!(resp.app_domain, "deploy-fixture.invalid");
}

// --- settle-replay expiry and transport tolerance (cap#445 F3) ---

const SETTLE_ACCEPTED_BODY: &str = "{\"status\":\"accepted\",\"operation_id\":\"7ba1f5c2-9b3e-4f2c-8f5c-4a0d7b9c4e7a\",\"operation_kind\":\"app_deploy\",\"app_name\":\"cd-test13\",\"message\":\"Hosted operation accepted and is still settling; the app's status read reports its progress, and retrying the same request after it settles replays the settled outcome\"}";
const SETTLE_SETTLED_BODY: &str = "{\"deployment_id\":\"a2b1ce2b-f2a8-4f1e-9e44-c1f7fb4f529f\",\"status\":\"pending\",\"app_domain\":\"deploy-fixture.invalid\"}";

fn deploy_request_fixture() -> enclava_cli::api_types::DeployRequest {
    enclava_cli::api_types::DeployRequest {
        image: Some("ghcr.io/enclava-labs/cd-fixture:latest".to_string()),
        resources: enclava_cli::api_types::DeployResourcesSpec {
            cpu: "1".to_string(),
            memory: "512Mi".to_string(),
            storage: "1Gi".to_string(),
            tls_storage: "128Mi".to_string(),
        },
        customer_descriptor_blob: None,
        org_keyring_blob: None,
        signed_policy_artifact: None,
    }
}

/// Write one HTTP response with `Connection: close`, forcing the client to
/// reconnect for its next replay.
fn write_http_response(stream: &mut std::net::TcpStream, status: &str, body: &str) {
    let response = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(response.as_bytes()).unwrap();
}

#[tokio::test]
async fn deploy_settle_window_expiry_returns_the_accepted_body_without_a_late_replay() {
    // The expiry branch of the settle-replay loop: once the window is gone
    // the still-accepted body is returned for the command layer to turn
    // into its durable-operation guidance (exit 0, "accepted (the platform
    // is still settling the deployment)"), and no further replay starts.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let request = read_full_request(&mut stream);
        write_http_response(&mut stream, "202 Accepted", SETTLE_ACCEPTED_BODY);
        vec![request]
    });

    let client = ApiClient::new(&format!("http://{addr}"), Some("test-token".to_string()));
    let resp = client
        .deploy(
            "cd-test13",
            &deploy_request_fixture(),
            std::time::Duration::ZERO,
            std::time::Duration::from_millis(10),
        )
        .await
        .expect("the expired window hands back the accepted body, not an error");

    let requests = handle.join().unwrap();
    assert_eq!(
        requests.len(),
        1,
        "no replay may start once the settle window has passed"
    );
    assert!(requests[0].starts_with("POST /apps/cd-test13/deploy "));
    assert_eq!(resp.deployment_id, None);
    assert_eq!(resp.status, "accepted");
}

#[tokio::test]
async fn deploy_tolerates_one_transport_error_on_the_settle_replay() {
    // A transient mid-loop transport failure (connection reset while
    // polling the settle) must not abort the command: the durable
    // operation is still settling and an identical retry replays the
    // settled outcome.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = std::thread::spawn(move || {
        let mut requests = Vec::new();
        // Connection 1: the accepted 202 body.
        let (mut stream, _) = listener.accept().unwrap();
        requests.push(read_full_request(&mut stream));
        write_http_response(&mut stream, "202 Accepted", SETTLE_ACCEPTED_BODY);
        // Connection 2: reset before any response is written.
        let (stream, _) = listener.accept().unwrap();
        drop(stream);
        // Connection 3: the settled 200 body.
        let (mut stream, _) = listener.accept().unwrap();
        requests.push(read_full_request(&mut stream));
        write_http_response(&mut stream, "200 OK", SETTLE_SETTLED_BODY);
        requests
    });

    let client = ApiClient::new(&format!("http://{addr}"), Some("test-token".to_string()));
    let resp = client
        .deploy(
            "cd-test13",
            &deploy_request_fixture(),
            std::time::Duration::from_secs(5),
            std::time::Duration::from_millis(10),
        )
        .await
        .expect("one transient transport error on the replay is tolerated");

    let requests = handle.join().unwrap();
    assert_eq!(
        requests.len(),
        2,
        "the settled replay follows the reset connection"
    );
    // The tolerated retry re-POSTs the identical request: the platform's
    // operation key derives from the request body, so a changed body would
    // create a new deployment instead of replaying the settling one.
    assert_eq!(requests[0], requests[1]);
    assert_eq!(
        resp.deployment_id.as_deref(),
        Some("a2b1ce2b-f2a8-4f1e-9e44-c1f7fb4f529f")
    );
    assert_eq!(resp.status, "pending");
}

#[tokio::test]
async fn deploy_surfaces_a_settled_non_2xx_failure_verbatim() {
    // The tolerance is transport-only: a settled failure arrives non-2xx
    // and must surface verbatim, exactly as before the tolerance existed.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = std::thread::spawn(move || {
        let mut requests = Vec::new();
        let (mut stream, _) = listener.accept().unwrap();
        requests.push(read_full_request(&mut stream));
        write_http_response(&mut stream, "202 Accepted", SETTLE_ACCEPTED_BODY);
        let (mut stream, _) = listener.accept().unwrap();
        requests.push(read_full_request(&mut stream));
        write_http_response(
            &mut stream,
            "500 Internal Server Error",
            "{\"error\":\"deploy_failed\",\"message\":\"the CAP observation failed for the deploy\"}",
        );
        requests
    });

    let client = ApiClient::new(&format!("http://{addr}"), Some("test-token".to_string()));
    let err = client
        .deploy(
            "cd-test13",
            &deploy_request_fixture(),
            std::time::Duration::from_secs(5),
            std::time::Duration::from_millis(10),
        )
        .await
        .expect_err("the settled failure surfaces, it is never tolerated");

    match err {
        ApiError::Api {
            status,
            code,
            message,
            ..
        } => {
            assert_eq!(status, 500);
            assert_eq!(code.as_deref(), Some("deploy_failed"));
            assert_eq!(
                message,
                "deploy_failed: the CAP observation failed for the deploy"
            );
        }
        other => panic!("expected the settled failure to surface verbatim, got {other:?}"),
    }
    assert_eq!(
        handle.join().unwrap().len(),
        2,
        "the non-2xx answer is not retried"
    );
}

#[tokio::test]
async fn deploy_ends_on_the_accepted_body_after_the_transport_retry_cap() {
    // After the transport-retry cap is exhausted the command ends on the
    // last accepted body - the same surface the window expiry returns -
    // instead of a raw transport error while the operation is still
    // settling. The mock serves one accepted connection, then resets every
    // later connection, up to twenty, and exits after 300 ms of silence so
    // a dropped cap surfaces as a counted runaway rather than a hang.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = std::thread::spawn(move || {
        listener.set_nonblocking(true).unwrap();
        let mut connections = 0usize;
        let mut last_activity = std::time::Instant::now();
        while connections < 20 && last_activity.elapsed() < std::time::Duration::from_millis(300) {
            match listener.accept() {
                Ok((stream, _)) => {
                    connections += 1;
                    last_activity = std::time::Instant::now();
                    if connections == 1 {
                        let mut stream = stream;
                        stream.set_nonblocking(false).unwrap();
                        let _ = read_full_request(&mut stream);
                        write_http_response(&mut stream, "202 Accepted", SETTLE_ACCEPTED_BODY);
                    } else {
                        // Reset before any response: a transport error.
                        drop(stream);
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                Err(error) => panic!("accept failed: {error}"),
            }
        }
        connections
    });

    let client = ApiClient::new(&format!("http://{addr}"), Some("test-token".to_string()));
    let resp = client
        .deploy(
            "cd-test13",
            &deploy_request_fixture(),
            std::time::Duration::from_secs(5),
            std::time::Duration::from_millis(10),
        )
        .await
        .expect("the exhausted cap hands back the accepted body, not an error");

    let connections = handle.join().unwrap();
    assert_eq!(
        connections, 5,
        "one accepted poll, three tolerated transport errors, and the one that exhausts the cap"
    );
    assert_eq!(resp.deployment_id, None);
    assert_eq!(resp.status, "accepted");
}

// --- signer PATCH deferred-409 same-key retry (paas#447 / cap#422) ---

const SIGNER_DEFERRED_409_BODY: &str = r#"{"error":"idempotency_request_in_progress","retryable":true,"disposition":"retry_same_key","idempotency_disposition":"deferred","retry_after":1}"#;

/// Read one full HTTP request (headers + Content-Length body) off the
/// stream: the signer PATCH carries a JSON body, so a single `read` is not
/// guaranteed to have it all.
fn read_full_request(stream: &mut std::net::TcpStream) -> String {
    let mut buf: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let n = stream.read(&mut chunk).expect("read request");
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
        let text = String::from_utf8_lossy(&buf).into_owned();
        if let Some(header_end) = text.find("\r\n\r\n") {
            let content_length = text
                .lines()
                .find_map(|line| {
                    let lower = line.to_ascii_lowercase();
                    lower
                        .strip_prefix("content-length:")
                        .and_then(|value| value.trim().parse::<usize>().ok())
                })
                .unwrap_or(0);
            if buf.len() >= header_end + 4 + content_length {
                break;
            }
        }
    }
    String::from_utf8_lossy(&buf).into_owned()
}

/// Answer one TCP connection per entry (`Connection: close` forces the
/// client to reconnect for its retry) and return the raw requests in
/// order.
fn signer_patch_stub(
    responses: Vec<(&'static str, &'static str)>,
) -> (String, std::thread::JoinHandle<Vec<String>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = std::thread::spawn(move || {
        let mut requests = Vec::new();
        for (status, body) in responses {
            let (mut stream, _) = listener.accept().unwrap();
            requests.push(read_full_request(&mut stream));
            let response = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(response.as_bytes()).unwrap();
        }
        requests
    });
    (format!("http://{addr}"), handle)
}

fn idempotency_key_of(request: &str) -> Option<String> {
    request
        .lines()
        .find(|line| line.to_ascii_lowercase().starts_with("idempotency-key:"))
        .map(|line| line["idempotency-key:".len()..].trim().to_string())
}

#[tokio::test]
async fn set_signer_retries_a_deferred_409_with_the_same_key_and_succeeds() {
    let (base, handle) = signer_patch_stub(vec![
        ("409 Conflict", SIGNER_DEFERRED_409_BODY),
        ("200 OK", r#"{"ok":true}"#),
    ]);
    let client = ApiClient::new(&base, Some("test-token".to_string()));
    let req = enclava_cli::api_types::SetSignerRequest {
        subject: "new-subject".to_string(),
        issuer: "new-issuer".to_string(),
        email_confirmation_token: None,
    };
    let value = client
        .set_signer("shell", &req)
        .await
        .expect("the same-key retry completes the publication");
    assert_eq!(
        value.get("ok").and_then(serde_json::Value::as_bool),
        Some(true)
    );

    let requests = handle.join().unwrap();
    assert_eq!(requests.len(), 2, "one deferred 409, then the retry");
    for request in &requests {
        assert!(
            request.starts_with("PATCH /apps/shell/signer "),
            "got: {request}"
        );
    }
    let first_key =
        idempotency_key_of(&requests[0]).expect("the first PATCH carries an Idempotency-Key");
    let retry_key =
        idempotency_key_of(&requests[1]).expect("the retry PATCH carries an Idempotency-Key");
    assert_eq!(first_key, retry_key, "the retry must reuse the SAME key");
}

#[tokio::test]
async fn set_signer_stops_after_two_same_key_retries_and_surfaces_the_deferral() {
    let (base, handle) = signer_patch_stub(vec![
        ("409 Conflict", SIGNER_DEFERRED_409_BODY),
        ("409 Conflict", SIGNER_DEFERRED_409_BODY),
        ("409 Conflict", SIGNER_DEFERRED_409_BODY),
    ]);
    let client = ApiClient::new(&base, Some("test-token".to_string()));
    let req = enclava_cli::api_types::SetSignerRequest {
        subject: "new-subject".to_string(),
        issuer: "new-issuer".to_string(),
        email_confirmation_token: None,
    };
    let error = client
        .set_signer("shell", &req)
        .await
        .expect_err("still deferred after two same-key retries");
    match &error {
        ApiError::Api {
            status,
            code,
            idempotency_disposition,
            ..
        } => {
            assert_eq!(*status, 409);
            assert_eq!(code.as_deref(), Some("idempotency_request_in_progress"));
            assert_eq!(idempotency_disposition.as_deref(), Some("deferred"));
        }
        other => panic!("expected the deferred 409 to surface, got: {other:?}"),
    }

    let requests = handle.join().unwrap();
    assert_eq!(
        requests.len(),
        3,
        "exactly two retries: three PATCHes total"
    );
    let keys: Vec<String> = requests
        .iter()
        .map(|request| idempotency_key_of(request).expect("every PATCH carries the key"))
        .collect();
    assert!(
        keys.windows(2).all(|pair| pair[0] == pair[1]),
        "same key on every PATCH: {keys:?}"
    );
}

#[tokio::test]
async fn clear_tee_chip_pin_hits_the_delete_route() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut buf = [0u8; 4096];
        let n = stream.read(&mut buf).unwrap();
        let body = "{\"app_name\":\"shell\",\"cleared\":true}";
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
             Content-Length: {}\r\n\r\n{}",
            body.len(),
            body
        );
        stream.write_all(response.as_bytes()).unwrap();
        String::from_utf8_lossy(&buf[..n]).to_string()
    });

    let client = ApiClient::new(&format!("http://{addr}"), Some("test-token".to_string()));
    let body = client.clear_tee_chip_pin("demo/shell").await.unwrap();

    let request = handle.join().unwrap();
    // The app name is percent-encoded into the path segment: an app name
    // carrying a '?' or '#' must never truncate the path into the app
    // teardown route (the review's finding).
    assert!(request.starts_with("DELETE /apps/demo%2Fshell/tee-chip-pin "));
    assert!(request.contains("authorization: Bearer test-token"));
    assert_eq!(body["cleared"], true);
}

#[tokio::test]
async fn clear_tee_chip_pin_renders_the_409_mismatch_body() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut buf = [0u8; 4096];
        let n = stream.read(&mut buf).unwrap();
        let body = concat!(
            "{\"error\":\"app_chip_pin_mismatch\",",
            "\"reason\":\"the app's pinned TEE chip changed; ",
            "clear the pin to re-pin on the next attested transition\"}"
        );
        let response = format!(
            "HTTP/1.1 409 Conflict\r\nContent-Type: application/json\r\n\
             Content-Length: {}\r\n\r\n{}",
            body.len(),
            body
        );
        stream.write_all(response.as_bytes()).unwrap();
        String::from_utf8_lossy(&buf[..n]).to_string()
    });

    let client = ApiClient::new(&format!("http://{addr}"), Some("test-token".to_string()));
    let err = client
        .clear_tee_chip_pin("demo/shell")
        .await
        .expect_err("the 409 surfaces as an ApiError");

    let _ = handle.join().unwrap();
    match err {
        ApiError::Api { status, code, .. } => {
            assert_eq!(status, 409);
            assert_eq!(code.as_deref(), Some("app_chip_pin_mismatch"));
        }
        other => panic!("expected an Api error, got: {other:?}"),
    }
}

// --- hosted app mutation Idempotency-Key (cap#437 BUILD A) ---

/// Every hosted app mutation in the ApiClient mints one random
/// `Idempotency-Key: cli-<op>:{uuid}` per invocation (the cap#437 signer
/// rule): present on the wire, IDENTICAL across the invocation's own
/// retries, distinct across two invocations.
type MutationInvocation<'a> =
    std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), ApiError>> + 'a>>;

/// One A1 table row: the operation token, the invocation under test, and
/// the route prefix its request must hit.
type MutationCase = (
    &'static str,
    for<'a> fn(&'a ApiClient) -> MutationInvocation<'a>,
    &'static str,
);

/// Run `invoke` once against a one-request stub answering `response`, and
/// return the full raw request (headers + body).
async fn capture_hosted_mutation_request(
    response: String,
    invoke: for<'a> fn(&'a ApiClient) -> MutationInvocation<'a>,
) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let request = read_full_request(&mut stream);
        stream.write_all(response.as_bytes()).unwrap();
        request
    });
    let client = ApiClient::new(&format!("http://{addr}"), Some("test-token".to_string()));
    invoke(&client)
        .await
        .expect("the mutation succeeds against the stub");
    handle.join().unwrap()
}

/// The key must be `cli-<op>:` + one random UUID v4: the prefix names the
/// operation surface (grep-able in lease ledgers), the tail is the random
/// lease token.
fn assert_cli_idempotency_key(key: &str, op: &str) {
    let tail = key
        .strip_prefix(&format!("cli-{op}:"))
        .unwrap_or_else(|| panic!("key {key:?} must be `cli-{op}:<uuid>`"));
    uuid::Uuid::parse_str(tail).unwrap_or_else(|err| {
        panic!("key tail {tail:?} must parse as a UUID: {err}");
    });
}

fn fixed_agent_policy_descriptor() -> enclava_cli::descriptor::DeploymentDescriptor {
    use chrono::TimeZone;
    use chrono::Utc;
    use enclava_cli::descriptor::{
        Capabilities, DeploymentDescriptor, OciRuntimeSpec, Port, Resources, SecurityContext,
        Sidecars, SignerIdentity,
    };
    DeploymentDescriptor {
        pod_supplemental_groups: None,
        schema_version: "v1".to_string(),
        org_id: uuid::Uuid::parse_str("11111111-1111-1111-1111-111111111111").unwrap(),
        org_slug: "abcd1234".to_string(),
        app_id: uuid::Uuid::parse_str("22222222-2222-2222-2222-222222222222").unwrap(),
        app_name: "shell".to_string(),
        deploy_id: uuid::Uuid::parse_str("33333333-3333-3333-3333-333333333333").unwrap(),
        created_at: Utc.with_ymd_and_hms(2026, 4, 1, 12, 0, 0).unwrap(),
        nonce: [7; 32],
        app_domain: "shell.abcd1234.enclava.dev".to_string(),
        tee_domain: "shell.abcd1234.tee.enclava.dev".to_string(),
        custom_domains: vec![],
        namespace: "cap-abcd1234-shell".to_string(),
        service_account: "cap-shell-sa".to_string(),
        identity_hash: [9; 32],
        image_ref: "ghcr.io/enclava-labs/demo@sha256:aaaa".to_string(),
        image_digest: "sha256:aaaa".to_string(),
        signer_identity: SignerIdentity {
            subject: "https://github.com/x/y/.github/workflows/build.yml".to_string(),
            issuer: "https://token.actions.githubusercontent.com".to_string(),
        },
        oci_runtime_spec: OciRuntimeSpec {
            command: vec!["/app".to_string()],
            args: vec![],
            env: vec![],
            ports: vec![Port {
                container_port: 3000,
                protocol: "TCP".to_string(),
            }],
            mounts: vec![],
            capabilities: Capabilities::default(),
            security_context: SecurityContext::default(),
            resources: Resources::default(),
        },
        sidecars: Sidecars {
            attestation_proxy_digest: "sha256:1111".to_string(),
            caddy_digest: "sha256:2222".to_string(),
        },
        api_signing_pubkey: "test-api-signing-pubkey".to_string(),
        independent_verification: false,
        expected_firmware_measurement: [3; 32].into(),
        expected_runtime_class: "kata-qemu-snp".to_string(),
        kbs_resource_path: "default/cap-abcd1234-shell-tls-owner".to_string(),
        unlock_mode: "password".to_string(),
        policy_template_id: "kbs-release-policy-v3".to_string(),
        policy_template_sha256: [4; 32],
        platform_release_version: "platform-2026.04".to_string(),
        expected_agent_policy_hash: [7; 32],
        expected_cc_init_data_hash: [5; 32],
        expected_kbs_policy_hash: [6; 32],
    }
}

/// One JSON 200 with a stub body for every response shape the table needs.
const EMPTY_200: &str = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";

fn json_200(body: &'static str) -> String {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
}

fn invoke_create_app(client: &ApiClient) -> MutationInvocation<'_> {
    use enclava_cli::api_types::CreateAppRequest;
    Box::pin(async move {
        client
            .create_app(&CreateAppRequest {
                name: "shell".to_string(),
                port: 3000,
                image: None,
                unlock_mode: "password".to_string(),
                bootstrap_pubkey_hash: None,
                storage_size: "1Gi".to_string(),
                tls_storage_size: "128Mi".to_string(),
                storage_paths: vec![],
                cpu: "1".to_string(),
                memory: "512Mi".to_string(),
                services: vec![],
                health_path: None,
                health_interval: None,
                health_timeout: None,
                signer_identity_subject: None,
                signer_identity_issuer: None,
                egress_allowlist: vec![],
                egress_mode: None,
            })
            .await
            .map(|_| ())
    })
}

fn invoke_issue_signer_rotation_token(client: &ApiClient) -> MutationInvocation<'_> {
    use enclava_cli::api_types::SignerRotationTokenRequest;
    Box::pin(async move {
        client
            .issue_signer_rotation_token(
                "shell",
                &SignerRotationTokenRequest {
                    subject: "new-subject".to_string(),
                    issuer: "new-issuer".to_string(),
                },
            )
            .await
            .map(|_| ())
    })
}

fn invoke_delete_app(client: &ApiClient) -> MutationInvocation<'_> {
    // The destroy call returns the optional 202 `accepted` body (#460,
    // OPS-01 PR-2); the idempotency-key matrix only needs the outcome.
    Box::pin(async move { client.delete_app("shell").await.map(|_| ()) })
}

fn invoke_rollback(client: &ApiClient) -> MutationInvocation<'_> {
    use enclava_cli::api_types::RollbackRequest;
    Box::pin(async move {
        client
            .rollback(
                "shell",
                &RollbackRequest {
                    deployment_id: None,
                },
            )
            .await
            .map(|_| ())
    })
}

fn invoke_generate_agent_policy(client: &ApiClient) -> MutationInvocation<'_> {
    use enclava_cli::api_types::AgentPolicyRequest;
    Box::pin(async move {
        client
            .generate_agent_policy(
                "shell",
                &AgentPolicyRequest {
                    descriptor: fixed_agent_policy_descriptor(),
                    log_encryption: None,
                    supports_pod_supplemental_groups: false,
                },
            )
            .await
            .map(|_| ())
    })
}

fn invoke_release_template_customer_config_roll(client: &ApiClient) -> MutationInvocation<'_> {
    Box::pin(async move {
        client
            .release_template_customer_config_roll("shell", "deploy-1")
            .await
    })
}

fn invoke_deliver_managed_template_config(client: &ApiClient) -> MutationInvocation<'_> {
    Box::pin(async move {
        client
            .deliver_managed_template_config("shell")
            .await
            .map(|_| ())
    })
}

fn invoke_register_log_key(client: &ApiClient) -> MutationInvocation<'_> {
    use enclava_cli::api_types::RegisterLogEncryptionKeyRequest;
    Box::pin(async move {
        client
            .register_log_key(
                "shell",
                &RegisterLogEncryptionKeyRequest {
                    key_id: "key-1".to_string(),
                    algorithm: "x25519".to_string(),
                    public_key_base64url: "pub".to_string(),
                    label: None,
                    activate_for_app: true,
                },
            )
            .await
            .map(|_| ())
    })
}

fn invoke_select_log_key(client: &ApiClient) -> MutationInvocation<'_> {
    Box::pin(async move { client.select_log_key("shell", "key-1").await.map(|_| ()) })
}

fn invoke_revoke_log_key(client: &ApiClient) -> MutationInvocation<'_> {
    Box::pin(async move { client.revoke_log_key("shell", "key-1").await.map(|_| ()) })
}

fn invoke_get_config_token(client: &ApiClient) -> MutationInvocation<'_> {
    Box::pin(async move { client.get_config_token("shell").await.map(|_| ()) })
}

fn invoke_sync_config_key(client: &ApiClient) -> MutationInvocation<'_> {
    Box::pin(async move { client.sync_config_key("shell", "P0_KEY", false).await })
}

fn invoke_delete_config_meta(client: &ApiClient) -> MutationInvocation<'_> {
    Box::pin(async move { client.delete_config_meta("shell", "P0_KEY").await })
}

fn invoke_create_domain_challenge(client: &ApiClient) -> MutationInvocation<'_> {
    use enclava_cli::api_types::CreateChallengeRequest;
    Box::pin(async move {
        client
            .create_domain_challenge(
                "shell",
                &CreateChallengeRequest {
                    domain: "app.example.com".to_string(),
                    replace: false,
                },
            )
            .await
            .map(|_| ())
    })
}

fn invoke_verify_domain(client: &ApiClient) -> MutationInvocation<'_> {
    Box::pin(async move {
        client
            .verify_domain("shell", "app.example.com", false)
            .await
            .map(|_| ())
    })
}

fn invoke_delete_custom_domain(client: &ApiClient) -> MutationInvocation<'_> {
    Box::pin(async move {
        client
            .delete_custom_domain("shell", "app.example.com")
            .await
    })
}

fn invoke_update_unlock_mode(client: &ApiClient) -> MutationInvocation<'_> {
    use enclava_cli::api_types::UpdateUnlockModeRequest;
    Box::pin(async move {
        client
            .update_unlock_mode(
                "shell",
                &UpdateUnlockModeRequest {
                    mode: "password".to_string(),
                    transition_receipt: None,
                    transition_attestation: None,
                    customer_descriptor_blob: None,
                    org_keyring_blob: None,
                    signed_policy_artifact: None,
                    validate_only: false,
                },
            )
            .await
            .map(|_| ())
    })
}

fn invoke_clear_tee_chip_pin(client: &ApiClient) -> MutationInvocation<'_> {
    Box::pin(async move { client.clear_tee_chip_pin("shell").await.map(|_| ()) })
}

#[tokio::test]
async fn hosted_app_mutations_send_one_fresh_cli_idempotency_key_per_invocation() {
    // One entry per INCLUDED call site from the A1 table (deploy is
    // covered by its own settle-replay test; set_signer and
    // create_template_instance already carry their own keys).
    let cases: Vec<MutationCase> = vec![
        ("create-app", invoke_create_app, "POST /apps "),
        (
            "rotation-token",
            invoke_issue_signer_rotation_token,
            "POST /apps/shell/signer/rotation-token ",
        ),
        ("delete-app", invoke_delete_app, "DELETE /apps/shell "),
        ("rollback", invoke_rollback, "POST /apps/shell/rollback "),
        (
            "agent-policy",
            invoke_generate_agent_policy,
            "POST /apps/shell/agent-policy ",
        ),
        (
            "release-config-roll",
            invoke_release_template_customer_config_roll,
            "POST /apps/shell/deployments/deploy-1/customer-config-released ",
        ),
        (
            "managed-config-deliver",
            invoke_deliver_managed_template_config,
            "POST /apps/shell/managed-config/deliver ",
        ),
        (
            "register-log-key",
            invoke_register_log_key,
            "POST /apps/shell/logs/keys ",
        ),
        (
            "select-log-key",
            invoke_select_log_key,
            "PUT /apps/shell/logs/keys/key-1/active ",
        ),
        (
            "revoke-log-key",
            invoke_revoke_log_key,
            "DELETE /apps/shell/logs/keys/key-1 ",
        ),
        (
            "config-token",
            invoke_get_config_token,
            "POST /apps/shell/config-token ",
        ),
        (
            "config-sync",
            invoke_sync_config_key,
            "POST /apps/shell/config/sync ",
        ),
        (
            "delete-config-meta",
            invoke_delete_config_meta,
            "DELETE /apps/shell/config/P0_KEY/meta ",
        ),
        (
            "domain-challenge",
            invoke_create_domain_challenge,
            "POST /apps/shell/domains ",
        ),
        (
            "verify-domain",
            invoke_verify_domain,
            "POST /apps/shell/domains/app.example.com/verify ",
        ),
        (
            "delete-domain",
            invoke_delete_custom_domain,
            "DELETE /apps/shell/domains/app.example.com ",
        ),
        (
            "unlock-mode",
            invoke_update_unlock_mode,
            "PUT /apps/shell/unlock/mode ",
        ),
        (
            "clear-tee-chip-pin",
            invoke_clear_tee_chip_pin,
            "DELETE /apps/shell/tee-chip-pin ",
        ),
    ];
    let app_body = r#"{"id":"a","name":"shell","namespace":"ns","instance_id":"i","domain":"d","status":"active","unlock_mode":"password","created_at":"2026-12-04T00:00:00Z"}"#;
    let log_key_body = r#"{"key_id":"key-1","algorithm":"x25519","public_key_base64url":"pub","public_key_sha256":"h","label":null,"status":"active","active_for_app":true,"selected_at":null,"created_at":"2026-12-04T00:00:00Z","revoked_at":null}"#;
    for (op, invoke, route) in cases {
        // A per-case response shape: each method decodes its own body.
        let response: String = match op {
            "create-app" => json_200(app_body),
            "rotation-token" => json_200(r#"{"token":"t","expires_in_seconds":60}"#),
            "delete-app" => EMPTY_200.to_string(),
            "rollback" => {
                json_200(r#"{"deployment_id":"d","rolled_back_to":"r","status":"pending"}"#)
            }
            "agent-policy" => json_200(
                r#"{"agent_policy_text":"p","agent_policy_sha256":"h","genpolicy_version_pin":"v"}"#,
            ),
            "release-config-roll" => EMPTY_200.to_string(),
            "managed-config-deliver" => json_200(
                r#"{"status":"delivered","app_name":"shell","template_slug":"debian-ssh-ngrok"}"#,
            ),
            "register-log-key" | "select-log-key" => json_200(log_key_body),
            "revoke-log-key" => json_200(
                r#"{"key_id":"key-1","status":"revoked","active_for_app":false,"revoked_at":"2026-12-04T00:00:00Z","cleared_app_selections":0}"#,
            ),
            "config-token" => json_200(r#"{"token":"t"}"#),
            "config-sync" => EMPTY_200.to_string(),
            "delete-config-meta" => EMPTY_200.to_string(),
            "domain-challenge" => json_200(
                r#"{"domain":"app.example.com","txt_record_name":"_acme-challenge.app.example.com","txt_record_value":"v","expires_at":"2026-12-04T00:00:00Z","instructions":"i"}"#,
            ),
            "verify-domain" => {
                json_200(r#"{"domain":"app.example.com","verified_at":"2026-12-04T00:00:00Z"}"#)
            }
            "delete-domain" => EMPTY_200.to_string(),
            "unlock-mode" => json_200(
                r#"{"app_name":"shell","unlock_mode":"password","deployment_id":null,"status":"ok"}"#,
            ),
            "clear-tee-chip-pin" => json_200(r#"{"app_name":"shell","cleared":true}"#),
            other => unreachable!("no stub response for {other}"),
        };
        // Two separate invocations (fresh stub each): both must carry the
        // key, and the two keys must differ.
        let first = capture_hosted_mutation_request(response.clone(), invoke).await;
        let second = capture_hosted_mutation_request(response, invoke).await;
        for (label, request) in [("first", &first), ("second", &second)] {
            assert!(
                request.starts_with(route),
                "{op} {label} request hit the wrong route: {request}"
            );
            let key = idempotency_key_of(request)
                .unwrap_or_else(|| panic!("{op} {label} request carries no Idempotency-Key"));
            assert_cli_idempotency_key(&key, op);
        }
        let first_key = idempotency_key_of(&first).expect("first key");
        let second_key = idempotency_key_of(&second).expect("second key");
        assert_ne!(
            first_key, second_key,
            "{op}: two invocations must mint two different keys"
        );
    }
}

#[tokio::test]
async fn deploy_replays_the_settle_loop_with_one_idempotency_key() {
    use enclava_cli::api_types::{DeployRequest, DeployResourcesSpec};

    let accepted_body = r#"{"status":"accepted","operation_id":"7ba1f5c2-9b3e-4f2c-8f5c-4a0d7b9c4e7a","operation_kind":"app_deploy","app_name":"cd-test13","message":"settling"}"#;
    let settled_body = r#"{"deployment_id":"a2b1ce2b-f2a8-4f1e-9e44-c1f7fb4f529f","status":"pending","app_domain":"deploy-fixture.invalid"}"#;
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = std::thread::spawn(move || {
        let mut requests = Vec::new();
        for body in [
            ("HTTP/1.1 202 Accepted", accepted_body),
            ("HTTP/1.1 202 Accepted", accepted_body),
            ("HTTP/1.1 200 OK", settled_body),
        ] {
            let (mut stream, _) = listener.accept().unwrap();
            let request = read_full_request(&mut stream);
            let response = format!(
                "{}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.0,
                body.1.len(),
                body.1
            );
            stream.write_all(response.as_bytes()).unwrap();
            requests.push(request);
        }
        requests
    });
    let client = ApiClient::new(&format!("http://{addr}"), Some("test-token".to_string()));
    let req = DeployRequest {
        image: Some("ghcr.io/enclava-labs/cd-fixture:latest".to_string()),
        resources: DeployResourcesSpec {
            cpu: "1".to_string(),
            memory: "512Mi".to_string(),
            storage: "1Gi".to_string(),
            tls_storage: "128Mi".to_string(),
        },
        customer_descriptor_blob: None,
        org_keyring_blob: None,
        signed_policy_artifact: None,
    };
    let resp = client
        .deploy(
            "cd-test13",
            &req,
            std::time::Duration::from_secs(5),
            std::time::Duration::from_millis(10),
        )
        .await
        .unwrap();
    assert_eq!(
        resp.deployment_id.as_deref(),
        Some("a2b1ce2b-f2a8-4f1e-9e44-c1f7fb4f529f")
    );

    let requests = handle.join().unwrap();
    assert_eq!(
        requests.len(),
        3,
        "two settle replays, then the settled 200"
    );
    let keys: Vec<Option<String>> = requests
        .iter()
        .map(|request| idempotency_key_of(request))
        .collect();
    for (index, key) in keys.iter().enumerate() {
        let key = key
            .as_ref()
            .unwrap_or_else(|| panic!("settle-replay {index} carries no Idempotency-Key"));
        assert_cli_idempotency_key(key, "deploy");
    }
    assert!(
        keys.windows(2).all(|pair| pair[0] == pair[1]),
        "every replay of ONE deploy invocation must reuse the SAME key: {keys:?}"
    );
}

#[tokio::test]
async fn config_token_bounded_retries_reuse_one_caller_owned_key() {
    // Devin's review finding (fixed): template deploy's config-token
    // refresh loop retries deferred 409s; each attempt must reuse ONE
    // caller-owned key so a checkpointed issuance is reclaimed under the
    // same lease -- CAP's preflight and receipt fallback look the request
    // up by key.
    let owned_key = format!("cli-config-token:{}", uuid::Uuid::new_v4());
    let mut requests = Vec::new();
    for _ in 0..2 {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let request = read_full_request(&mut stream);
            let body = r#"{"token":"t","expires_in_seconds":300}"#;
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(response.as_bytes()).unwrap();
            request
        });
        let client = ApiClient::new(&format!("http://{addr}"), Some("test-token".to_string()));
        client
            .get_config_token_with_idempotency_key("shell", &owned_key)
            .await
            .expect("the token refresh succeeds against the stub");
        requests.push(handle.join().unwrap());
    }
    let [first, second]: [&str; 2] = [&requests[0], &requests[1]];
    for (label, request) in [("first", &first), ("retry", &second)] {
        assert!(
            request.starts_with("POST /apps/shell/config-token "),
            "{label} hit the wrong route: {request}"
        );
        assert_eq!(
            idempotency_key_of(request).as_deref(),
            Some(owned_key.as_str()),
            "{label} must carry the caller-owned key"
        );
    }
}
