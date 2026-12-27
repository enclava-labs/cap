//! The certificate and a worker that resumes (cap#566): a first boot waits
//! for a certificate before anything else; a worker that resumes under a
//! serving ingress gives storage back first, checks the certificate
//! afterwards, and passes one on only when that check came back good.

use super::*;
use chrono::{Datelike, Utc};
use std::io::{BufRead, BufReader, Read};
use std::net::TcpListener;
use std::sync::atomic::AtomicUsize;
use std::sync::{Arc, mpsc};

const HOST: &str = "app.example.test";

/// The two services a certificate order talks to, on one port: the
/// attestation token endpoint (GET) and the certificate broker (POST). The
/// broker answers every order with a rate limit that ends in two hours.
struct RateLimitingBroker {
    url: String,
    orders: Arc<AtomicUsize>,
}

impl RateLimitingBroker {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        let orders = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&orders);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { continue };
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut request_line = String::new();
                if reader.read_line(&mut request_line).is_err() {
                    continue;
                }
                let mut body_len = 0usize;
                loop {
                    let mut header = String::new();
                    if reader.read_line(&mut header).is_err() || header.trim().is_empty() {
                        break;
                    }
                    if let Some((name, value)) = header.split_once(':')
                        && name.eq_ignore_ascii_case("content-length")
                    {
                        body_len = value.trim().parse().unwrap_or(0);
                    }
                }
                let mut body = vec![0u8; body_len];
                let _ = reader.read_exact(&mut body);
                let (status, answer) = if request_line.starts_with("POST") {
                    counted.fetch_add(1, Ordering::SeqCst);
                    let retry_after = (Utc::now() + TimeDelta::hours(2))
                        .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
                    (
                        "429 Too Many Requests",
                        json!({
                            "error": "acme_rate_limited",
                            "terminal": true,
                            "retry_after": retry_after,
                        })
                        .to_string(),
                    )
                } else {
                    ("200 OK", json!({"token": "attestation-token"}).to_string())
                };
                let _ = stream.write_all(
                    format!(
                        "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{answer}",
                        answer.len()
                    )
                    .as_bytes(),
                );
            }
        });
        Self { url, orders }
    }

    fn orders(&self) -> usize {
        self.orders.load(Ordering::SeqCst)
    }
}

fn ymd(day: chrono::DateTime<Utc>) -> (i32, u8, u8) {
    (day.year(), day.month() as u8, day.day() as u8)
}

fn pem_block(tag: &str, der: &[u8]) -> String {
    pem::encode(&pem::Pem::new(tag, der.to_vec()))
}

/// A broker-mode configuration with a retained certificate that is valid
/// and trusted, issued `age_days` ago for `lifetime_days`. One in the last
/// third of its lifetime is due for renewal.
fn config_with_a_certificate(
    dir: &Path,
    broker_url: &str,
    age_days: i64,
    lifetime_days: i64,
) -> (Config, PathBuf) {
    let now = Utc::now();
    let (chain, key, _) = mint_ca_and_leaf(
        &[HOST],
        ymd(now - TimeDelta::days(age_days)),
        ymd(now + TimeDelta::days(lifetime_days - age_days)),
    );
    let mut cfg = config_owned_by_this_process();
    cfg.tls_state.mount_path = dir.join("tls-state").to_string_lossy().to_string();
    cfg.tls_certificate_broker_url = Some(broker_url.to_string());
    cfg.tls_certificate_hostnames = vec![HOST.to_string()];
    cfg.tls_certificate_trust_anchors_pem = Some(pem_block("CERTIFICATE", &chain[1]));
    cfg.kbs_attestation_token_url = format!("{broker_url}aa/token");
    cfg.cc_init_data_path = None;

    let persistent = caddy_tls_bind_dir(Path::new(&cfg.tls_state.mount_path));
    std::fs::create_dir_all(persistent.join("certificates")).unwrap();
    let chain_pem: String = chain
        .iter()
        .map(|cert| pem_block("CERTIFICATE", cert))
        .collect();
    std::fs::write(tls_certificate::cert_path(&persistent), chain_pem).unwrap();
    std::fs::write(
        tls_certificate::key_path(&persistent),
        pem_block("PRIVATE KEY", key.secret_pkcs8_der()),
    )
    .unwrap();
    (cfg, persistent)
}

/// The certificate work of a boot before its storage work, on a thread of
/// its own: a first boot's does not come back in the time of a test.
fn certificate_step_before_storage(
    resumed_after_ready: bool,
    cfg: &Config,
    persistent: &Path,
    cooldown: &Path,
) -> mpsc::Receiver<bool> {
    let (cfg, persistent, cooldown) = (cfg.clone(), persistent.to_owned(), cooldown.to_owned());
    let (finished, outcome) = mpsc::channel();
    std::thread::spawn(move || {
        let done = provision_tls_for_boot(resumed_after_ready, || {
            tls_certificate::provision_static_tls_certificate(&cfg, &persistent, &cooldown)
        });
        let _ = finished.send(done.is_ok());
    });
    outcome
}

#[test]
fn a_resumed_worker_gives_storage_back_before_any_certificate_work() {
    let dir = tempdir().unwrap();
    let broker = RateLimitingBroker::start();
    // A certificate that is due for renewal: checking it means asking the
    // broker, and the broker may take its time.
    let (cfg, persistent) = config_with_a_certificate(dir.path(), &broker.url, 300, 330);
    let cooldown = dir.path().join("init-acme-cooldown");
    let certificate = std::fs::read(tls_certificate::cert_path(&persistent)).unwrap();

    // A worker that resumes after an earlier one had reached ready goes on
    // to its bindings at once. The broker has not been asked.
    let resumed = certificate_step_before_storage(true, &cfg, &persistent, &cooldown)
        .recv_timeout(Duration::from_secs(30))
        .expect("a resumed worker waited on the certificate before its storage");
    assert!(resumed);
    assert_eq!(
        broker.orders(),
        0,
        "a resumed worker asked the broker before it had bound storage"
    );
    assert_eq!(
        std::fs::read(tls_certificate::cert_path(&persistent)).unwrap(),
        certificate
    );
    // Its check is due as soon as ready is set, where a first boot, which
    // has just provisioned the certificate, waits a whole interval.
    assert_eq!(first_tls_check_delay(true), Duration::ZERO);
    assert_eq!(first_tls_check_delay(false), TLS_RENEWAL_CHECK_INTERVAL);

    // The same certificate and the same broker on a first boot: it asks,
    // and waits for the cooldown to end. No ingress runs yet.
    let first_boot = certificate_step_before_storage(false, &cfg, &persistent, &cooldown);
    assert_eq!(
        first_boot.recv_timeout(Duration::from_secs(3)),
        Err(mpsc::RecvTimeoutError::Timeout),
        "a first boot is expected to wait for the cooldown; without that this test shows nothing"
    );
    assert_eq!(broker.orders(), 1);
}

#[test]
fn a_first_boot_fails_on_its_certificate() {
    // No ingress runs yet: it cannot start without a certificate.
    assert!(provision_tls_for_boot(false, || Err(anyhow!("no certificate"))).is_err());
    provision_tls_for_boot(true, || panic!("certificate work before the storage work")).unwrap();
}

/// The check of the stay-alive loop, also a resumed worker's first, with
/// the real validation and the real copy; only the paths are the test's.
fn check_and_pass_on(
    cfg: &Config,
    persistent: &Path,
    runtime: &Path,
    cooldown: &Path,
) -> Result<()> {
    pass_on_checked_certificate(
        || tls_certificate::renew_static_tls_certificate_without_waiting(cfg, persistent, cooldown),
        persistent,
        runtime,
        caddy_identity_for_tests(),
        |_, _| Ok(()),
    )
}

#[test]
fn a_certificate_reaches_the_running_ingress_only_after_it_validated() {
    let dir = tempdir().unwrap();
    let broker = RateLimitingBroker::start();
    // A stored certificate in the first third of its lifetime: valid, and
    // not due for renewal.
    let (cfg, persistent) = config_with_a_certificate(dir.path(), &broker.url, 10, 90);
    let cooldown = dir.path().join("init-acme-cooldown");
    let stored = tls_certificate::cert_path(&persistent);
    let valid = std::fs::read(&stored).unwrap();
    let runtime = dir.path().join("caddy-runtime");
    let served = runtime.join(tls_certificate::CERT_RELATIVE_PATH);
    std::fs::create_dir_all(served.parent().unwrap()).unwrap();
    std::fs::write(&served, "what the ingress serves").unwrap();

    // The stored certificate has become unreadable as one. The check fails,
    // and the ingress keeps the certificate it serves.
    std::fs::write(&stored, "-----BEGIN CERTIFICATE-----\nnot one\n").unwrap();
    let refused = check_and_pass_on(&cfg, &persistent, &runtime, &cooldown).unwrap_err();
    assert_eq!(
        SafeBootstrapDiagnostic::diagnose(&refused).step(),
        Some(InitFailedStep::TlsValidateFailed)
    );
    assert_eq!(
        std::fs::read_to_string(&served).unwrap(),
        "what the ingress serves",
        "a certificate that did not validate went to the running ingress"
    );

    // The stored certificate validates: now it is passed on.
    std::fs::write(&stored, &valid).unwrap();
    check_and_pass_on(&cfg, &persistent, &runtime, &cooldown).unwrap();
    assert_eq!(std::fs::read(&served).unwrap(), valid);
    assert_eq!(
        broker.orders(),
        0,
        "a certificate that is not due was ordered"
    );
}
