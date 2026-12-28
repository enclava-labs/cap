//! Requests the app's `[health]` path over loopback and reports the latest
//! result on a loopback port that tenant-ingress exposes.
//!
//! Observation only: nothing here touches readiness, restarts or traffic.
//! Only the status line of the app's answer is read.

use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use enclava_common::app_health::{
    APP_HEALTH_REPORT_PATH, APP_HEALTH_REPORT_PORT, GuestHealthConfig, HealthSample,
};

/// Loopback ports of platform components. The config is not signed, so the
/// check must not be pointed at them.
const PLATFORM_PORTS: [u16; 6] = [2019, 8006, 8081, 8082, APP_HEALTH_REPORT_PORT, 8443];
/// Sent as `X-Forwarded-For` (a documentation address) so the app handles the
/// check like a request arriving through ingress, not like a local one.
const FORWARDED_FOR: &str = "192.0.2.1";
const REPORT_IO_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_REQUEST_HEAD: usize = 64 * 1024;

#[derive(Debug, Clone, Copy)]
struct Observation {
    status_code: Option<u16>,
    at: Instant,
}

type Latest = Arc<Mutex<Option<Observation>>>;

#[derive(serde::Deserialize)]
struct HealthTable {
    health: Option<GuestHealthConfig>,
}

/// The `[health]` table of enclava-init's config.toml, `None` when the app has
/// no health check.
pub fn parse_config(config_toml: &str) -> Result<Option<GuestHealthConfig>, String> {
    let Some(config) = toml::from_str::<HealthTable>(config_toml)
        .map_err(|_| "invalid [health] table".to_string())?
        .health
    else {
        return Ok(None);
    };
    config.check().validate()?;
    if PLATFORM_PORTS.contains(&config.port) {
        return Err("health port belongs to a platform component".to_string());
    }
    if config.host.is_empty() || !config.host.bytes().all(|b| b.is_ascii_graphic()) {
        return Err("invalid health host".to_string());
    }
    Ok(Some(config))
}

/// Start the report listener and the check loop. Checks begin once
/// `ready_file` reads `ready`, i.e. after storage is unlocked.
pub fn spawn(config: GuestHealthConfig, ready_file: PathBuf) -> io::Result<()> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, APP_HEALTH_REPORT_PORT))?;
    let latest = Latest::default();
    let report = (latest.clone(), config.deployment_id.clone());
    thread::Builder::new().spawn(move || serve(listener, &report.0, &report.1))?;
    thread::Builder::new().spawn(move || check_loop(&config, &ready_file, &latest))?;
    Ok(())
}

fn check_loop(config: &GuestHealthConfig, ready_file: &Path, latest: &Latest) {
    let app = SocketAddr::from((Ipv4Addr::LOCALHOST, config.port));
    loop {
        let ready = std::fs::read_to_string(ready_file).is_ok_and(|s| s.trim() == "ready");
        if !ready {
            thread::sleep(Duration::from_secs(2));
            continue;
        }
        let status_code = request_status(app, config).ok();
        *latest.lock().expect("health sample mutex") = Some(Observation {
            status_code,
            at: Instant::now(),
        });
        thread::sleep(Duration::from_secs(config.interval_seconds.into()));
    }
}

/// GET the health path and return the status code. The timeout covers the
/// whole exchange; redirects are not followed.
fn request_status(app: SocketAddr, config: &GuestHealthConfig) -> io::Result<u16> {
    let deadline = Instant::now() + Duration::from_secs(config.timeout_seconds.into());
    let remaining = || {
        deadline
            .checked_duration_since(Instant::now())
            .filter(|left| !left.is_zero())
            .ok_or_else(|| io::Error::from(io::ErrorKind::TimedOut))
    };
    let mut stream = TcpStream::connect_timeout(&app, remaining()?)?;
    stream.set_write_timeout(Some(remaining()?))?;
    let host = &config.host;
    let path = &config.path;
    stream.write_all(
        format!(
            "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: enclava-health-check\r\n\
             X-Forwarded-For: {FORWARDED_FOR}\r\nX-Forwarded-Proto: https\r\n\
             X-Forwarded-Host: {host}\r\nConnection: close\r\n\r\n"
        )
        .as_bytes(),
    )?;
    // `HTTP/1.1 200`: the code is complete after 12 bytes.
    let mut head = [0u8; 12];
    let mut filled = 0;
    while filled < head.len() {
        stream.set_read_timeout(Some(remaining()?))?;
        match stream.read(&mut head[filled..])? {
            0 => return Err(io::ErrorKind::UnexpectedEof.into()),
            n => filled += n,
        }
    }
    parse_status_line(&head).ok_or_else(|| io::ErrorKind::InvalidData.into())
}

fn parse_status_line(head: &[u8; 12]) -> Option<u16> {
    if !head.starts_with(b"HTTP/1.") || head[8] != b' ' {
        return None;
    }
    let code = &head[9..];
    if !code.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(code).ok()?.parse().ok()
}

/// One request at a time: every answer is a few bytes from memory.
fn serve(listener: TcpListener, latest: &Latest, deployment_id: &str) {
    for stream in listener.incoming() {
        let Ok(stream) = stream else { continue };
        let sample = latest
            .lock()
            .expect("health sample mutex")
            .map(|observation| HealthSample {
                deployment_id: deployment_id.to_string(),
                passing: observation
                    .status_code
                    .is_some_and(|code| (200..400).contains(&code)),
                status_code: observation.status_code,
                age_seconds: observation.at.elapsed().as_secs(),
            });
        let _ = answer(stream, sample.as_ref());
    }
}

fn answer(mut stream: TcpStream, sample: Option<&HealthSample>) -> io::Result<()> {
    stream.set_read_timeout(Some(REPORT_IO_TIMEOUT))?;
    stream.set_write_timeout(Some(REPORT_IO_TIMEOUT))?;
    let mut head = Vec::new();
    let mut chunk = [0u8; 1024];
    while !head.windows(4).any(|w| w == b"\r\n\r\n") && head.len() < MAX_REQUEST_HEAD {
        match stream.read(&mut chunk)? {
            0 => return Ok(()),
            n => head.extend_from_slice(&chunk[..n]),
        }
    }
    let expected = format!("GET {APP_HEALTH_REPORT_PATH} ");
    let (status, body) = match sample {
        _ if !head.starts_with(expected.as_bytes()) => ("404 Not Found", String::new()),
        Some(sample) => ("200 OK", serde_json::to_string(sample)?),
        None => ("503 Service Unavailable", String::new()),
    };
    write!(
        stream,
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nCache-Control: no-store\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(port: u16) -> GuestHealthConfig {
        GuestHealthConfig {
            port,
            host: "app.example.test".to_string(),
            path: "/readyz".to_string(),
            interval_seconds: 30,
            timeout_seconds: 1,
            deployment_id: "dep-1".to_string(),
        }
    }

    /// A one-shot app: returns the request it saw after sending `reply`.
    fn fake_app(reply: &'static str) -> (SocketAddr, thread::JoinHandle<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = [0u8; 1024];
            let n = stream.read(&mut request).unwrap();
            stream.write_all(reply.as_bytes()).unwrap();
            // Hold the connection open until the checker is done with it.
            let _ = stream.read(&mut [0u8; 1]);
            String::from_utf8_lossy(&request[..n]).into_owned()
        });
        (addr, handle)
    }

    #[test]
    fn requests_the_path_as_ingress_would_and_reads_the_status() {
        let (addr, app) = fake_app("HTTP/1.1 503 Service Unavailable\r\n\r\nsecret");
        assert_eq!(request_status(addr, &config(addr.port())).unwrap(), 503);
        let request = app.join().unwrap();
        assert!(request.starts_with("GET /readyz HTTP/1.1\r\n"), "{request}");
        assert!(request.contains("\r\nHost: app.example.test\r\n"));
        assert!(request.contains("\r\nX-Forwarded-For: 192.0.2.1\r\n"));
    }

    #[test]
    fn a_silent_app_times_out() {
        let (addr, _app) = fake_app("");
        let started = Instant::now();
        assert!(request_status(addr, &config(addr.port())).is_err());
        assert!(started.elapsed() < Duration::from_secs(10));
    }

    fn report(latest: Latest, request: &str) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        thread::spawn(move || serve(listener, &latest, "dep-1"));
        let mut stream = TcpStream::connect(addr).unwrap();
        stream.write_all(request.as_bytes()).unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).unwrap();
        response
    }

    #[test]
    fn reports_the_latest_sample_only_on_its_path() {
        let request = format!("GET {APP_HEALTH_REPORT_PATH} HTTP/1.1\r\nHost: x\r\n\r\n");
        assert!(report(Latest::default(), &request).starts_with("HTTP/1.1 503"));

        for (code, passing) in [(Some(204), true), (Some(500), false), (None, false)] {
            let latest = Latest::default();
            *latest.lock().unwrap() = Some(Observation {
                status_code: code,
                at: Instant::now(),
            });
            let response = report(latest.clone(), &request);
            let body = response.split("\r\n\r\n").nth(1).unwrap();
            let sample: HealthSample = serde_json::from_str(body).unwrap();
            assert_eq!(sample.status_code, code);
            assert_eq!(sample.passing, passing);
            assert_eq!(sample.deployment_id, "dep-1");
            assert!(report(latest, "GET / HTTP/1.1\r\n\r\n").starts_with("HTTP/1.1 404"));
        }
    }

    #[test]
    fn checks_wait_until_storage_is_ready() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let ready = dir.path().join("init-ready");
        std::fs::write(&ready, "not-ready\n").unwrap();
        let latest = Latest::default();
        let (seen, ready_file) = (latest.clone(), ready.clone());
        thread::spawn(move || check_loop(&config(port), &ready_file, &seen));

        thread::sleep(Duration::from_millis(500));
        assert!(listener.accept().is_err(), "no request before ready");
        assert!(latest.lock().unwrap().is_none());

        std::fs::write(&ready, "ready\n").unwrap();
        let deadline = Instant::now() + Duration::from_secs(15);
        while latest.lock().unwrap().is_none() {
            assert!(Instant::now() < deadline, "no sample after ready");
            thread::sleep(Duration::from_millis(100));
        }
    }

    #[test]
    fn parses_only_a_valid_health_table() {
        let table = |port: u16, path: &str| {
            format!(
                "mode = \"password\"\n[health]\nport = {port}\nhost = \"a.example.test\"\n\
                 path = \"{path}\"\ninterval-seconds = 30\ntimeout-seconds = 5\n\
                 deployment-id = \"dep-1\"\n"
            )
        };
        assert_eq!(parse_config("mode = \"password\"\n").unwrap(), None);
        assert_eq!(
            parse_config(&table(3000, "/healthz"))
                .unwrap()
                .unwrap()
                .port,
            3000
        );
        assert!(parse_config(&table(8081, "/internal/owner-seed")).is_err());
        assert!(parse_config(&table(3000, "healthz")).is_err());
    }
}
