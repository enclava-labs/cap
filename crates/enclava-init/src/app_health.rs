//! Requests the app's `[health]` path over loopback and reports the latest
//! result on a Unix socket that tenant-ingress exposes.
//!
//! What is requested comes only from the customer-signed cc_init_data.
//! Observation only: nothing here touches readiness, restarts or traffic.
//! Only status lines and interim headers of the app's answer are read.

use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use enclava_common::app_health::{
    APP_HEALTH_CLAIM, APP_HEALTH_REPORT_PATH, HealthSample, SignedHealthCheck,
};

/// Loopback ports platform components always hold, never an app port.
const PLATFORM_PORTS: [u16; 4] = [2019, 8006, 8081, 8443];
/// Sent as `X-Forwarded-For` (a documentation address) so the app handles the
/// check like a request arriving through ingress, not like a local one.
const FORWARDED_FOR: &str = "192.0.2.1";
const REPORT_IO_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_REQUEST_HEAD: usize = 64 * 1024;
/// Upper bound on everything read from the app for one check.
const MAX_RESPONSE_HEAD: usize = 16 * 1024;
/// Least time a new boot gives the app to answer before a failure is reported.
const MIN_START_GRACE: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, Copy)]
struct Observation {
    status_code: Option<u16>,
    at: Instant,
    /// Later than `at` for a failure the start grace still holds back.
    visible_from: Instant,
}

impl Observation {
    /// The observation, if a reader at `now` may see it.
    fn visible(self, now: Instant) -> Option<Self> {
        (now >= self.visible_from).then_some(self)
    }
}

type Latest = Arc<Mutex<Option<Observation>>>;

/// The health check in cc_init_data, `None` when it carries none. The caller
/// passes bytes it has authenticated, and the port of the log relay when this
/// deployment runs one.
pub fn signed_check(
    cc_init_data: &[u8],
    log_relay_port: Option<u16>,
) -> Result<Option<SignedHealthCheck>, String> {
    let invalid = || "invalid app health claim".to_string();
    let document: toml::Value = std::str::from_utf8(cc_init_data)
        .ok()
        .and_then(|text| toml::from_str(text).ok())
        .ok_or_else(invalid)?;
    let Some(claim) = document
        .get("data")
        .and_then(|data| data.get(APP_HEALTH_CLAIM))
    else {
        return Ok(None);
    };
    let check: SignedHealthCheck = claim
        .as_str()
        .and_then(|json| serde_json::from_str(json).ok())
        .ok_or_else(invalid)?;
    check.check().validate()?;
    if PLATFORM_PORTS.contains(&check.port) || log_relay_port == Some(check.port) {
        return Err("health port belongs to a platform component".to_string());
    }
    if check.host.is_empty() || !check.host.bytes().all(|b| b.is_ascii_graphic()) {
        return Err("invalid health host".to_string());
    }
    Ok(Some(check))
}

/// A bound report socket with its check, not yet checking.
pub struct Reporter {
    check: SignedHealthCheck,
    deployment_id: String,
    listener: UnixListener,
}

impl Reporter {
    pub fn bind(
        check: SignedHealthCheck,
        deployment_id: String,
        socket: &Path,
    ) -> io::Result<Self> {
        // An earlier worker's socket. Removing and binding never follow a
        // link at this path.
        match std::fs::remove_file(socket) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
            _ => {}
        }
        // tenant-ingress runs under another uid and needs write access to
        // connect. Set by umask so that no path-based chmod is needed in a
        // directory the workload can write to.
        let previous = nix::sys::stat::umask(nix::sys::stat::Mode::from_bits_truncate(0o111));
        let listener = UnixListener::bind(socket);
        nix::sys::stat::umask(previous);
        Ok(Self {
            check,
            deployment_id,
            listener: listener?,
        })
    }

    /// Start checking and answering. Call once storage is ready.
    pub fn start(self) -> io::Result<()> {
        let latest = Latest::default();
        let (listener, deployment_id) = (self.listener, self.deployment_id);
        let report = latest.clone();
        thread::Builder::new().spawn(move || serve(listener, &report, &deployment_id))?;
        let check = self.check;
        thread::Builder::new().spawn(move || check_loop(&check, &latest))?;
        Ok(())
    }
}

/// Holds back the failures of an app that is still starting: none is reported
/// until a check has passed since the checker started, or the grace is over.
struct StartGrace {
    until: Instant,
    passed: bool,
}

impl StartGrace {
    fn new(check: &SignedHealthCheck, started: Instant) -> Self {
        let two_intervals = Duration::from_secs(2 * u64::from(check.interval_seconds));
        Self {
            until: started + two_intervals.max(MIN_START_GRACE),
            passed: false,
        }
    }

    /// The observation of one check. Whether a failure is still held back is
    /// decided when it is read, so the grace ends on time between checks.
    fn observe(&mut self, status_code: Option<u16>, at: Instant) -> Observation {
        self.passed |= passes(status_code);
        Observation {
            status_code,
            at,
            visible_from: if self.passed { at } else { self.until },
        }
    }
}

fn passes(status_code: Option<u16>) -> bool {
    status_code.is_some_and(|code| (200..400).contains(&code))
}

fn check_loop(check: &SignedHealthCheck, latest: &Latest) {
    let app = SocketAddr::from((Ipv4Addr::LOCALHOST, check.port));
    let mut grace = StartGrace::new(check, Instant::now());
    loop {
        let status_code = request_status(app, check).ok();
        let observation = grace.observe(status_code, Instant::now());
        *latest.lock().expect("health sample mutex") = Some(observation);
        thread::sleep(Duration::from_secs(check.interval_seconds.into()));
    }
}

/// GET the health path and return the final status code. The timeout covers
/// the whole exchange; redirects are not followed.
fn request_status(app: SocketAddr, check: &SignedHealthCheck) -> io::Result<u16> {
    let deadline = Instant::now() + Duration::from_secs(check.timeout_seconds.into());
    let remaining = || {
        deadline
            .checked_duration_since(Instant::now())
            .filter(|left| !left.is_zero())
            .ok_or_else(|| io::Error::from(io::ErrorKind::TimedOut))
    };
    let mut stream = TcpStream::connect_timeout(&app, remaining()?)?;
    stream.set_write_timeout(Some(remaining()?))?;
    let host = &check.host;
    let path = &check.path;
    stream.write_all(
        format!(
            "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: enclava-health-check\r\n\
             X-Forwarded-For: {FORWARDED_FOR}\r\nX-Forwarded-Proto: https\r\n\
             X-Forwarded-Host: {host}\r\nConnection: close\r\n\r\n"
        )
        .as_bytes(),
    )?;
    let mut received = Vec::new();
    let mut chunk = [0u8; 512];
    loop {
        if let Some(code) = final_status(&received)? {
            return Ok(code);
        }
        let room = chunk.len().min(MAX_RESPONSE_HEAD - received.len());
        if room == 0 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        stream.set_read_timeout(Some(remaining()?))?;
        match stream.read(&mut chunk[..room])? {
            0 => return Err(io::ErrorKind::UnexpectedEof.into()),
            n => received.extend_from_slice(&chunk[..n]),
        }
    }
}

/// The code of the first complete status line that is not informational,
/// `None` while more bytes are needed.
fn final_status(mut received: &[u8]) -> io::Result<Option<u16>> {
    let find = |haystack: &[u8], needle: &[u8]| {
        haystack
            .windows(needle.len())
            .position(|window| window == needle)
    };
    loop {
        let Some(end) = find(received, b"\r\n") else {
            return Ok(None);
        };
        let code = parse_status_line(&received[..end])
            .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidData))?;
        // 101 switches protocols: no further status line follows it.
        if !(100..200).contains(&code) || code == 101 {
            return Ok(Some(code));
        }
        let Some(headers_end) = find(received, b"\r\n\r\n") else {
            return Ok(None);
        };
        received = &received[headers_end + 4..];
    }
}

/// `HTTP/1.x NNN`, optionally followed by a space and a reason.
fn parse_status_line(line: &[u8]) -> Option<u16> {
    let rest = line.strip_prefix(b"HTTP/1.")?;
    let [_, b' ', a, b, c, tail @ ..] = rest else {
        return None;
    };
    if !matches!(tail.first(), None | Some(b' ')) || ![a, b, c].iter().all(|d| d.is_ascii_digit()) {
        return None;
    }
    std::str::from_utf8(&[*a, *b, *c]).ok()?.parse().ok()
}

/// One request at a time: every answer is a few bytes from memory.
fn serve(listener: UnixListener, latest: &Latest, deployment_id: &str) {
    for stream in listener.incoming() {
        let Ok(stream) = stream else { continue };
        let sample = latest
            .lock()
            .expect("health sample mutex")
            .and_then(|observation| observation.visible(Instant::now()))
            .map(|observation| HealthSample {
                deployment_id: deployment_id.to_string(),
                passing: passes(observation.status_code),
                status_code: observation.status_code,
                age_seconds: observation.at.elapsed().as_secs(),
            });
        let _ = answer(stream, sample.as_ref());
    }
}

fn answer(mut stream: UnixStream, sample: Option<&HealthSample>) -> io::Result<()> {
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
    use std::net::TcpListener;
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};

    fn check(port: u16) -> SignedHealthCheck {
        SignedHealthCheck {
            host: "app.example.test".to_string(),
            interval_seconds: 30,
            path: "/readyz".to_string(),
            port,
            timeout_seconds: 1,
        }
    }

    /// A one-shot app: returns the request it saw after sending `reply`,
    /// then holds the connection until the checker drops it.
    fn fake_app(reply: &'static str, hold: bool) -> (SocketAddr, thread::JoinHandle<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = [0u8; 1024];
            let n = stream.read(&mut request).unwrap();
            stream.write_all(reply.as_bytes()).unwrap();
            if hold {
                let _ = stream.read(&mut [0u8; 1]);
            }
            String::from_utf8_lossy(&request[..n]).into_owned()
        });
        (addr, handle)
    }

    fn status_of(reply: &'static str) -> Option<u16> {
        let (addr, _app) = fake_app(reply, false);
        request_status(addr, &check(addr.port())).ok()
    }

    #[test]
    fn requests_the_path_as_ingress_would_and_reads_the_status() {
        let (addr, app) = fake_app("HTTP/1.1 503 Service Unavailable\r\n\r\nsecret", true);
        assert_eq!(request_status(addr, &check(addr.port())).unwrap(), 503);
        let request = app.join().unwrap();
        assert!(request.starts_with("GET /readyz HTTP/1.1\r\n"), "{request}");
        assert!(request.contains("\r\nHost: app.example.test\r\n"));
        assert!(request.contains("\r\nX-Forwarded-For: 192.0.2.1\r\n"));
    }

    #[test]
    fn needs_a_complete_status_line_and_skips_interim_responses() {
        assert_eq!(
            status_of("HTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\nHTTP/1.1 200 OK\r\n"),
            Some(200)
        );
        assert_eq!(status_of("HTTP/1.1 204\r\n"), Some(204));
        assert_eq!(status_of("HTTP/1.1 200"), None);
        assert_eq!(status_of("HTTP/1.1 2000 OK\r\n"), None);
        assert_eq!(status_of("HTTP/1.1 103 Early Hints\r\n\r\n"), None);
    }

    #[test]
    fn reads_no_more_than_the_allowance() {
        // Interim headers sized so that the final status line ends exactly
        // at the limit, or one byte past it. A short first segment keeps the
        // reads from lining up with the limit.
        let status_at = |total: usize| {
            let start = "HTTP/1.1 103 Early Hints\r\nX: ";
            let end = "\r\n\r\nHTTP/1.1 200 OK\r\n";
            let pad = "a".repeat(total - start.len() - end.len());
            let reply = format!("{start}{pad}{end}");
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                let _ = stream.read(&mut [0u8; 1024]).unwrap();
                stream.write_all(&reply.as_bytes()[..100]).unwrap();
                thread::sleep(Duration::from_millis(100));
                // The checker may hang up before taking all of it.
                let _ = stream.write_all(&reply.as_bytes()[100..]);
                let _ = stream.read(&mut [0u8; 1]);
            });
            request_status(addr, &check(addr.port())).ok()
        };
        assert_eq!(status_at(MAX_RESPONSE_HEAD), Some(200));
        assert_eq!(status_at(MAX_RESPONSE_HEAD + 1), None);
    }

    #[test]
    fn a_silent_app_times_out() {
        let (addr, _app) = fake_app("", true);
        let started = Instant::now();
        assert!(request_status(addr, &check(addr.port())).is_err());
        assert!(started.elapsed() < Duration::from_secs(10));
    }

    fn ask(socket: &Path, request: &str) -> String {
        let mut stream = UnixStream::connect(socket).unwrap();
        stream.write_all(request.as_bytes()).unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).unwrap();
        response
    }

    #[test]
    fn checks_only_once_started_and_reports_on_the_socket() {
        let app = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = app.local_addr().unwrap().port();
        app.set_nonblocking(true).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("app-health.sock");
        // A stale socket of an earlier worker is replaced.
        std::fs::write(&socket, "stale").unwrap();
        let reporter = Reporter::bind(check(port), "dep-1".to_string(), &socket).unwrap();
        let metadata = std::fs::metadata(&socket).unwrap();
        assert!(metadata.file_type().is_socket());
        assert_eq!(metadata.permissions().mode() & 0o777, 0o666);
        thread::sleep(Duration::from_millis(300));
        assert!(app.accept().is_err(), "no request before start");

        app.set_nonblocking(false).unwrap();
        let answering = thread::spawn(move || {
            let (mut stream, _) = app.accept().unwrap();
            let _ = stream.read(&mut [0u8; 1024]).unwrap();
            stream.write_all(b"HTTP/1.1 302 Found\r\n\r\n").unwrap();
        });
        reporter.start().unwrap();
        answering.join().unwrap();
        let request = format!("GET {APP_HEALTH_REPORT_PATH} HTTP/1.1\r\nHost: x\r\n\r\n");
        let deadline = Instant::now() + Duration::from_secs(10);
        let response = loop {
            let response = ask(&socket, &request);
            if response.starts_with("HTTP/1.1 200") {
                break response;
            }
            assert!(Instant::now() < deadline, "{response}");
            thread::sleep(Duration::from_millis(50));
        };
        let body = response.split("\r\n\r\n").nth(1).unwrap();
        let sample: HealthSample = serde_json::from_str(body).unwrap();
        assert_eq!(sample.status_code, Some(302));
        assert!(sample.passing);
        assert_eq!(sample.deployment_id, "dep-1");
        assert!(ask(&socket, "GET / HTTP/1.1\r\n\r\n").starts_with("HTTP/1.1 404"));
    }

    /// What a reader at `read` gets from a check that finished at `checked`.
    fn reported(
        grace: &mut StartGrace,
        code: Option<u16>,
        checked: Instant,
        read: Instant,
    ) -> Option<Option<u16>> {
        grace
            .observe(code, checked)
            .visible(read)
            .map(|observation| observation.status_code)
    }

    #[test]
    fn a_failure_is_held_back_until_the_start_grace_is_over() {
        let started = Instant::now();
        let after = |seconds| started + Duration::from_secs(seconds);
        let mut grace = StartGrace::new(&check(3000), started);
        assert_eq!(reported(&mut grace, None, after(0), after(0)), None);
        assert_eq!(reported(&mut grace, Some(503), after(30), after(59)), None);
        assert_eq!(
            reported(&mut grace, Some(503), after(90), after(90)),
            Some(Some(503))
        );
    }

    #[test]
    fn the_grace_ends_between_checks() {
        let started = Instant::now();
        let after = |seconds| started + Duration::from_secs(seconds);
        // Two intervals, as that is longer than the minimum.
        let slow = SignedHealthCheck {
            interval_seconds: 300,
            ..check(3000)
        };
        let mut grace = StartGrace::new(&slow, started);
        // The check at 420 s is the last one before the grace ends at 600 s.
        let observation = grace.observe(None, after(420));
        assert!(observation.visible(after(599)).is_none());
        let seen = observation.visible(after(600)).expect("visible");
        assert_eq!((seen.status_code, seen.at), (None, after(420)));
    }

    #[test]
    fn a_failure_after_a_pass_is_reported_at_once() {
        let started = Instant::now();
        let mut grace = StartGrace::new(&check(3000), started);
        for code in [Some(200), None, Some(500)] {
            assert_eq!(reported(&mut grace, code, started, started), Some(code));
        }
    }

    #[test]
    fn takes_the_check_from_the_init_data_claim_only() {
        let init_data = |port: u16, path: &str| {
            let claim = serde_json::to_string(&SignedHealthCheck {
                path: path.to_string(),
                ..check(port)
            })
            .unwrap();
            let claim = serde_json::to_string(&claim).unwrap();
            format!("[data]\n{APP_HEALTH_CLAIM} = {claim}\n").into_bytes()
        };
        assert_eq!(
            signed_check(b"[data]\nmode = \"password\"\n", None).unwrap(),
            None
        );
        assert_eq!(
            signed_check(&init_data(3000, "/readyz"), None)
                .unwrap()
                .unwrap()
                .port,
            3000
        );
        assert!(signed_check(&init_data(8081, "/readyz"), None).is_err());
        assert!(signed_check(&init_data(3000, "readyz"), None).is_err());
        // 8082 is taken only while the log relay runs.
        assert!(signed_check(&init_data(8082, "/readyz"), None).is_ok());
        assert!(signed_check(&init_data(8082, "/readyz"), Some(8082)).is_err());
        assert!(signed_check(&init_data(3000, "/readyz"), Some(8082)).is_ok());
    }
}
