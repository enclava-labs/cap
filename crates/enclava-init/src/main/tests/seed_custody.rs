//! The unlock handoff (cap#566): the seed is in custody before the unlock
//! is acknowledged, and a custody that fails is a failed handoff.

use super::*;
use base64::Engine as _;
use std::io::{BufRead, BufReader, Read};
use std::os::unix::net::UnixStream;
use std::sync::mpsc;
use std::time::Duration;

const SEED: [u8; 32] = [0x42; 32];

fn config_with_unlock_socket(dir: &Path) -> Config {
    let mut cfg = unsigned_config();
    cfg.unlock_socket = dir.join("unlock.sock").to_string_lossy().to_string();
    cfg
}

/// The attestation proxy's side of the handoff: connect once the socket is
/// there and send the owner seed.
fn send_seed(socket: &str) -> UnixStream {
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut stream = loop {
        match UnixStream::connect(socket) {
            Ok(stream) => break stream,
            Err(err) if Instant::now() < deadline => {
                let _ = err;
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(err) => panic!("the unlock socket never came up: {err}"),
        }
    };
    let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(SEED);
    stream
        .write_all(format!("owner-seed-v1:{encoded}\n").as_bytes())
        .unwrap();
    stream
}

fn reply(stream: UnixStream) -> String {
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let mut line = String::new();
    BufReader::new(stream).read_line(&mut line).unwrap();
    line
}

#[test]
fn the_unlock_is_acknowledged_only_once_the_seed_is_in_custody() {
    let _env_lock = FAILURE_ENV_LOCK.lock().unwrap();
    let _failure_env = FailureEnvGuard::install();
    let dir = tempdir().unwrap();
    let cfg = config_with_unlock_socket(dir.path());
    let (unanswered, custody_may_finish) = mpsc::channel::<bool>();

    let socket = cfg.unlock_socket.clone();
    let proxy = std::thread::spawn(move || {
        let mut stream = send_seed(&socket);
        // While custody is being taken there must be no answer at all.
        stream
            .set_read_timeout(Some(Duration::from_millis(400)))
            .unwrap();
        let mut early = [0u8; 8];
        let answered_early = !matches!(
            stream.read(&mut early),
            Err(err) if matches!(
                err.kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
            )
        );
        unanswered.send(!answered_early).unwrap();
        if answered_early {
            return String::from_utf8_lossy(&early).into_owned();
        }
        reply(stream)
    });

    let mut in_custody = None;
    let seed = acquire_owner_seed_password(&cfg, |seed| {
        // The supervisor is taking the seed. The proxy watches its end of
        // the handoff for the whole of that time.
        let still_unanswered = custody_may_finish
            .recv_timeout(Duration::from_secs(10))
            .expect("the proxy side of the handoff");
        in_custody = Some((seed.as_bytes() == &SEED, still_unanswered));
        Ok(())
    })
    .unwrap();

    assert!(seed.as_bytes() == &SEED);
    let (the_seed_sent, still_unanswered) = in_custody.expect("custody was never taken");
    assert!(the_seed_sent, "custody was given another seed");
    assert!(
        still_unanswered,
        "the unlock was acknowledged before the seed was in custody"
    );
    assert_eq!(proxy.join().unwrap().trim(), "OK");
}

#[test]
fn a_seed_that_cannot_be_taken_into_custody_is_a_failed_handoff() {
    let _env_lock = FAILURE_ENV_LOCK.lock().unwrap();
    let failure_env = FailureEnvGuard::install();
    let dir = tempdir().unwrap();
    let cfg = config_with_unlock_socket(dir.path());
    // A failure latched by an earlier boot of this container.
    std::fs::write(&failure_env.error, "{}\n").unwrap();

    let socket = cfg.unlock_socket.clone();
    let proxy = std::thread::spawn(move || reply(send_seed(&socket)));
    let refused = acquire_owner_seed_password(&cfg, |_| Err(anyhow!("the link is closed")));

    assert!(refused.is_err(), "the boot went on without custody");
    assert_eq!(
        proxy.join().unwrap().trim(),
        "ERR seed handoff failed",
        "the proxy must not be told the seed was accepted"
    );
    assert!(
        failure_env.error.exists(),
        "a refused seed is not the recovery that clears the latched failure"
    );
}
