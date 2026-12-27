//! A worker that replaces one in the same container, and the TLS
//! carry-over: the tls-state volume the earlier worker mounted is in the
//! way of what the state volume holds at its mount point.

use super::*;
use enclava_init::tls_certificate::carry_over::leftover_would_be_read;
use std::cell::Cell;

/// The two volumes of one pod as directories. Mounting the tls-state
/// volume puts its directory at the mount point and moves the directory
/// the state volume holds there aside, where only a descriptor opened
/// before reaches it; unmounting puts both back.
struct Pod {
    dir: tempfile::TempDir,
    cfg: Config,
    tls_mount: PathBuf,
    mounted: Cell<bool>,
    unmounts: Cell<u32>,
    chain_pem: String,
    key_pem: String,
}

impl Pod {
    fn new() -> Self {
        let root_key = rcgen::KeyPair::generate().unwrap();
        let mut root_params = rcgen::CertificateParams::default();
        root_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let root_cert = root_params.self_signed(&root_key).unwrap();
        let leaf_key = rcgen::KeyPair::generate().unwrap();
        let leaf_cert = rcgen::CertificateParams::new(vec!["app.example.test".to_string()])
            .unwrap()
            .signed_by(
                &leaf_key,
                &rcgen::Issuer::from_params(&root_params, &root_key),
            )
            .unwrap();

        let dir = tempdir().unwrap();
        let state_mount = dir.path().join("state");
        let tls_mount = state_mount.join("tls-state");
        std::fs::create_dir_all(&tls_mount).unwrap();
        std::fs::create_dir(dir.path().join("tls-state-volume")).unwrap();
        let mut cfg = unsigned_config();
        cfg.state.mount_path = state_mount.to_string_lossy().to_string();
        cfg.tls_state.mount_path = tls_mount.to_string_lossy().to_string();
        cfg.tls_certificate_broker_url = Some("http://127.0.0.1:9/".to_string());
        cfg.tls_certificate_hostnames = vec!["app.example.test".to_string()];
        cfg.tls_certificate_trust_anchors_pem = Some(root_cert.pem());
        Self {
            chain_pem: format!("{}{}", leaf_cert.pem(), root_cert.pem()),
            key_pem: leaf_key.serialize_pem(),
            dir,
            cfg,
            tls_mount,
            mounted: Cell::new(false),
            unmounts: Cell::new(0),
        }
    }

    /// The TLS store, at the one path it has on either volume.
    fn store(&self) -> PathBuf {
        caddy_tls_bind_dir(&self.tls_mount)
    }

    fn covered(&self) -> PathBuf {
        self.dir.path().join("covered")
    }

    fn volume(&self) -> PathBuf {
        self.dir.path().join("tls-state-volume")
    }

    fn mount(&self) -> Result<()> {
        if !self.mounted.replace(true) {
            std::fs::rename(&self.tls_mount, self.covered())?;
            std::fs::rename(self.volume(), &self.tls_mount)?;
        }
        Ok(())
    }

    fn unmount(&self) -> Result<()> {
        assert!(
            self.mounted.replace(false),
            "unmounted what was not mounted"
        );
        self.unmounts.set(self.unmounts.get() + 1);
        std::fs::rename(&self.tls_mount, self.volume())?;
        std::fs::rename(self.covered(), &self.tls_mount)?;
        Ok(())
    }

    /// What a worker does with the opened volumes. The state volume is
    /// mounted throughout. `stops_before_the_decision` ends the worker
    /// between the tls-state mount and the carry-over.
    fn worker(&self, stops_before_the_decision: bool) -> Result<()> {
        let cfg = &self.cfg;
        uncover_leftover_tls_store(
            cfg,
            |_| Ok(self.mounted.get()),
            |store| leftover_would_be_read(cfg, store),
            |_| self.unmount(),
        )?;
        let mut state = opened_volume("/dev/mapper/cap-state");
        let mut tls = opened_volume("/dev/mapper/cap-tls-state");
        mount_opened_volumes(
            cfg,
            [(&cfg.state, &mut state), (&cfg.tls_state, &mut tls)],
            |volume, _| {
                if volume.mapping_name == "cap-tls-state" {
                    self.mount()?;
                }
                Ok(())
            },
            LeftoverTlsStore::open,
            |leftover, store| {
                if stops_before_the_decision {
                    return Err(anyhow!("the worker stopped"));
                }
                leftover.carry_over_into(cfg, store).map(drop)
            },
        )
    }

    fn decided(&self) -> bool {
        self.tls_mount.join("carry-over/done").exists()
    }
}

fn step_of(error: &anyhow::Error) -> Option<InitFailedStep> {
    enclava_init::safe_diagnostics::SafeBootstrapDiagnostic::diagnose(error).step()
}

#[test]
fn a_replaced_worker_fails_on_the_same_leftover_and_no_key_is_created() {
    // The state volume holds a certificate without its key: the carry-over
    // ends the boot, and the tls-state volume stays mounted.
    let pod = Pod::new();
    let cert = tls_certificate::cert_path(&pod.store());
    writes::atomic_write(&cert, pod.chain_pem.as_bytes(), 0o644).unwrap();

    let first = pod.worker(false).unwrap_err();
    assert_eq!(step_of(&first), Some(InitFailedStep::TlsDecodeFailed));
    assert!(pod.mounted.get());

    // The worker that replaces it reaches the same leftover and ends the
    // same way, and so does every one after it.
    for replaced in 1..=2 {
        let again = pod.worker(false).unwrap_err();
        assert_eq!(
            step_of(&again),
            Some(InitFailedStep::TlsDecodeFailed),
            "{again:#}"
        );
        assert_eq!(format!("{again:#}"), format!("{first:#}"));
        assert_eq!(pod.unmounts.get(), replaced);
        assert!(pod.mounted.get());
        // Nothing was decided, and the store on the tls-state volume got
        // neither a key nor a certificate.
        assert!(!pod.decided());
        assert!(!tls_certificate::key_path(&pod.store()).exists());
        assert!(!tls_certificate::cert_path(&pod.store()).exists());
    }
}

#[test]
fn a_worker_replaced_between_the_mount_and_the_decision_carries_the_pair_over() {
    let pod = Pod::new();
    let store = pod.store();
    writes::atomic_write(
        &tls_certificate::cert_path(&store),
        pod.chain_pem.as_bytes(),
        0o644,
    )
    .unwrap();
    writes::atomic_write(
        &tls_certificate::key_path(&store),
        pod.key_pem.as_bytes(),
        0o600,
    )
    .unwrap();

    // The first worker mounts the tls-state volume and stops.
    pod.worker(true).unwrap_err();
    assert!(pod.mounted.get());
    assert!(!pod.decided());
    assert!(!tls_certificate::key_path(&store).exists());

    // Its replacement unmounts the volume, reaches the pair the state
    // volume holds and carries it over.
    pod.worker(false).unwrap();
    assert_eq!(pod.unmounts.get(), 1);
    assert!(pod.mounted.get());
    assert!(pod.decided());
    assert_eq!(
        std::fs::read(tls_certificate::key_path(&store)).unwrap(),
        pod.key_pem.as_bytes()
    );
    assert_eq!(
        std::fs::read(tls_certificate::cert_path(&store)).unwrap(),
        pod.chain_pem.as_bytes()
    );

    // With the decision recorded a later worker leaves the mount alone.
    pod.worker(false).unwrap();
    assert_eq!(pod.unmounts.get(), 1);
    assert_eq!(
        std::fs::read(tls_certificate::key_path(&store)).unwrap(),
        pod.key_pem.as_bytes()
    );
}

#[test]
fn a_worker_that_cannot_unmount_or_inspect_fails_before_the_mount_sequence() {
    let pod = Pod::new();
    pod.worker(true).unwrap_err();
    let store = pod.store();

    let busy = uncover_leftover_tls_store(
        &pod.cfg,
        |_| Ok(true),
        |store| leftover_would_be_read(&pod.cfg, store),
        |_| Err(anyhow!("busy")),
    )
    .unwrap_err();
    assert_eq!(step_of(&busy), Some(InitFailedStep::TlsDecodeFailed));

    let unreadable = uncover_leftover_tls_store(
        &pod.cfg,
        |_| Ok(true),
        |_| Err(std::io::Error::other("unreadable")),
        |_| panic!("unmounted without knowing whether a decision is open"),
    )
    .unwrap_err();
    assert_eq!(step_of(&unreadable), Some(InitFailedStep::TlsDecodeFailed));

    // Whether the volume is mounted could not be seen: that is not "not
    // mounted", and the worker does not go on to the mount sequence.
    let unseen = uncover_leftover_tls_store(
        &pod.cfg,
        |_| Err(anyhow!("the mount point could not be looked at")),
        |_| panic!("went on without knowing whether the volume is mounted"),
        |_| panic!("unmounted without knowing whether the volume is mounted"),
    )
    .unwrap_err();
    assert_eq!(step_of(&unseen), Some(InitFailedStep::TlsDecodeFailed));
    assert!(!pod.decided());
    assert!(!tls_certificate::key_path(&store).exists());

    // Not mounted, or no certificate broker: nothing is unmounted.
    let untouched = |_: &Path| -> Result<()> { panic!("unmounted") };
    uncover_leftover_tls_store(&pod.cfg, |_| Ok(false), |_| Ok(true), untouched).unwrap();
    let mut without_broker = pod.cfg.clone();
    without_broker.tls_certificate_broker_url = None;
    uncover_leftover_tls_store(
        &without_broker,
        |_| Ok(true),
        |store| leftover_would_be_read(&without_broker, store),
        untouched,
    )
    .unwrap();
}
