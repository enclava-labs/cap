// The key and spool path come from env overrides, which prod-strict compiles out.
#![cfg(not(feature = "prod-strict"))]

use std::fs;
use std::process::Command;

const PLAN: &str = r#"{"version":1,"containers":[{"container":"web","takes_storage_paths":false,"pid":0,"start_time_ticks":0,"binds":[]}]}"#;

/// A wrapper killed between creating a rotation temp and renaming it leaves
/// the temp behind. Repeating that must not grow the spool directory.
#[test]
fn restarted_wrapper_removes_leftover_rotation_temps() {
    let dir = tempfile::tempdir().unwrap();
    let spools = dir.path().join("spools");
    fs::create_dir_all(&spools).unwrap();
    fs::write(dir.path().join("ready"), "ready\n").unwrap();
    fs::write(dir.path().join("storage-plan"), PLAN).unwrap();
    // Another container shares the directory and may be rotating right now.
    let other = "other.jsonl.rotate.00000000";
    fs::write(spools.join(other), b"x").unwrap();
    // Names like a temp's that the rotation never generates are not its temps.
    let near_misses = [
        "web.jsonl.rotate.",
        "web.jsonl.rotate.0000ABCD",
        "web.jsonl.rotate.backup",
    ];
    for name in near_misses {
        fs::write(spools.join(name), b"x").unwrap();
    }
    let link = "web.jsonl.rotate.11111111";
    std::os::unix::fs::symlink(other, spools.join(link)).unwrap();
    let subdir = "web.jsonl.rotate.22222222";
    fs::create_dir(spools.join(subdir)).unwrap();
    let keypair =
        enclava_common::log_encryption::generate_log_keypair().expect("log keypair entropy");

    for restart in 0..3 {
        fs::write(spools.join(format!("web.jsonl.rotate.{restart:08x}")), b"x").unwrap();
        fs::write(spools.join(format!("web.jsonl.rotate.7-{restart}")), b"x").unwrap();
        let status = Command::new(env!("CARGO_BIN_EXE_enclava-wait-exec"))
            .args(["/bin/sh", "-c", "echo line"])
            .env("ENCLAVA_CONTAINER_NAME", "web")
            .env("ENCLAVA_STARTED_DIR", dir.path().join("started"))
            .env("ENCLAVA_INIT_READY_FILE", dir.path().join("ready"))
            .env("ENCLAVA_LOG_ENCRYPTION_KEY_ID", "test-key")
            .env(
                "ENCLAVA_LOG_ENCRYPTION_PUBLIC_KEY_BASE64URL",
                &keypair.public_key_base64url,
            )
            .env(
                "ENCLAVA_LOG_ENCRYPTION_PUBLIC_KEY_SHA256",
                &keypair.public_key_sha256,
            )
            .env("ENCLAVA_LOG_ORG_ID", "org")
            .env("ENCLAVA_LOG_APP_NAME", "app")
            .env("ENCLAVA_LOG_DEPLOYMENT_ID", "deployment")
            .env("ENCLAVA_LOG_SPOOL_PATH", spools.join("web.jsonl"))
            .status()
            .unwrap();
        assert!(status.success());

        let mut names: Vec<_> = fs::read_dir(&spools)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        let mut expected = vec![other, link, subdir, "web.jsonl", "web.jsonl.seq"];
        expected.extend(near_misses);
        expected.sort();
        assert_eq!(names, expected);
    }
}
