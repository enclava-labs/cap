//! Which failures are reported as ones this container goes on retrying.

use super::*;

fn reported(failure_env: &FailureEnvGuard) -> serde_json::Value {
    serde_json::from_str(std::fs::read_to_string(&failure_env.error).unwrap().trim()).unwrap()
}

fn bind_failure() -> anyhow::Error {
    anyhow!("binding storage paths").context(InitStepError(InitFailedStep::BindMountFailed))
}

#[test]
fn a_worker_failure_is_retried_in_place_only_when_the_supervisor_holds_the_seed() {
    let _env_lock = FAILURE_ENV_LOCK.lock().unwrap();
    let failure_env = FailureEnvGuard::install();
    record_stage("binding workload mount namespaces").unwrap();

    // Before a seed was accepted the container ends with the worker and
    // the kubelet starts it again: the report is the one it always was.
    report_failure(&failure_of_this_run(bind_failure(), false));
    let ended = reported(&failure_env);
    assert!(ended.get("retrying").is_none());
    assert_eq!(ended["terminal"], true);
    assert_eq!(ended["failed_step"], "bind_mount_failed");

    // With the seed in its custody the supervisor starts another worker
    // in the same container.
    report_failure(&failure_of_this_run(bind_failure(), true));
    let mut retried = reported(&failure_env);
    assert_eq!(retried["retrying"], true);
    // Nothing else about the record differs.
    retried.as_object_mut().unwrap().remove("retrying");
    assert_eq!(retried, ended);
}

#[test]
#[cfg(not(feature = "prod-strict"))]
fn a_failure_that_is_retried_in_place_ends_the_worker_in_a_dev_build_too() {
    let _env_lock = FAILURE_ENV_LOCK.lock().unwrap();
    let previous = std::env::var_os("ENCLAVA_INIT_STAY_ALIVE");
    unsafe { std::env::set_var("ENCLAVA_INIT_STAY_ALIVE", "1") };
    // Before a seed is held the failed sidecar stays up, as it did.
    let ended = failed_run_stays_alive(&failure_of_this_run(bind_failure(), false));
    // A worker its supervisor replaces has to end for that to happen.
    let retried = failed_run_stays_alive(&failure_of_this_run(bind_failure(), true));
    match previous {
        Some(value) => unsafe { std::env::set_var("ENCLAVA_INIT_STAY_ALIVE", value) },
        None => unsafe { std::env::remove_var("ENCLAVA_INIT_STAY_ALIVE") },
    }
    assert!(ended);
    assert!(!retried);
}
