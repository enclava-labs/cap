//! The rebind watcher (cap#576): what it binds and publishes for a new
//! workload start, when it reports a failure, and how readiness comes back.

use super::*;
use crate::namespace_bind::{
    RebindActions, RebindWatch, StoragePlan, WorkerRebind, rebind_changed,
};
use std::cell::Cell;

/// A plan in which `web` is bound for the start `(10, 100)`.
fn plan_bound_at_boot() -> StoragePlan {
    let mut cfg = unsigned_config();
    cfg.app_bind_mounts = vec![bind("/app/data")];
    StoragePlan::unbound(&cfg, &waited()).with_bound(
        "web",
        (10, 100),
        vec![plan_bind("/app/data", 100)],
    )
}

fn web(pid: u32, start_time_ticks: u64) -> Vec<(String, namespace_bind::Generation)> {
    vec![("web".to_string(), (pid, start_time_ticks))]
}

/// Rebind actions that record what the watcher asked for and answer as
/// the test says.
#[derive(Default)]
struct Recorded {
    binds: Vec<(String, u32)>,
    published: Vec<StoragePlan>,
    reports: usize,
    withdrawals: usize,
    restorations: usize,
    /// The directory a bind pass finds at `/app/data`.
    ino: u64,
    bind_fails: bool,
    publish_fails: bool,
    restore_fails: bool,
}

impl RebindActions for Recorded {
    fn bind(&mut self, workload: &WorkloadNamespace) -> Result<Vec<namespace_bind::PlanBind>> {
        self.binds.push((workload.name.clone(), workload.pid));
        if self.bind_fails {
            return Err(anyhow!("bind failed"));
        }
        Ok(vec![plan_bind("/app/data", self.ino)])
    }

    fn publish(&mut self, plan: &StoragePlan) -> Result<()> {
        if self.publish_fails {
            return Err(anyhow!("the plan could not be written"));
        }
        self.published.push(plan.clone());
        Ok(())
    }

    fn report(&mut self, _error: &anyhow::Error) {
        self.reports += 1;
    }

    fn withdraw_readiness(&mut self) -> Result<()> {
        self.withdrawals += 1;
        Ok(())
    }

    fn restore_readiness(&mut self) -> Result<()> {
        self.restorations += 1;
        if self.restore_fails {
            return Err(anyhow!("the ready file could not be written"));
        }
        Ok(())
    }
}

#[test]
fn rebind_binds_each_new_workload_start_exactly_once() {
    let mut plan = plan_bound_at_boot();
    let mut actions = Recorded {
        ino: 100,
        ..Recorded::default()
    };

    // Same start as at boot: nothing to do.
    assert_eq!(
        rebind_changed(&mut plan, web(10, 100), &mut actions).unwrap(),
        0
    );
    // The container restarted: bind into the new process's namespace.
    assert_eq!(
        rebind_changed(&mut plan, web(11, 200), &mut actions).unwrap(),
        1
    );
    assert_eq!(
        rebind_changed(&mut plan, web(11, 200), &mut actions).unwrap(),
        0
    );
    // A reused pid with another start time is another container start.
    assert_eq!(
        rebind_changed(&mut plan, web(11, 300), &mut actions).unwrap(),
        1
    );
    assert_eq!(
        actions.binds,
        vec![("web".to_string(), 11), ("web".to_string(), 11)]
    );
    assert_eq!(
        actions
            .published
            .iter()
            .map(|plan| plan.bound_start("web"))
            .collect::<Vec<_>>(),
        vec![Some((11, 200)), Some((11, 300))]
    );
    assert_eq!(plan.bound_start("web"), Some((11, 300)));
}

#[test]
fn every_new_start_gets_its_own_plan_whatever_the_one_before_showed() {
    // The new start shows the same paths as the last one, here even the
    // same directory. Its launcher still waits for a plan that names it.
    let mut plan = plan_bound_at_boot();
    let mut actions = Recorded {
        ino: 100,
        ..Recorded::default()
    };
    rebind_changed(&mut plan, web(11, 200), &mut actions).unwrap();
    // A start that shows the same path on another directory (the backing
    // directory was replaced between the two starts).
    actions.ino = 200;
    rebind_changed(&mut plan, web(12, 300), &mut actions).unwrap();

    let published: Vec<serde_json::Value> = actions
        .published
        .iter()
        .map(|plan| serde_json::from_str(&plan.render()).unwrap())
        .collect();
    assert_eq!(published.len(), 2, "one publication per new start");
    assert_eq!(
        published[0]["containers"][0],
        json!({"container": "web", "takes_storage_paths": true,
               "pid": 11, "start_time_ticks": 200,
               "binds": [{"mount_path": "/app/data", "dev": 64769, "ino": 100}]})
    );
    assert_eq!(
        published[1]["containers"][0],
        json!({"container": "web", "takes_storage_paths": true,
               "pid": 12, "start_time_ticks": 300,
               "binds": [{"mount_path": "/app/data", "dev": 64769, "ino": 200}]})
    );
}

#[test]
fn a_start_is_bound_only_once_its_plan_is_published() {
    let mut plan = plan_bound_at_boot();
    let mut actions = Recorded {
        ino: 100,
        publish_fails: true,
        ..Recorded::default()
    };
    assert!(rebind_changed(&mut plan, web(11, 200), &mut actions).is_err());
    assert_eq!(
        plan.bound_start("web"),
        Some((10, 100)),
        "a start whose plan was not published must be tried again"
    );

    // The next pass binds (a no-op in the namespace) and publishes.
    actions.publish_fails = false;
    assert_eq!(
        rebind_changed(&mut plan, web(11, 200), &mut actions).unwrap(),
        1
    );
    assert_eq!(actions.binds.len(), 2);
    assert_eq!(plan.bound_start("web"), Some((11, 200)));
}

#[test]
fn a_failed_rebind_stays_unbound_and_is_retried() {
    let mut plan = plan_bound_at_boot();
    let mut actions = Recorded {
        ino: 100,
        bind_fails: true,
        ..Recorded::default()
    };
    assert!(rebind_changed(&mut plan, web(11, 200), &mut actions).is_err());
    assert!(
        actions.published.is_empty(),
        "nothing is published for a failed bind"
    );
    assert_eq!(plan.bound_start("web"), Some((10, 100)));

    actions.bind_fails = false;
    assert_eq!(
        rebind_changed(&mut plan, web(11, 200), &mut actions).unwrap(),
        1
    );
    assert_eq!(plan.bound_start("web"), Some((11, 200)));
}

#[test]
fn one_failed_pass_is_not_reported_two_in_a_row_are() {
    let mut watch = RebindWatch::new(plan_bound_at_boot());
    let mut actions = Recorded {
        ino: 100,
        bind_fails: true,
        ..Recorded::default()
    };
    let poll = watch.pass(web(10, 100), &mut actions);

    // The workload was gone again before it could be bound.
    let after_one = watch.pass(web(11, 200), &mut actions);
    assert_eq!((actions.reports, actions.withdrawals), (0, 0));
    assert_eq!(
        after_one, poll,
        "one failure does not slow the watcher down"
    );

    let after_two = watch.pass(web(11, 200), &mut actions);
    assert_eq!((actions.reports, actions.withdrawals), (1, 1));
    assert!(
        after_two > poll,
        "a failure that stays is retried more slowly"
    );

    // It is reported once, and readiness is withdrawn again each time.
    watch.pass(web(11, 200), &mut actions);
    assert_eq!((actions.reports, actions.withdrawals), (1, 2));
    assert_eq!(actions.restorations, 0);

    // The bind works: readiness comes back, and the watcher polls again.
    actions.bind_fails = false;
    let recovered = watch.pass(web(11, 200), &mut actions);
    assert_eq!(actions.restorations, 1);
    assert_eq!(recovered, poll);
    watch.pass(web(11, 200), &mut actions);
    assert_eq!(actions.restorations, 1, "restored once, not on every pass");
}

#[test]
fn readiness_is_restored_on_a_later_pass_when_the_first_attempt_fails() {
    let mut watch = RebindWatch::new(plan_bound_at_boot());
    let mut actions = Recorded {
        ino: 100,
        bind_fails: true,
        ..Recorded::default()
    };
    let poll = watch.pass(web(10, 100), &mut actions);
    watch.pass(web(11, 200), &mut actions);
    watch.pass(web(11, 200), &mut actions);
    assert_eq!(actions.reports, 1);

    // The start is bound and its plan published, but ready cannot be
    // written just now.
    actions.bind_fails = false;
    actions.restore_fails = true;
    let pending = watch.pass(web(11, 200), &mut actions);
    assert_eq!((actions.binds.len(), actions.restorations), (3, 1));
    assert!(pending > poll);

    // Nothing has changed since: no start to bind. The watcher still comes
    // back to the readiness it owes.
    watch.pass(web(11, 200), &mut actions);
    assert_eq!((actions.binds.len(), actions.restorations), (3, 2));
    actions.restore_fails = false;
    let restored = watch.pass(web(11, 200), &mut actions);
    assert_eq!((actions.binds.len(), actions.restorations), (3, 3));
    assert_eq!(restored, poll);
    watch.pass(web(11, 200), &mut actions);
    assert_eq!(actions.restorations, 3);
}

/// The worker's own files, redirected: ready, plan, error and stage.
struct Surfaces {
    dir: tempfile::TempDir,
    _overrides: test_surface_paths::Guard,
}

impl Surfaces {
    fn install() -> Self {
        let dir = tempdir().unwrap();
        // One install: a nested one would hide the outer overrides.
        let _overrides = test_surface_paths::install(&[
            ("ENCLAVA_INIT_READY_FILE", dir.path().join("init-ready")),
            ("ENCLAVA_INIT_ERROR_FILE", dir.path().join("init-error")),
            ("ENCLAVA_INIT_STAGE_FILE", dir.path().join("init-stage")),
            (
                "ENCLAVA_INIT_TERMINATION_LOG",
                dir.path().join("termination-log"),
            ),
        ]);
        set_last_stage(None);
        Self { dir, _overrides }
    }

    fn ready(&self) -> String {
        std::fs::read_to_string(self.dir.path().join("init-ready")).unwrap_or_default()
    }

    fn error(&self) -> Option<serde_json::Value> {
        let body = std::fs::read_to_string(self.dir.path().join("init-error")).ok()?;
        Some(serde_json::from_str(body.trim()).unwrap())
    }

    fn published_start(&self) -> serde_json::Value {
        let body = std::fs::read_to_string(self.dir.path().join("storage-plan")).unwrap();
        let plan: serde_json::Value = serde_json::from_str(&body).unwrap();
        json!([
            plan["containers"][0]["pid"],
            plan["containers"][0]["start_time_ticks"]
        ])
    }
}

#[test]
fn a_failed_rebind_withdraws_readiness_until_it_recovers() {
    let _env_lock = FAILURE_ENV_LOCK.lock().unwrap();
    let surfaces = Surfaces::install();
    mark_ready_file(&ready_file_path()).unwrap();

    // The watcher's own state and the worker's real files; only the bind
    // pass itself is stood in for.
    let bind_fails = Cell::new(true);
    let mut watch = RebindWatch::new(plan_bound_at_boot());
    let mut actions = WorkerRebind {
        bind: |_: &WorkloadNamespace| {
            if bind_fails.get() {
                Err(anyhow!("binding /state/app-data into pid 11")
                    .context(InitStepError(InitFailedStep::BindMountFailed)))
            } else {
                Ok(vec![plan_bind("/app/data", 100)])
            }
        },
        link: None,
    };

    watch.pass(web(11, 200), &mut actions);
    assert_eq!(
        surfaces.ready(),
        "ready\n",
        "one failed pass is not reported"
    );
    assert!(surfaces.error().is_none());

    watch.pass(web(11, 200), &mut actions);
    assert_eq!(surfaces.ready(), "not-ready\n");
    let latched = surfaces.error().expect("the failure is reported");
    assert_eq!(latched["error"], "enclava_init_failed");
    assert_eq!(latched["failed_step"], "bind_mount_failed");
    assert_eq!(latched["failed_stage"], "binding workload mount namespaces");
    assert_eq!(
        latched["retrying"], true,
        "the watcher goes on retrying the bind, and the report says so"
    );
    assert_eq!(
        std::fs::read_to_string(stage_file_path()).unwrap(),
        "binding workload mount namespaces\n"
    );

    bind_fails.set(false);
    watch.pass(web(11, 200), &mut actions);
    assert_eq!(surfaces.published_start(), json!([11, 200]));
    assert_eq!(surfaces.ready(), "ready\n");
    assert!(
        surfaces.error().is_none(),
        "a recovered bind clears the failure"
    );
}

#[test]
fn the_reported_failure_stays_until_ready_is_written_again() {
    let _env_lock = FAILURE_ENV_LOCK.lock().unwrap();
    let surfaces = Surfaces::install();
    mark_ready_file(&ready_file_path()).unwrap();
    let bind_fails = Cell::new(true);
    let mut watch = RebindWatch::new(plan_bound_at_boot());
    let mut actions = WorkerRebind {
        bind: |_: &WorkloadNamespace| {
            if bind_fails.get() {
                Err(anyhow!("bind failed").context(InitStepError(InitFailedStep::BindMountFailed)))
            } else {
                Ok(vec![plan_bind("/app/data", 100)])
            }
        },
        link: None,
    };
    watch.pass(web(11, 200), &mut actions);
    watch.pass(web(11, 200), &mut actions);
    assert_eq!(surfaces.ready(), "not-ready\n");
    assert!(surfaces.error().is_some());

    // The bind works again, but the ready file cannot be written: there is
    // a directory in its place.
    let ready = ready_file_path();
    std::fs::remove_file(&ready).unwrap();
    std::fs::create_dir(&ready).unwrap();
    bind_fails.set(false);
    watch.pass(web(11, 200), &mut actions);
    assert_eq!(surfaces.published_start(), json!([11, 200]));
    assert!(
        surfaces.error().is_some(),
        "the failure was taken back although the sidecar is not ready"
    );

    // The obstacle goes away. No workload has restarted since, so there is
    // nothing to bind; the next pass sets ready all the same, and only then
    // takes the failure back.
    std::fs::remove_dir(&ready).unwrap();
    watch.pass(web(11, 200), &mut actions);
    assert_eq!(surfaces.ready(), "ready\n");
    assert!(surfaces.error().is_none());
}

/// The plan a worker's boot ends with, the bind pass stood in for. Returns
/// the plan and the starts a pass was made for.
fn boot_plan(
    kept: Option<&StoragePlan>,
    live: &[(String, namespace_bind::Generation)],
) -> (StoragePlan, Vec<u32>) {
    let mut cfg = unsigned_config();
    cfg.app_bind_mounts = vec![bind("/app/data")];
    let mut passes = Vec::new();
    let plan = namespace_bind::plan_for_boot(&cfg, &waited(), live, kept, |workload| {
        passes.push(workload.pid);
        // A pass made now finds the directory that stands under the name
        // now.
        Ok(vec![plan_bind("/app/data", 999)])
    })
    .unwrap();
    (plan, passes)
}

#[test]
fn a_new_worker_leaves_alone_what_the_plan_it_was_left_says_is_bound() {
    let mut cfg = unsigned_config();
    cfg.app_bind_mounts = vec![bind("/app/data")];
    let unbound = || StoragePlan::unbound(&cfg, &waited());
    // The plan the last worker published, as the supervisor kept it.
    let kept = StoragePlan::parse(plan_bound_at_boot().render().as_bytes())
        .expect("a rendered plan reads back");
    assert_eq!(kept, plan_bound_at_boot());

    // The start that plan names is still live: its entry is taken over as
    // it is, with the directories that were bound for it then.
    let (resumed, passes) = boot_plan(Some(&kept), &web(10, 100));
    assert_eq!(resumed, kept);
    assert!(passes.is_empty());

    // The container restarted while no worker was looking: the new start
    // is identified, it is not the one the plan names, and it gets its own
    // pass and the entry.
    let (restarted, passes) = boot_plan(Some(&kept), &web(11, 200));
    assert_eq!(restarted.bound_start("web"), Some((11, 200)));
    assert_eq!(passes, vec![11]);
    // There is no kept plan (the first worker of the container).
    assert_eq!(unbound().carrying_over(None), unbound());
    let (first, passes) = boot_plan(None, &web(10, 100));
    assert_eq!(first.bound_start("web"), Some((10, 100)));
    assert_eq!(passes, vec![10]);

    // Something that is not a plan of this layout is not taken over.
    assert!(StoragePlan::parse(b"{}").is_none());
    assert!(StoragePlan::parse(br#"{"version":2,"containers":[]}"#).is_none());
    // A kept entry is for a container that takes storage paths here.
    let mut none_configured = unsigned_config();
    none_configured.app_bind_mounts.clear();
    assert_eq!(
        StoragePlan::unbound(&none_configured, &waited()).carrying_over(Some(&kept)),
        StoragePlan::unbound(&none_configured, &waited())
    );
}

#[test]
fn a_start_that_cannot_be_seen_for_a_moment_keeps_its_entry() {
    let kept = plan_bound_at_boot();

    // A worker replaces the one that had bound `web` for (10, 100). While
    // it boots, the app's start record cannot be read: no start of `web`
    // is identified. The app runs on.
    let (resumed, passes) = boot_plan(Some(&kept), &[]);
    assert!(passes.is_empty());
    assert_eq!(
        resumed, kept,
        "the entry of a start that was not seen was let go of"
    );

    // The watcher, from that plan. Still nothing to see: nothing to do.
    let mut watch = RebindWatch::new(resumed);
    let mut actions = Recorded {
        ino: 999,
        ..Recorded::default()
    };
    watch.pass(Vec::new(), &mut actions);
    // The record reads again, and names the start that was bound all
    // along. No pass is made in the running app's namespace, and the plan
    // it was released on stands.
    watch.pass(web(10, 100), &mut actions);
    watch.pass(web(10, 100), &mut actions);
    assert!(
        actions.binds.is_empty(),
        "a bind pass was made for a start that was bound already"
    );
    assert!(actions.published.is_empty());

    // Another start of the container is identified: that one is new.
    watch.pass(web(11, 200), &mut actions);
    assert_eq!(actions.binds, vec![("web".to_string(), 11)]);
    assert_eq!(
        actions.published.last().unwrap().bound_start("web"),
        Some((11, 200))
    );
}

#[test]
fn a_resumed_worker_needs_the_plan_the_supervisor_keeps() {
    let kept = plan_bound_at_boot().render();
    let step = |refused: anyhow::Error| SafeBootstrapDiagnostic::diagnose(&refused).step();

    assert_eq!(
        kept_storage_plan(Some(kept.as_bytes()), Resume::AfterReady).unwrap(),
        Some(plan_bound_at_boot())
    );
    // No earlier worker published anything, and none reached ready: there
    // is nothing bound to know about.
    assert_eq!(kept_storage_plan(None, Resume::BeforeReady).unwrap(), None);
    // A plan that cannot be read, or none where workloads may be running:
    // which starts are bound is not known, and is not guessed.
    for (plan, resume) in [
        (Some(&b"{}"[..]), Resume::AfterReady),
        (Some(&b"{}"[..]), Resume::BeforeReady),
        (None, Resume::AfterReady),
    ] {
        assert_eq!(
            step(kept_storage_plan(plan, resume).unwrap_err()),
            Some(InitFailedStep::BindMountFailed)
        );
    }
}

#[test]
fn readiness_does_not_come_back_on_a_look_that_misses_the_container() {
    let mut watch = RebindWatch::new(plan_bound_at_boot());
    let mut actions = Recorded {
        ino: 100,
        bind_fails: true,
        ..Recorded::default()
    };
    // A new start whose bind fails twice: reported, readiness withdrawn.
    watch.pass(web(11, 200), &mut actions);
    watch.pass(web(11, 200), &mut actions);
    assert_eq!((actions.reports, actions.withdrawals), (1, 1));

    // The container cannot be identified on the next looks. Nothing was
    // bound, so nothing is taken back.
    let wait = watch.pass(Vec::new(), &mut actions);
    watch.pass(Vec::new(), &mut actions);
    assert_eq!(actions.restorations, 0);
    assert!(
        wait > watch_poll(),
        "the watcher went back to its idle pace"
    );

    // It is identified again and its bind succeeds: now readiness returns.
    actions.bind_fails = false;
    watch.pass(web(11, 200), &mut actions);
    assert_eq!(actions.restorations, 1);
}

/// The pace of a watcher with nothing to retry.
fn watch_poll() -> Duration {
    let mut watch = RebindWatch::new(plan_bound_at_boot());
    watch.pass(web(10, 100), &mut Recorded::default())
}

#[test]
fn a_boot_does_not_end_with_a_storage_container_no_start_was_identified_for() {
    let mut cfg = unsigned_config();
    cfg.app_bind_mounts = vec![bind("/app/data")];
    // No start of `web` is seen, and no earlier worker bound one.
    let unbound = namespace_bind::plan_for_boot(&cfg, &waited(), &[], None, |_| {
        panic!("a bind pass without a start")
    })
    .unwrap_err();
    assert_eq!(
        enclava_init::safe_diagnostics::SafeBootstrapDiagnostic::diagnose(&unbound).step(),
        Some(InitFailedStep::BindSentinelFailed)
    );
    // With a start an earlier worker bound, the plan stands.
    let kept = plan_bound_at_boot();
    let (plan, passes) = boot_plan(Some(&kept), &[]);
    assert_eq!(plan.bound_start("web"), Some((10, 100)));
    assert!(passes.is_empty());
    // Without storage paths there is nothing to identify a start for.
    namespace_bind::plan_for_boot(&unsigned_config(), &waited(), &[], None, |_| {
        panic!("a bind pass without storage paths")
    })
    .unwrap();
}
