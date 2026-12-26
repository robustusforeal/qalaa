//! The deploy state machine, independent of how the runtime talks to the server.
//! Order: pull, start the new container, poll health, switch the proxy to it, then stop
//! the old one. If the new container never becomes healthy, or the proxy cannot be
//! switched, the old one is left running and the new one is removed after its logs are
//! captured.

use std::future::Future;
use std::time::Duration;

use tokio::time::Instant;

use crate::deploy::{ContainerSpec, HealthTarget};
use crate::runtime::{Health, Runtime};
use crate::scan::{self, Policy, Scanned, Status};

const MAX_LOG_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone)]
pub struct Timing {
    pub health_timeout: Duration,
    pub poll_interval: Duration,
    pub log_tail: u32,
    /// Wait between the proxy switch and stopping the old container, so the proxy has
    /// reloaded its routes (it polls every 2 seconds) and in-flight requests finish.
    pub settle: Duration,
}

impl Default for Timing {
    fn default() -> Self {
        Self {
            health_timeout: Duration::from_secs(60),
            poll_interval: Duration::from_secs(2),
            log_tail: 200,
            settle: Duration::from_secs(3),
        }
    }
}

#[derive(Debug, Clone)]
pub struct Plan {
    pub spec: ContainerSpec,
    pub health: HealthTarget,
    /// False when the app turned its health check off: the new container is switched to
    /// as soon as it has started.
    pub check_health: bool,
    /// The container serving traffic now, if any. Stopped only after the new one is healthy.
    pub old_container: Option<String>,
    /// The vulnerability scan to run after the pull, or `None` for an app that has none.
    pub scan: Option<ScanPlan>,
}

/// What the deploy needs to scan the pulled image.
#[derive(Debug, Clone)]
pub struct ScanPlan {
    pub policy: Policy,
    /// The pinned scanner image. `None` when the panel has none configured.
    pub scanner: Option<String>,
    /// An Owner chose to deploy even if the rule refuses.
    pub owner_override: bool,
}

/// Why a deploy failed. The code is stable and stored with the deployment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failure {
    /// The scan found something at or above the threshold of a blocking rule.
    ScanBlocked,
    /// A blocking rule needs a scan and the scan could not run.
    ScanUnavailable,
    Pull,
    Start,
    /// The new container stopped before it became healthy.
    Exited,
    HealthTimeout,
    /// The container is healthy but the proxy could not be pointed at it.
    ProxySwitch,
}

impl Failure {
    pub fn code(self) -> &'static str {
        match self {
            Failure::ScanBlocked => "scan_blocked",
            Failure::ScanUnavailable => "scan_unavailable",
            Failure::Pull => "pull_failed",
            Failure::Start => "start_failed",
            Failure::Exited => "container_exited",
            Failure::HealthTimeout => "health_timeout",
            Failure::ProxySwitch => "proxy_switch_failed",
        }
    }
}

/// Why the proxy was not moved. Both carry an operator-facing reason without secrets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SwitchError {
    /// The proxy still serves the old container: the new one can be removed.
    NotSwitched(String),
    /// The old routes could not be confirmed, so the server may point at the new
    /// container: it must stay.
    Unsure(String),
}

/// Points the proxy at a container that already passed its health check.
pub trait Switch: Send + Sync {
    fn switch_to(&self, container: &str) -> impl Future<Output = Result<(), SwitchError>> + Send;

    /// Waits for work inside the old container before it is stopped.
    fn before_stop(&self) -> impl Future<Output = ()> + Send {
        async {}
    }
}

/// For apps that no proxy fronts.
pub struct NoSwitch;

impl Switch for NoSwitch {
    async fn switch_to(&self, _container: &str) -> Result<(), SwitchError> {
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct Outcome {
    pub result: Result<(), Failure>,
    /// Operator-facing detail for a failure, or a note when the old container could not
    /// be stopped after a successful switch. Never contains env values.
    pub detail: Option<String>,
    /// Container output saved when the new container failed.
    pub logs: Option<String>,
    /// What the scan found, when the app has a scan rule and the image was pulled.
    pub scan: Option<Scanned>,
}

/// Replaces every env value of three or more characters. Shorter values are left alone
/// because blanking "1" would destroy the log, and they carry no secret worth a guess.
pub fn redact(text: &str, env: &[(String, String)]) -> String {
    let mut out = text.to_owned();
    for (_, v) in env {
        if v.chars().count() >= 3 {
            out = out.replace(v.as_str(), "[redacted]");
        }
    }
    if out.len() > MAX_LOG_BYTES {
        let mut cut = out.len() - MAX_LOG_BYTES;
        while !out.is_char_boundary(cut) {
            cut += 1;
        }
        out = out.split_off(cut);
    }
    out
}

fn failed(f: Failure, detail: impl Into<String>, logs: Option<String>) -> Outcome {
    Outcome {
        result: Err(f),
        detail: Some(detail.into()),
        logs,
        scan: None,
    }
}

async fn scan_step<R: Runtime>(rt: &R, image: &str, sp: &ScanPlan) -> Scanned {
    let found = match &sp.scanner {
        None => Err("no scanner image is configured".to_owned()),
        Some(scanner) => rt
            .scan(image, scanner)
            .await
            .map(|out| scan::parse_report(&out))
            .map_err(|e| e.to_string()),
    };
    scan::judge(&sp.policy, found, sp.owner_override)
}

/// Captures logs, removes the new container and reports the failure. The old container
/// is never touched here.
async fn abandon<R: Runtime>(
    rt: &R,
    plan: &Plan,
    timing: &Timing,
    f: Failure,
    detail: String,
) -> Outcome {
    let mut detail = detail;
    let logs = match rt.logs(&plan.spec.name, timing.log_tail).await {
        Ok(l) => Some(redact(&l, &plan.spec.env)),
        Err(e) => {
            detail.push_str(&format!("; logs unavailable: {e}"));
            None
        }
    };
    if let Err(e) = rt.remove(&plan.spec.name).await {
        detail.push_str(&format!("; new container not removed: {e}"));
    }
    failed(f, detail, logs)
}

pub async fn run<R: Runtime>(rt: &R, plan: &Plan, timing: &Timing) -> Outcome {
    run_with_switch(rt, plan, timing, &NoSwitch).await
}

pub async fn run_with_switch<R: Runtime, S: Switch>(
    rt: &R,
    plan: &Plan,
    timing: &Timing,
    switch: &S,
) -> Outcome {
    if let Err(e) = rt.pull(&plan.spec.image).await {
        return failed(Failure::Pull, e.to_string(), None);
    }
    let scanned = match &plan.scan {
        Some(sp) => Some(scan_step(rt, &plan.spec.image, sp).await),
        None => None,
    };
    if let Some(s) = &scanned
        && s.refuse
    {
        let f = if s.status == Status::Unavailable {
            Failure::ScanUnavailable
        } else {
            Failure::ScanBlocked
        };
        let mut out = failed(f, s.summary(), None);
        out.scan = scanned;
        return out;
    }
    let mut out = deploy_pulled(rt, plan, timing, switch).await;
    out.scan = scanned;
    out
}

/// Everything after the pull and the scan: start, health, switch, stop the old one.
async fn deploy_pulled<R: Runtime, S: Switch>(
    rt: &R,
    plan: &Plan,
    timing: &Timing,
    switch: &S,
) -> Outcome {
    if let Err(e) = rt.start(&plan.spec).await {
        // A half-created container may exist: clear it so the name is free.
        let _ = rt.remove(&plan.spec.name).await;
        return failed(Failure::Start, e.to_string(), None);
    }

    let deadline = Instant::now() + timing.health_timeout;
    loop {
        if !plan.check_health {
            break;
        }
        let last = match rt.health(&plan.spec.name, &plan.health).await {
            Ok(Health::Healthy) => break,
            Ok(Health::Gone) => {
                return abandon(rt, plan, timing, Failure::Exited, "container exited".into()).await;
            }
            Ok(Health::NotReady(why)) => why,
            // A flaky connection is not proof the app is down: keep polling until the deadline.
            Err(e) => e.to_string(),
        };
        if Instant::now() >= deadline {
            let msg = format!("not healthy within {:?}: {last}", timing.health_timeout);
            return abandon(rt, plan, timing, Failure::HealthTimeout, msg).await;
        }
        tokio::time::sleep(timing.poll_interval).await;
    }

    // Traffic moves only now, after the health check, and the old container is stopped
    // only after the proxy confirmed the move.
    match switch.switch_to(&plan.spec.name).await {
        Ok(()) => {}
        Err(SwitchError::NotSwitched(why)) => {
            let msg = format!("proxy not switched: {why}");
            return abandon(rt, plan, timing, Failure::ProxySwitch, msg).await;
        }
        Err(SwitchError::Unsure(why)) => {
            let msg = format!(
                "proxy not switched: {why}; the previous routes could not be confirmed, so \
                 container {} was left running",
                plan.spec.name
            );
            return failed(Failure::ProxySwitch, msg, None);
        }
    }

    let mut note = None;
    if let Some(old) = &plan.old_container {
        tokio::time::sleep(timing.settle).await;
        switch.before_stop().await;
        let stopped = match rt.stop(old).await {
            Ok(()) => rt.remove(old).await,
            Err(e) => Err(e),
        };
        if let Err(e) = stopped {
            note = Some(format!("old container not stopped: {e}"));
        }
    }
    Outcome {
        result: Ok(()),
        detail: note,
        logs: None,
        scan: None,
    }
}

/// Why a restart failed. The code is stable and shown with the result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RestartFailure {
    /// `docker restart` itself was refused or failed.
    Command(String),
    /// The container was not running after the restart.
    Exited,
    HealthTimeout(String),
}

impl RestartFailure {
    pub fn code(&self) -> &'static str {
        match self {
            RestartFailure::Command(_) => "restart_failed",
            RestartFailure::Exited => "container_exited",
            RestartFailure::HealthTimeout(_) => "health_timeout",
        }
    }

    /// Operator-facing reason, never holding env values.
    pub fn detail(&self) -> String {
        match self {
            RestartFailure::Command(m) | RestartFailure::HealthTimeout(m) => m.clone(),
            RestartFailure::Exited => "container exited".to_owned(),
        }
    }
}

/// Restarts the app's current container in place, then waits for the same health check a
/// deploy uses. Nothing is pulled, started fresh, switched or removed.
pub async fn restart<R: Runtime>(
    rt: &R,
    container: &str,
    health: &HealthTarget,
    check_health: bool,
    timing: &Timing,
) -> Result<(), RestartFailure> {
    rt.restart(container)
        .await
        .map_err(|e| RestartFailure::Command(e.to_string()))?;
    if !check_health {
        return Ok(());
    }
    let deadline = Instant::now() + timing.health_timeout;
    loop {
        let last = match rt.health(container, health).await {
            Ok(Health::Healthy) => return Ok(()),
            Ok(Health::Gone) => return Err(RestartFailure::Exited),
            Ok(Health::NotReady(why)) => why,
            Err(e) => e.to_string(),
        };
        if Instant::now() >= deadline {
            return Err(RestartFailure::HealthTimeout(format!(
                "not healthy within {:?}: {last}",
                timing.health_timeout
            )));
        }
        tokio::time::sleep(timing.poll_interval).await;
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;
    use crate::deploy::Expect;
    use crate::runtime::RuntimeError;
    use crate::scan::{Mode, Severity};

    /// Records every call and answers health from a script.
    struct Fake {
        calls: Mutex<Vec<String>>,
        health: Mutex<Vec<Health>>,
        fail_pull: bool,
        fail_start: bool,
        fail_stop: bool,
        fail_switch: bool,
        unsure_switch: bool,
        fail_restart: bool,
        /// What the scanner prints, or `None` for a scan that cannot run.
        scan_out: Option<String>,
    }

    impl Fake {
        fn new(health: Vec<Health>) -> Self {
            Self {
                scan_out: Some(String::new()),
                calls: Mutex::new(Vec::new()),
                health: Mutex::new(health),
                fail_pull: false,
                fail_start: false,
                fail_stop: false,
                fail_switch: false,
                unsure_switch: false,
                fail_restart: false,
            }
        }
        fn log(&self, s: String) {
            self.calls.lock().unwrap().push(s);
        }
        fn calls(&self) -> Vec<String> {
            self.calls.lock().unwrap().clone()
        }
        fn did(&self, s: &str) -> bool {
            self.calls().iter().any(|c| c == s)
        }
    }

    impl Runtime for Fake {
        async fn engine_version(&self) -> Result<String, RuntimeError> {
            Ok("test".into())
        }
        async fn pull(&self, image: &str) -> Result<(), RuntimeError> {
            self.log(format!("pull {image}"));
            if self.fail_pull {
                return Err(RuntimeError::Command("pull denied".into()));
            }
            Ok(())
        }
        async fn start(&self, spec: &ContainerSpec) -> Result<(), RuntimeError> {
            self.log(format!("start {}", spec.name));
            if self.fail_start {
                return Err(RuntimeError::Command("no space".into()));
            }
            Ok(())
        }
        async fn health(&self, c: &str, _: &HealthTarget) -> Result<Health, RuntimeError> {
            self.log(format!("health {c}"));
            let mut h = self.health.lock().unwrap();
            Ok(if h.len() > 1 {
                h.remove(0)
            } else {
                h[0].clone()
            })
        }
        async fn logs(&self, c: &str, _: u32) -> Result<String, RuntimeError> {
            self.log(format!("logs {c}"));
            Ok("boot ok\nDB_PASSWORD=hunter2hunter2 rejected".into())
        }
        async fn stop(&self, c: &str) -> Result<(), RuntimeError> {
            self.log(format!("stop {c}"));
            if self.fail_stop {
                return Err(RuntimeError::Command("busy".into()));
            }
            Ok(())
        }
        async fn scan(&self, image: &str, scanner: &str) -> Result<String, RuntimeError> {
            self.log(format!("scan {image} with {scanner}"));
            self.scan_out
                .clone()
                .ok_or_else(|| RuntimeError::Command("scanner failed".into()))
        }
        async fn restart(&self, c: &str) -> Result<(), RuntimeError> {
            self.log(format!("restart {c}"));
            if self.fail_restart {
                return Err(RuntimeError::Command("no such container".into()));
            }
            Ok(())
        }
        async fn remove(&self, c: &str) -> Result<(), RuntimeError> {
            self.log(format!("remove {c}"));
            Ok(())
        }
        async fn write_file(&self, _: &str, _: &[u8]) -> Result<(), RuntimeError> {
            Ok(())
        }
        async fn read_file(&self, _: &str) -> Result<Option<String>, RuntimeError> {
            Ok(None)
        }
    }

    /// Logs into the same list as the runtime, so the order of both can be checked.
    impl Switch for Fake {
        async fn switch_to(&self, c: &str) -> Result<(), SwitchError> {
            self.log(format!("switch {c}"));
            if self.unsure_switch {
                return Err(SwitchError::Unsure("timed out".into()));
            }
            if self.fail_switch {
                return Err(SwitchError::NotSwitched("write refused".into()));
            }
            Ok(())
        }

        async fn before_stop(&self) {
            self.log("before_stop".to_owned());
        }
    }

    #[tokio::test]
    async fn the_old_container_is_stopped_only_after_the_switch_lets_it() {
        let rt = Fake::new(vec![Health::Healthy]);
        let out = run_with_switch(&rt, &plan(), &fast(), &rt).await;
        assert!(out.result.is_ok());
        let log = rt.calls();
        let at = |what: &str| log.iter().position(|c| c == what).unwrap();
        assert!(at("switch new") < at("before_stop") && at("before_stop") < at("stop old"));
    }

    fn plan() -> Plan {
        Plan {
            spec: ContainerSpec {
                name: "new".into(),
                image: "r@sha256:x".into(),
                env: vec![("DB_PASSWORD".into(), "hunter2hunter2".into())],
                memory: String::new(),
                cpus: String::new(),
                mounts: Vec::new(),
            },
            health: HealthTarget {
                port: 80,
                path: "/".into(),
                expect: Expect::Ok2xx3xx,
            },
            check_health: true,
            old_container: Some("old".into()),
            scan: None,
        }
    }

    fn scanning(mode: Mode, owner_override: bool) -> Option<ScanPlan> {
        Some(ScanPlan {
            policy: Policy {
                mode,
                threshold: Severity::High,
            },
            scanner: Some("s@sha256:y".into()),
            owner_override,
        })
    }

    const CRITICAL: &str = "CVE-2024-1\tCRITICAL\topenssl\t3.0.1\t3.0.2\n";

    #[tokio::test]
    async fn a_blocking_rule_stops_the_deploy_after_the_pull_and_before_any_start() {
        let mut rt = Fake::new(vec![Health::Healthy]);
        rt.scan_out = Some(CRITICAL.into());
        let mut p = plan();
        p.scan = scanning(Mode::Block, false);
        let out = run_with_switch(&rt, &p, &fast(), &rt).await;
        assert_eq!(out.result, Err(Failure::ScanBlocked));
        assert_eq!(
            rt.calls(),
            ["pull r@sha256:x", "scan r@sha256:x with s@sha256:y"]
        );
        let Some(s) = out.scan else {
            panic!("the result must carry the scan");
        };
        assert_eq!(s.status, Status::Blocked);
        assert_eq!(s.report.count(Severity::Critical), 1);
    }

    #[tokio::test]
    async fn a_warning_rule_records_the_findings_and_deploys() {
        let mut rt = Fake::new(vec![Health::Healthy]);
        rt.scan_out = Some(CRITICAL.into());
        let mut p = plan();
        p.scan = scanning(Mode::Warn, false);
        let out = run_with_switch(&rt, &p, &fast(), &rt).await;
        assert!(out.result.is_ok());
        assert!(rt.did("start new") && rt.did("stop old"));
        let Some(s) = out.scan else {
            panic!("the result must carry the scan");
        };
        assert_eq!((s.status, s.overridden), (Status::Findings, false));
    }

    #[tokio::test]
    async fn an_owner_override_deploys_through_a_block_and_is_recorded() {
        let mut rt = Fake::new(vec![Health::Healthy]);
        rt.scan_out = Some(CRITICAL.into());
        let mut p = plan();
        p.scan = scanning(Mode::Block, true);
        let out = run_with_switch(&rt, &p, &fast(), &rt).await;
        assert!(out.result.is_ok());
        let Some(s) = out.scan else {
            panic!("the result must carry the scan");
        };
        assert!(s.overridden && !s.refuse);
    }

    #[tokio::test]
    async fn a_blocking_rule_fails_closed_when_the_scan_cannot_run_or_has_no_scanner() {
        let mut rt = Fake::new(vec![Health::Healthy]);
        rt.scan_out = None;
        let mut p = plan();
        p.scan = scanning(Mode::Block, false);
        let out = run_with_switch(&rt, &p, &fast(), &rt).await;
        assert_eq!(out.result, Err(Failure::ScanUnavailable));
        assert!(!rt.did("start new"));

        let rt = Fake::new(vec![Health::Healthy]);
        let mut p = plan();
        p.scan = scanning(Mode::Block, false);
        if let Some(sp) = p.scan.as_mut() {
            sp.scanner = None;
        }
        let out = run_with_switch(&rt, &p, &fast(), &rt).await;
        assert_eq!(out.result, Err(Failure::ScanUnavailable));
        assert!(!rt.calls().iter().any(|c| c.starts_with("scan")));
    }

    #[tokio::test]
    async fn a_warning_rule_deploys_when_the_scan_cannot_run() {
        let mut rt = Fake::new(vec![Health::Healthy]);
        rt.scan_out = None;
        let mut p = plan();
        p.scan = scanning(Mode::Warn, false);
        let out = run_with_switch(&rt, &p, &fast(), &rt).await;
        assert!(out.result.is_ok());
        assert_eq!(out.scan.map(|s| s.status), Some(Status::Unavailable));
    }

    #[tokio::test]
    async fn an_app_without_a_rule_is_not_scanned() {
        let rt = Fake::new(vec![Health::Healthy]);
        let out = run_with_switch(&rt, &plan(), &fast(), &rt).await;
        assert!(out.scan.is_none());
        assert!(!rt.calls().iter().any(|c| c.starts_with("scan")));
    }

    fn fast() -> Timing {
        Timing {
            health_timeout: Duration::from_millis(40),
            poll_interval: Duration::from_millis(2),
            log_tail: 50,
            settle: Duration::ZERO,
        }
    }

    #[tokio::test]
    async fn healthy_deploy_stops_the_old_container_last() {
        let rt = Fake::new(vec![Health::NotReady("starting".into()), Health::Healthy]);
        let out = run(&rt, &plan(), &fast()).await;
        assert!(out.result.is_ok() && out.detail.is_none());
        let calls = rt.calls();
        assert_eq!(calls[0], "pull r@sha256:x");
        assert_eq!(calls[1], "start new");
        assert_eq!(&calls[calls.len() - 2..], ["stop old", "remove old"]);
        assert!(!rt.did("remove new"), "the new container must survive");
        let first_health = calls.iter().position(|c| c.starts_with("health")).unwrap();
        let stop = calls.iter().position(|c| c == "stop old").unwrap();
        assert!(first_health < stop, "old stops only after a health check");
    }

    #[tokio::test]
    async fn never_healthy_times_out_and_keeps_the_old_container() {
        let rt = Fake::new(vec![Health::NotReady("connection refused".into())]);
        let out = run(&rt, &plan(), &fast()).await;
        assert_eq!(out.result, Err(Failure::HealthTimeout));
        assert!(out.detail.unwrap().contains("connection refused"));
        assert!(!rt.did("stop old") && !rt.did("remove old"));
        assert!(rt.did("remove new"));
        let calls = rt.calls();
        let logs = calls.iter().position(|c| c == "logs new").unwrap();
        let rm = calls.iter().position(|c| c == "remove new").unwrap();
        assert!(logs < rm, "logs are saved before the container is removed");
    }

    #[tokio::test]
    async fn exited_container_fails_fast_and_keeps_the_old_one() {
        let rt = Fake::new(vec![Health::Gone]);
        let out = run(&rt, &plan(), &fast()).await;
        assert_eq!(out.result, Err(Failure::Exited));
        assert_eq!(
            rt.calls()
                .iter()
                .filter(|c| c.starts_with("health"))
                .count(),
            1
        );
        assert!(!rt.did("stop old"));
        assert!(rt.did("remove new"));
    }

    #[tokio::test]
    async fn saved_logs_never_hold_env_values() {
        let rt = Fake::new(vec![Health::Gone]);
        let out = run(&rt, &plan(), &fast()).await;
        let logs = out.logs.unwrap();
        assert!(logs.contains("boot ok") && logs.contains("[redacted]"));
        assert!(!logs.contains("hunter2"));
    }

    #[tokio::test]
    async fn pull_failure_starts_nothing() {
        let mut rt = Fake::new(vec![Health::Healthy]);
        rt.fail_pull = true;
        let out = run(&rt, &plan(), &fast()).await;
        assert_eq!(out.result, Err(Failure::Pull));
        assert_eq!(rt.calls(), ["pull r@sha256:x"]);
    }

    #[tokio::test]
    async fn start_failure_clears_the_name_and_keeps_the_old_one() {
        let mut rt = Fake::new(vec![Health::Healthy]);
        rt.fail_start = true;
        let out = run(&rt, &plan(), &fast()).await;
        assert_eq!(out.result, Err(Failure::Start));
        assert!(rt.did("remove new") && !rt.did("stop old"));
    }

    #[tokio::test]
    async fn old_container_that_will_not_stop_is_reported_not_hidden() {
        let mut rt = Fake::new(vec![Health::Healthy]);
        rt.fail_stop = true;
        let out = run(&rt, &plan(), &fast()).await;
        assert!(out.result.is_ok());
        assert!(out.detail.unwrap().contains("old container not stopped"));
    }

    fn pos(calls: &[String], what: &str) -> usize {
        calls.iter().position(|c| c == what).unwrap()
    }

    #[tokio::test]
    async fn proxy_switches_only_after_health_and_before_the_old_stops() {
        let rt = Fake::new(vec![Health::NotReady("starting".into()), Health::Healthy]);
        let out = run_with_switch(&rt, &plan(), &fast(), &rt).await;
        assert!(out.result.is_ok());
        let calls = rt.calls();
        let last_health = calls.iter().rposition(|c| c == "health new").unwrap();
        assert!(pos(&calls, "start new") < pos(&calls, "health new"));
        assert!(
            last_health < pos(&calls, "switch new"),
            "switch after health"
        );
        assert!(
            pos(&calls, "switch new") < pos(&calls, "stop old"),
            "stop after switch"
        );
        assert_eq!(calls.iter().filter(|c| c.starts_with("switch")).count(), 1);
    }

    #[tokio::test]
    async fn unhealthy_container_never_reaches_the_proxy() {
        for health in [Health::Gone, Health::NotReady("refused".into())] {
            let rt = Fake::new(vec![health]);
            let out = run_with_switch(&rt, &plan(), &fast(), &rt).await;
            assert!(out.result.is_err());
            assert!(!rt.calls().iter().any(|c| c.starts_with("switch")));
            assert!(!rt.did("stop old"));
        }
    }

    #[tokio::test]
    async fn failed_switch_keeps_the_old_container_and_removes_the_new_one() {
        let mut rt = Fake::new(vec![Health::Healthy]);
        rt.fail_switch = true;
        let out = run_with_switch(&rt, &plan(), &fast(), &rt).await;
        assert_eq!(out.result, Err(Failure::ProxySwitch));
        assert!(out.detail.unwrap().contains("write refused"));
        assert!(!rt.did("stop old") && !rt.did("remove old"));
        assert!(rt.did("remove new"));
        let calls = rt.calls();
        assert!(pos(&calls, "logs new") < pos(&calls, "remove new"));
    }

    #[tokio::test]
    async fn an_unconfirmed_switch_keeps_both_containers() {
        let mut rt = Fake::new(vec![Health::Healthy]);
        rt.unsure_switch = true;
        let out = run_with_switch(&rt, &plan(), &fast(), &rt).await;
        assert_eq!(out.result, Err(Failure::ProxySwitch));
        assert!(
            out.detail
                .unwrap()
                .contains("container new was left running")
        );
        assert!(!rt.did("remove new") && !rt.did("stop old") && !rt.did("remove old"));
    }

    /// A rollback is this same flow with an older digest in the plan: pull it, start it,
    /// check health, switch the proxy, stop the one it replaces. No other step exists.
    #[tokio::test]
    async fn a_rollback_runs_the_deploy_flow_with_the_saved_digest() {
        let rt = Fake::new(vec![Health::NotReady("starting".into()), Health::Healthy]);
        let mut p = plan();
        p.spec.image = "r@sha256:saved-earlier".into();
        let out = run_with_switch(&rt, &p, &fast(), &rt).await;
        assert!(out.result.is_ok());
        let calls = rt.calls();
        assert_eq!(&calls[..2], ["pull r@sha256:saved-earlier", "start new"]);
        assert_eq!(
            &calls[calls.len() - 4..],
            ["switch new", "before_stop", "stop old", "remove old"]
        );
        assert!(calls.iter().all(|c| {
            [
                "pull",
                "start",
                "health",
                "switch",
                "before_stop",
                "stop",
                "remove",
            ]
            .iter()
            .any(|step| c.starts_with(step))
        }));
    }

    #[tokio::test]
    async fn disabled_check_switches_without_probing() {
        let rt = Fake::new(vec![Health::Gone]);
        let mut p = plan();
        p.check_health = false;
        let out = run_with_switch(&rt, &p, &fast(), &rt).await;
        assert!(out.result.is_ok());
        let calls = rt.calls();
        assert!(!calls.iter().any(|c| c.starts_with("health")));
        assert_eq!(
            &calls[1..],
            [
                "start new",
                "switch new",
                "before_stop",
                "stop old",
                "remove old"
            ]
        );
    }

    #[tokio::test]
    async fn old_container_waits_for_the_proxy_to_reload() {
        let rt = Fake::new(vec![Health::Healthy]);
        let timing = Timing {
            settle: Duration::from_millis(60),
            ..fast()
        };
        let began = Instant::now();
        let out = run_with_switch(&rt, &plan(), &timing, &rt).await;
        assert!(out.result.is_ok());
        assert!(began.elapsed() >= Duration::from_millis(60));
        // A first deploy has nothing to stop, so it does not wait.
        let mut first = plan();
        first.old_container = None;
        let began = Instant::now();
        assert!(run(&rt, &first, &timing).await.result.is_ok());
        assert!(began.elapsed() < Duration::from_millis(60));
    }

    #[tokio::test]
    async fn first_deploy_has_no_old_container() {
        let rt = Fake::new(vec![Health::Healthy]);
        let mut p = plan();
        p.old_container = None;
        assert!(run(&rt, &p, &fast()).await.result.is_ok());
        assert!(!rt.calls().iter().any(|c| c.starts_with("stop")));
    }

    fn target() -> HealthTarget {
        plan().health
    }

    #[tokio::test]
    async fn restart_restarts_in_place_and_waits_for_health() {
        let rt = Fake::new(vec![Health::NotReady("starting".into()), Health::Healthy]);
        let out = restart(&rt, "cur", &target(), true, &fast()).await;
        assert_eq!(out, Ok(()));
        let calls = rt.calls();
        assert_eq!(calls[0], "restart cur");
        assert!(calls[1..].iter().all(|c| c == "health cur"));
        assert!(calls.len() >= 3, "waited for the second probe");
    }

    #[tokio::test]
    async fn restart_without_a_health_check_probes_nothing() {
        let rt = Fake::new(vec![Health::Gone]);
        assert_eq!(restart(&rt, "cur", &target(), false, &fast()).await, Ok(()));
        assert_eq!(rt.calls(), ["restart cur"]);
    }

    #[tokio::test]
    async fn restart_reports_a_refused_command_an_exit_and_a_timeout() {
        let mut rt = Fake::new(vec![Health::Healthy]);
        rt.fail_restart = true;
        let out = restart(&rt, "cur", &target(), true, &fast()).await;
        assert_eq!(out.as_ref().unwrap_err().code(), "restart_failed");
        assert_eq!(rt.calls(), ["restart cur"], "no probe after a refusal");

        let rt = Fake::new(vec![Health::Gone]);
        let out = restart(&rt, "cur", &target(), true, &fast()).await;
        assert_eq!(out, Err(RestartFailure::Exited));

        let rt = Fake::new(vec![Health::NotReady("refused".into())]);
        let out = restart(&rt, "cur", &target(), true, &fast()).await;
        let err = out.unwrap_err();
        assert_eq!(err.code(), "health_timeout");
        assert!(err.detail().contains("refused"));
    }

    #[test]
    fn every_stored_code_and_status_is_translated() {
        use crate::i18n::{AR_JSON, EN_JSON, parse};
        let failures = [
            Failure::ScanBlocked,
            Failure::ScanUnavailable,
            Failure::Pull,
            Failure::Start,
            Failure::Exited,
            Failure::HealthTimeout,
            Failure::ProxySwitch,
        ];
        let codes = failures.iter().map(|f| f.code()).chain([
            "interrupted",
            "env_unreadable",
            "invalid_config",
        ]);
        let statuses = ["pending", "running", "succeeded", "failed"];
        let keys = codes
            .map(|c| format!("deploy.code.{c}"))
            .chain(statuses.map(|s| format!("deploy.status.{s}")));
        let (ar, en) = (parse(AR_JSON).unwrap(), parse(EN_JSON).unwrap());
        for k in keys {
            assert!(ar.contains_key(&k) && en.contains_key(&k), "{k}");
        }
    }

    #[test]
    fn redact_skips_tiny_values_and_caps_size() {
        let env = vec![("A".into(), "1".into()), ("B".into(), "secret".into())];
        assert_eq!(redact("a=1 secret", &env), "a=1 [redacted]");
        let big = "x".repeat(MAX_LOG_BYTES + 100);
        assert_eq!(redact(&big, &[]).len(), MAX_LOG_BYTES);
    }
}
