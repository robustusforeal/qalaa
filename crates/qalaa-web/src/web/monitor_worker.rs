//! The monitor. Once a minute it asks every managed server for its numbers in one SSH
//! command, stores them, checks the alert rules and tells about every change. Qalaa runs
//! as one instance, so the loop lives in-process like the backup scheduler. Where a
//! rule stands is kept in Postgres, so a restart neither repeats an alert nor forgets how
//! long a breach has lasted.

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use qalaa_core::apps::{self, AppRecord};
use qalaa_core::audit::Outcome;
use qalaa_core::deploy::{Expect, HealthTarget};
use qalaa_core::health_store;
use qalaa_core::history;
use qalaa_core::monitor::mutes;
use qalaa_core::monitor::outbox;
use qalaa_core::monitor::rules::{Decision, Obs, Rule, State, step};
use qalaa_core::monitor::store as mstore;
use qalaa_core::monitor::usage::app_samples;
use qalaa_core::monitor::{
    Entity, HealthProbe, Sample, cutoffs, parse::parse_snapshot, restart_delta,
};
use qalaa_core::status_store;
use qalaa_core::store::{self, ServerRecord};
use qalaa_core::terminal;
use qalaa_ssh::METRICS_LIMIT_MAX;
use tokio::sync::OwnedMutexGuard;
use uuid::Uuid;

use super::actions;
use super::common::audit;
use super::monitor_notify::{Notice, announce, queue_notice};
use super::servers::docker_of;
use super::state::AppState;

const TICK: Duration = Duration::from_secs(60);
/// One server may take this long: its metrics command, plus a margin so the command's own
/// limit ends first.
const SERVER_LIMIT: Duration = METRICS_LIMIT_MAX.saturating_add(Duration::from_secs(10));
const PRUNE_EVERY_SECS: i64 = 3600;
const RESTART_WINDOW_SECS: i64 = 600;

fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(0))
}

/// Starts the loop. Call once, after migrations.
pub fn start(st: AppState) {
    // Counted from the start, so a monitor that never finishes a reading shows too.
    st.monitor_seen.store(now_secs(), Ordering::Relaxed);
    tokio::spawn(worker(st));
}

async fn worker(st: AppState) {
    let mut tick = tokio::time::interval(TICK);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut last_prune = 0;
    let busy = InFlight::default();
    loop {
        tick.tick().await;
        let (state, held) = (st.clone(), busy.clone());
        // In its own task, so a panic ends this round and not the loop.
        if let Err(e) = tokio::spawn(async move { round(&state, &held).await }).await {
            tracing::error!("monitoring: a round failed: {e}");
        }
        let now = now_secs();
        if now - last_prune >= PRUNE_EVERY_SECS {
            last_prune = now;
            if let Err(e) = status_store::prune(&st.pool).await {
                tracing::error!("status page retention failed: {e}");
            }
            match mstore::rollup_and_prune(&st.pool, cutoffs(now), now).await {
                Ok(p) => tracing::info!(
                    "metrics retention: {} rows rolled up, {} raw and {} hourly rows removed",
                    p.rolled_rows,
                    p.raw_deleted,
                    p.hourly_deleted
                ),
                Err(e) => tracing::error!("metrics retention failed: {e}"),
            }
            if let Err(e) = mutes::prune(&st.pool).await {
                tracing::error!("expired mutes not removed: {e}");
            }
            if let Err(e) = outbox::prune(&st.pool).await {
                tracing::error!("alert queue retention failed: {e}");
            }
            expire_recordings(&st).await;
            prune_history(&st).await;
        }
    }
}

/// Removes the deploy, build and cleanup history past `QALAA_HISTORY_RETENTION_DAYS`.
async fn prune_history(st: &AppState) {
    let Some(days) = st.cfg.history_retention_days else {
        return;
    };
    match history::prune(&st.pool, days).await {
        Ok(p) if p == history::Pruned::default() => {}
        Ok(p) => tracing::info!(
            "history retention ({days} days): {} deployments, {} builds and {} cleanup runs removed, {} logs cleared",
            p.deployments,
            p.builds,
            p.cleanup_runs,
            p.logs
        ),
        Err(e) => tracing::error!("history retention failed: {e}"),
    }
}

/// Deletes the terminal recordings past `QALAA_RECORDING_RETENTION_DAYS`, if it is set. The
/// session rows stay. Each run that deletes something or fails leaves an audit row.
async fn expire_recordings(st: &AppState) {
    let Some(days) = st.cfg.recording_retention_days else {
        return;
    };
    let (outcome, detail) = match terminal::expire_recordings(&st.pool, days).await {
        Ok(0) => return,
        Ok(n) => {
            tracing::info!(
                "terminal recording retention: {n} recording(s) older than {days} days deleted"
            );
            (
                Outcome::Success,
                serde_json::json!({ "deleted": n, "days": days }),
            )
        }
        Err(e) => {
            tracing::error!("terminal recording retention failed: {e}");
            (Outcome::Failure, serde_json::json!({ "days": days }))
        }
    };
    audit(
        st,
        None,
        actions::TERMINAL_RECORDINGS_EXPIRE,
        "terminal-sessions",
        outcome,
        detail,
    )
    .await;
}

fn probes_for(
    apps: &[AppRecord],
    server: Uuid,
    expectations: &HashMap<Uuid, Option<Expect>>,
) -> Vec<HealthProbe> {
    apps.iter()
        .filter(|a| a.server_id == server)
        .filter_map(|a| {
            // An app added since the settings were read is probed the next round.
            let expect = *expectations.get(&a.id)?;
            Some(HealthProbe {
                app: a.id,
                container: a.current_container.clone()?,
                http: expect.map(|expect| HealthTarget {
                    port: a.internal_port,
                    path: a.health_path.clone(),
                    expect,
                }),
            })
        })
        .collect()
}

/// One server, one round. A server that cannot be read is a `server_up` of 0, nothing else.
async fn collect(server: ServerRecord, probes: Vec<HealthProbe>, now: i64) -> Vec<Sample> {
    let docker = docker_of(&server);
    match tokio::time::timeout(SERVER_LIMIT, docker.collect_metrics(&probes)).await {
        Ok(Ok(out)) => {
            let mut v = parse_snapshot(&out, now);
            v.push(mstore::server_up(true));
            v
        }
        Ok(Err(e)) => {
            tracing::warn!("monitoring: server {} was not read: {e}", server.name);
            vec![mstore::server_up(false)]
        }
        Err(_) => {
            tracing::warn!("monitoring: server {} timed out", server.name);
            vec![mstore::server_up(false)]
        }
    }
}

/// Drops the health probe of an app whose container was replaced since it was probed: it
/// says nothing about the version that runs now, and the automatic rollback of that version
/// must not count it.
fn drop_replaced_probes(
    mut samples: Vec<Sample>,
    probed: &[AppRecord],
    current: &[AppRecord],
) -> Vec<Sample> {
    let container = |apps: &[AppRecord], id: Uuid| {
        apps.iter()
            .find(|a| a.id == id)
            .and_then(|a| a.current_container.clone())
    };
    samples.retain(|s| match (&s.entity, s.metric) {
        (Entity::App(id), "app_health_ok") => container(probed, *id) == container(current, *id),
        _ => true,
    });
    samples
}

/// The published apps of a server that could not be read this round nor the round before:
/// one lost round is not an outage.
async fn lost_apps(
    st: &AppState,
    server: Uuid,
    samples: &[Sample],
    apps: &[AppRecord],
) -> Result<Vec<Uuid>, sqlx::Error> {
    if !samples
        .iter()
        .any(|s| s.metric == "server_up" && s.value < 1.0)
    {
        return Ok(Vec::new());
    }
    let key = Entity::Server.target(server);
    let before = mstore::series(&st.pool, std::slice::from_ref(&key), &["server_up"], 600).await?;
    if before
        .get(&(key, "server_up".to_owned()))
        .and_then(|v| v.last())
        .is_none_or(|v| *v >= 1.0)
    {
        return Ok(Vec::new());
    }
    Ok(status_store::list_selected(&st.pool)
        .await?
        .into_iter()
        .map(|(id, _)| id)
        .filter(|id| {
            apps.iter()
                .any(|a| a.id == *id && a.server_id == server && a.current_container.is_some())
        })
        .collect())
}

/// Counts each app health probe into the daily rows behind the public status page.
async fn count_for_status_page(st: &AppState, samples: &[Sample]) {
    for s in samples {
        if let (Entity::App(id), "app_health_ok") = (&s.entity, s.metric)
            && let Err(e) = status_store::record(&st.pool, *id, s.value >= 1.0).await
        {
            tracing::error!("monitoring: status page count of app {id} failed: {e}");
        }
    }
}

/// Files each app's container numbers under the app, so its history survives deployments.
async fn store_app_usage(st: &AppState, server: Uuid, samples: &[Sample], apps: &[AppRecord]) {
    let running: Vec<(Uuid, &str)> = apps
        .iter()
        .filter(|a| a.server_id == server)
        .filter_map(|a| Some((a.id, a.current_container.as_deref()?)))
        .collect();
    let usage = app_samples(samples, &running);
    if let Err(e) = mstore::insert_samples(&st.pool, server, &usage).await {
        tracing::error!("monitoring: app usage of server {server} not stored: {e}");
    }
}

/// The servers being read right now. A server that is slow to answer stays in here and is
/// left out of the next round, which starts on time for all the others.
#[derive(Clone, Default)]
struct InFlight(Arc<Mutex<HashSet<Uuid>>>);

/// Holds one server's place; dropping it, also by a panic, frees the server.
struct Claim(InFlight, Uuid);

impl InFlight {
    fn claim(&self, server: Uuid) -> Option<Claim> {
        let mut held = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        held.insert(server).then(|| Claim(self.clone(), server))
    }
}

impl Drop for Claim {
    fn drop(&mut self) {
        let mut held = self.0.0.lock().unwrap_or_else(PoisonError::into_inner);
        held.remove(&self.1);
    }
}

/// Starts `job` for every server that is not still busy with an earlier one. Each runs on
/// its own, so none waits for another.
fn dispatch<F, Fut>(servers: Vec<ServerRecord>, busy: &InFlight, job: F)
where
    F: Fn(ServerRecord) -> Fut,
    Fut: Future<Output = ()> + Send + 'static,
{
    for server in servers {
        let Some(claim) = busy.claim(server.id) else {
            tracing::warn!("monitoring: server {} is still being read", server.name);
            continue;
        };
        let run = job(server);
        tokio::spawn(async move {
            run.await;
            drop(claim);
        });
    }
}

async fn round(st: &AppState, busy: &InFlight) {
    // Read before the servers and apps: an alert raised after they were listed is not
    // judged by that list.
    let earlier = mstore::firing_states(&st.pool).await.unwrap_or_else(|e| {
        tracing::error!("monitoring: firing alerts not read: {e}");
        Vec::new()
    });
    let servers = match store::list_server_records(&st.pool).await {
        Ok(s) => s,
        Err(e) => return tracing::error!("monitoring: servers not read: {e}"),
    };
    let apps = match apps::list_apps(&st.pool).await {
        Ok(a) => Arc::new(a),
        Err(e) => return tracing::error!("monitoring: apps not read: {e}"),
    };
    let expectations = match health_store::probe_expectations(&st.pool).await {
        Ok(e) => e,
        Err(e) => return tracing::error!("monitoring: health settings not read: {e}"),
    };
    end_alerts(st, |rule, target, enabled| {
        if !enabled {
            Some("the rule was switched off")
        } else if unregistered(target, &servers, &apps)
            && earlier.iter().any(|(r, t, _)| *r == rule && t == target)
        {
            Some("the target was removed")
        } else {
            None
        }
    })
    .await;
    release_muted(st).await;
    if servers.is_empty() {
        st.monitor_seen.store(now_secs(), Ordering::Relaxed);
    }
    let now = now_secs();
    dispatch(servers, busy, |server| {
        let probes = probes_for(&apps, server.id, &expectations);
        watch_server(st.clone(), server, probes, apps.clone(), now)
    });
}

/// One server's round: read it, store what it said and check the rules on that.
async fn watch_server(
    st: AppState,
    server: ServerRecord,
    probes: Vec<HealthProbe>,
    apps: Arc<Vec<AppRecord>>,
    now: i64,
) {
    let samples = tokio::spawn(collect(server.clone(), probes, now))
        .await
        .unwrap_or_else(|_| vec![mstore::server_up(false)]);
    // A deploy may have switched containers while the server was being read.
    let current = apps::list_apps(&st.pool)
        .await
        .map_err(|e| tracing::error!("monitoring: apps not read again: {e}"))
        .ok();
    let mut samples = match &current {
        Some(current) => drop_replaced_probes(samples, &apps, current),
        None => samples,
    };
    let lost = lost_apps(&st, server.id, &samples, &apps)
        .await
        .unwrap_or_else(|e| {
            tracing::error!("monitoring: apps of {} not marked down: {e}", server.name);
            Vec::new()
        });
    let of_lost = |metric, value| {
        lost.iter().map(move |id| Sample {
            entity: Entity::App(*id),
            metric,
            value,
        })
    };
    samples.extend(of_lost("app_unreachable", 1.0));
    if let Err(e) = mstore::insert_samples(&st.pool, server.id, &samples).await {
        tracing::error!("monitoring: samples of {} not stored: {e}", server.name);
    }
    // A failed probe for the status page and the alert rules, but not a stored one:
    // automatic rollback must not read a lost server as a bad version.
    samples.extend(of_lost("app_health_ok", 0.0));
    store_app_usage(&st, server.id, &samples, &apps).await;
    count_for_status_page(&st, &samples).await;
    let prefix = format!("container:{}/", server.id);
    let lowest = mstore::lowest_since(
        &st.pool,
        &prefix,
        "container_restart_count",
        RESTART_WINDOW_SECS,
    )
    .await
    .unwrap_or_else(|e| {
        tracing::error!("monitoring: restart counts not read: {e}");
        HashMap::new()
    });
    // The current records, so that a container a deploy just retired is not alerted on.
    let watched = current.as_deref().unwrap_or(&apps);
    let obs = observations(&server, &samples, &lowest, watched);
    if let Err(e) = check_rules(&st, &obs, now).await {
        tracing::error!("monitoring: rules not checked, the next sample tries again: {e}");
    }
    let gone = gone(server.id, &samples);
    let unwatched = unwatched(server.id, &samples, &obs);
    let running_rules: Vec<Uuid> = match mstore::list_rules(&st.pool).await {
        Ok(rules) => rules
            .into_iter()
            .filter(|r| r.metric == "container_running")
            .map(|r| r.id)
            .collect(),
        Err(e) => {
            tracing::error!("monitoring: rules not read, old containers not checked: {e}");
            Vec::new()
        }
    };
    end_alerts(&st, |rule, target, _| {
        if gone(target) {
            Some("the target is gone")
        } else if unwatched.contains(target) && running_rules.contains(&rule) {
            Some("the container was replaced")
        } else {
            None
        }
    })
    .await;
    st.monitor_seen.store(now_secs(), Ordering::Relaxed);
}

/// Ends every firing alert that `why` gives a reason for, and tells the channels: nothing
/// else would ever end it, and it must not end silently. One that cannot be ended stays
/// firing and is tried again.
pub(super) async fn end_alerts(
    st: &AppState,
    why: impl Fn(Uuid, &str, bool) -> Option<&'static str>,
) {
    let _one = st.alert_states.lock().await;
    let firing = match mstore::firing_states(&st.pool).await {
        Ok(f) => f,
        Err(e) => return tracing::error!("monitoring: firing alerts not read: {e}"),
    };
    for (rule, target, enabled) in firing {
        let Some(detail) = why(rule, &target, enabled) else {
            continue;
        };
        let ended = async {
            let mut tx = st.pool.begin().await?;
            let notice = end_alert(st, &mut tx, rule, &target, detail).await?;
            tx.commit().await?;
            if let Some(n) = notice {
                announce(st, &n);
            }
            Ok::<_, sqlx::Error>(())
        };
        if let Err(e) = ended.await {
            tracing::error!("monitoring: alert of {target} not ended: {e}");
        }
    }
}

/// Ends one alert and queues its notice on `db`, so that neither is stored without the other.
async fn end_alert(
    st: &AppState,
    db: &mut sqlx::PgConnection,
    rule: Uuid,
    target: &str,
    detail: &'static str,
) -> Result<Option<Notice>, sqlx::Error> {
    let Some(e) = mstore::end_firing(&mut *db, rule, target).await? else {
        return Ok(None);
    };
    let notice = Notice {
        history_id: e.history_id,
        firing: false,
        metric: e.metric,
        severity: e.severity,
        target: e.target,
        label: e.label,
        value: None,
        threshold: e.threshold,
        detail,
    };
    Ok(queue_notice(st, db, &notice).await?.then_some(notice))
}

/// Alerts that end only if what they belong to is really deleted: delete on `tx`, then
/// [`Retiring::commit`]. Dropping this leaves them firing. No rule is checked meanwhile.
pub(super) struct Retiring {
    pub tx: sqlx::Transaction<'static, sqlx::Postgres>,
    notices: Vec<Notice>,
    _held: OwnedMutexGuard<()>,
}

impl Retiring {
    pub async fn commit(self, st: &AppState) -> Result<(), sqlx::Error> {
        self.tx.commit().await?;
        self.notices.iter().for_each(|n| announce(st, n));
        Ok(())
    }
}

/// `covered` says which rules' alerts the delete takes with it.
async fn retire(
    st: &AppState,
    covered: impl Fn(&Rule) -> bool,
    detail: &'static str,
) -> Result<Retiring, sqlx::Error> {
    // Read under the lock: a rule added and fired just before it is covered too.
    let held = st.alert_states.clone().lock_owned().await;
    let rules: HashSet<Uuid> = mstore::list_rules(&st.pool)
        .await?
        .iter()
        .filter(|r| covered(r))
        .map(|r| r.id)
        .collect();
    let firing = mstore::firing_states(&st.pool).await?;
    let mut tx = st.pool.begin().await?;
    let mut notices = Vec::new();
    for (rule, target, _) in firing {
        if rules.contains(&rule) {
            notices.extend(end_alert(st, &mut tx, rule, &target, detail).await?);
        }
    }
    Ok(Retiring {
        tx,
        notices,
        _held: held,
    })
}

/// For the delete of one rule.
pub(super) async fn retire_rule(st: &AppState, id: Uuid) -> Result<Retiring, sqlx::Error> {
    retire(st, |r| r.id == id, "the rule was deleted").await
}

/// Removing a server or app also removes the rules scoped to it, and their alerts with them.
pub(super) async fn retire_scoped(st: &AppState, id: Uuid) -> Result<Retiring, sqlx::Error> {
    let scoped = |r: &Rule| r.server_id == Some(id) || r.app_id == Some(id);
    retire(st, scoped, "the target was removed").await
}

/// For the delete of a server together with its apps.
pub(super) async fn retire_all(st: &AppState, ids: &[Uuid]) -> Result<Retiring, sqlx::Error> {
    let of = |id: Option<Uuid>| id.is_some_and(|id| ids.contains(&id));
    retire(
        st,
        |r| of(r.server_id) || of(r.app_id),
        "the target was removed",
    )
    .await
}

/// The targets of a server's containers, mounts and certificates that are no longer there.
/// Only a list the reading got whole counts: a command that failed must not look like
/// everything it lists was removed.
fn gone(server: Uuid, samples: &[Sample]) -> impl Fn(&str) -> bool {
    let seen: HashSet<String> = samples.iter().map(|s| s.entity.target(server)).collect();
    let kinds: Vec<String> = [
        ("containers_listed", format!("container:{server}/")),
        ("mounts_listed", format!("server:{server}/disk:")),
        ("certs_listed", format!("server:{server}/tls:")),
    ]
    .into_iter()
    .filter(|(marker, _)| samples.iter().any(|s| s.metric == *marker))
    .map(|(_, kind)| kind)
    .collect();
    move |target| kinds.iter().any(|k| target.starts_with(k.as_str())) && !seen.contains(target)
}

/// Containers Docker still lists that nothing expects to run, such as the one a deploy
/// replaced: an alert that one stopped would never clear.
fn unwatched(server: Uuid, samples: &[Sample], obs: &[Obs]) -> HashSet<String> {
    let mut targets: HashSet<String> = samples
        .iter()
        .filter(|s| s.metric == "container_running")
        .map(|s| s.entity.target(server))
        .collect();
    for o in obs.iter().filter(|o| o.metric == "container_running") {
        targets.remove(&o.target);
    }
    targets
}

/// The server or app a target belongs to is not registered any more.
fn unregistered(target: &str, servers: &[ServerRecord], apps: &[AppRecord]) -> bool {
    let id_of = |rest: &str| {
        rest.split('/')
            .next()
            .and_then(|id| id.parse::<Uuid>().ok())
    };
    if let Some(id) = target.strip_prefix("app:").and_then(id_of) {
        return !apps.iter().any(|a| a.id == id);
    }
    target
        .strip_prefix("server:")
        .or_else(|| target.strip_prefix("container:"))
        .and_then(id_of)
        .is_some_and(|id| !servers.iter().any(|s| s.id == id))
}

/// Sends the alerts that were muted and still fire now that nothing mutes them.
async fn release_muted(st: &AppState) {
    // A rule being switched off must not end an alert halfway through its release.
    let _one = st.alert_states.lock().await;
    let held = match mutes::held(&st.pool).await {
        Ok(h) => h,
        Err(e) => return tracing::error!("monitoring: muted alerts not read: {e}"),
    };
    for h in held {
        match mutes::covers(&st.pool, &h.target, &h.metric).await {
            Ok(false) => {}
            Ok(true) => continue,
            Err(e) => {
                tracing::error!("monitoring: mutes not read: {e}");
                continue;
            }
        }
        let notice = Notice {
            history_id: h.history_id,
            firing: true,
            metric: h.metric,
            severity: h.severity,
            target: h.target,
            label: h.label,
            value: h.value,
            threshold: h.threshold,
            detail: "it was muted until now",
        };
        // One transaction: an alert that cannot be queued stays held for the next round.
        let released = async {
            let mut tx = st.pool.begin().await?;
            mstore::set_delivery(&mut *tx, h.history_id, "").await?;
            let queued = queue_notice(st, &mut tx, &notice).await?;
            tx.commit().await?;
            Ok::<_, sqlx::Error>(queued)
        };
        match released.await {
            Ok(true) => announce(st, &notice),
            Ok(false) => {}
            Err(e) => tracing::error!("monitoring: released alert not queued: {e}"),
        }
    }
}

/// The proxy containers `scripts/proxy-update.sh` runs.
const PROXY_CONTAINERS: [&str; 2] = ["qalaa-proxy", "qalaa-proxy-net"];

/// Turns samples into what rules can watch. `lowest` is the lowest restart count each
/// container showed in the last ten minutes.
pub fn observations(
    server: &ServerRecord,
    samples: &[Sample],
    lowest: &HashMap<String, f64>,
    apps: &[AppRecord],
) -> Vec<Obs> {
    let app_of_container = |name: &str| {
        apps.iter()
            .find(|a| a.server_id == server.id && a.current_container.as_deref() == Some(name))
            .map(|a| a.id)
    };
    samples
        .iter()
        .filter_map(|s| {
            let target = s.entity.target(server.id);
            let (metric, value) = match s.metric {
                "container_restart_count" => (
                    "container_restarts_10m",
                    restart_delta(s.value, lowest.get(&target).copied()),
                ),
                // Only what should be running: a finished job or an old container that was
                // stopped on purpose is not an outage.
                "container_running" => match &s.entity {
                    Entity::Container(n)
                        if PROXY_CONTAINERS.contains(&n.as_str())
                            || app_of_container(n).is_some() =>
                    {
                        ("container_running", s.value)
                    }
                    _ => return None,
                },
                m @ ("cpu_pct" | "mem_pct" | "disk_pct" | "inode_pct" | "load_per_core"
                | "container_cpu_pct" | "container_mem_pct" | "container_oom"
                | "app_health_ok" | "server_up" | "tls_days_left") => (m, s.value),
                _ => return None,
            };
            let (label, app_id) = match &s.entity {
                Entity::Server => (server.name.clone(), None),
                Entity::Disk(m) => (format!("{}:{m}", server.name), None),
                Entity::Tls(h) => (format!("{} {h}", server.name), None),
                Entity::Container(n) => (format!("{}/{n}", server.name), app_of_container(n)),
                Entity::App(id) => (
                    apps.iter()
                        .find(|a| a.id == *id)
                        .map_or_else(|| id.to_string(), |a| a.name.clone()),
                    Some(*id),
                ),
            };
            Some(Obs {
                target,
                label,
                metric,
                value,
                server_id: server.id,
                app_id,
            })
        })
        .collect()
}

#[derive(Debug, Clone)]
pub struct Event {
    pub rule: Rule,
    pub obs: Obs,
    pub fire: bool,
}

/// Runs every applicable rule over this round. Returns what to tell about and the
/// (rule, target) pairs whose state changed and must be saved.
pub fn evaluate(
    rules: &[Rule],
    states: &mut HashMap<(Uuid, String), State>,
    obs: &[Obs],
    now: i64,
) -> (Vec<Event>, Vec<(Uuid, String)>) {
    let mut events = Vec::new();
    let mut changed = Vec::new();
    for o in obs {
        for r in rules.iter().filter(|r| r.applies(o)) {
            let key = (r.id, o.target.clone());
            let before = states.get(&key).copied().unwrap_or_default();
            let (after, decision) = step(r, before, Some(o.value), now);
            if after != before {
                states.insert(key.clone(), after);
                changed.push(key);
            }
            match decision {
                Decision::Nothing => {}
                Decision::Fire | Decision::Resolve => events.push(Event {
                    rule: r.clone(),
                    obs: o.clone(),
                    fire: decision == Decision::Fire,
                }),
            }
        }
    }
    (events, changed)
}

/// The history row, the notice and the new state of one transition, in one transaction.
async fn store_event(st: &AppState, e: &Event, state: &State) -> Result<(), sqlx::Error> {
    let mut tx = st.pool.begin().await?;
    let h = mstore::NewHistory {
        event: if e.fire { "firing" } else { "resolved" },
        rule_id: Some(e.rule.id),
        metric: e.obs.metric,
        severity: e.rule.severity.as_str(),
        target: &e.obs.target,
        label: &e.obs.label,
        value: Some(e.obs.value),
        threshold: e.rule.threshold,
    };
    let notice = Notice {
        history_id: mstore::add_history(&mut *tx, &h).await?,
        firing: e.fire,
        metric: e.obs.metric.to_owned(),
        severity: e.rule.severity.as_str().to_owned(),
        target: e.obs.target.clone(),
        label: e.obs.label.clone(),
        value: Some(e.obs.value),
        threshold: e.rule.threshold,
        detail: "",
    };
    let queued = queue_notice(st, &mut tx, &notice).await?;
    mstore::save_state(&mut *tx, e.rule.id, &e.obs.target, state).await?;
    tx.commit().await?;
    if queued {
        announce(st, &notice);
    }
    Ok(())
}

/// Runs the alert rules over these observations. Also used by the job and security workers.
/// Fails when the rules or the state cannot be read, or when an alert could not be stored.
/// The state of that alert is then left as it was, so the caller can safely try again.
pub(super) async fn check_rules(st: &AppState, obs: &[Obs], now: i64) -> Result<(), sqlx::Error> {
    let _one = st.alert_states.lock().await;
    let rules = mstore::list_rules(&st.pool).await?;
    let mut states = mstore::load_states(&st.pool).await?;
    let (events, mut changed) = evaluate(&rules, &mut states, obs, now);
    let mut failed = None;
    for e in &events {
        let key = (e.rule.id, e.obs.target.clone());
        // Stored with the state below, or not at all.
        changed.retain(|k| *k != key);
        let state = states.get(&key).copied().unwrap_or_default();
        if let Err(err) = store_event(st, e, &state).await {
            // The state is left as it was, so the next observation raises the event again.
            tracing::error!("monitoring: alert of {} not stored: {err}", e.obs.target);
            failed = Some(err);
        }
    }
    for key in changed {
        if let Some(s) = states.get(&key)
            && let Err(e) = mstore::save_state(&st.pool, key.0, &key.1, s).await
        {
            tracing::error!("monitoring: alert state not saved: {e}");
        }
    }
    failed.map_or(Ok(()), Err)
}

#[cfg(test)]
mod tests {
    use super::*;
    use qalaa_core::monitor::rules::{Op, Severity};

    fn server() -> ServerRecord {
        ServerRecord {
            id: Uuid::from_u128(1),
            name: "srv-1".into(),
            host: "203.0.113.7".into(),
            port: 22,
            ssh_user: "deploy".into(),
            ssh_key_path: "/k".into(),
            host_key_fingerprint: "SHA256:test".into(),
        }
    }

    fn app(id: u128, container: Option<&str>) -> AppRecord {
        AppRecord {
            id: Uuid::from_u128(id),
            name: format!("app-{id}"),
            server_id: Uuid::from_u128(1),
            server_name: "srv-1".into(),
            image_repo: "ghcr.io/a/b".into(),
            pinned_digest: String::new(),
            internal_port: 8080,
            health_path: "/healthz".into(),
            env_enc: Vec::new(),
            current_container: container.map(str::to_owned),
        }
    }

    fn sample(entity: Entity, metric: &'static str, value: f64) -> Sample {
        Sample {
            entity,
            metric,
            value,
        }
    }

    fn rule(metric: &str, op: Op, threshold: f64, for_secs: i64, cooldown: i64) -> Rule {
        Rule {
            id: Uuid::new_v4(),
            metric: metric.into(),
            op,
            threshold,
            for_secs,
            severity: Severity::Warning,
            cooldown_secs: cooldown,
            server_id: None,
            app_id: None,
            enabled: true,
        }
    }

    #[test]
    fn probes_cover_only_running_apps_of_that_server() {
        let mut other = app(3, Some("c3"));
        other.server_id = Uuid::from_u128(2);
        let apps = [app(1, Some("c1")), app(2, None), other];
        let expectations = apps
            .iter()
            .map(|a| (a.id, Some(Expect::Ok2xx3xx)))
            .collect();
        let p = probes_for(&apps, Uuid::from_u128(1), &expectations);
        assert_eq!(p.len(), 1);
        assert_eq!(p[0].container, "c1");
        let http = p[0].http.as_ref().unwrap();
        assert_eq!((http.port, http.path.as_str()), (8080, "/healthz"));
    }

    #[test]
    fn databases_and_apps_without_health_checks_are_not_asked_over_http() {
        let apps = [app(1, Some("web")), app(2, Some("db-or-worker"))];
        let expectations = HashMap::from([(apps[0].id, Some(Expect::Ok2xx)), (apps[1].id, None)]);
        let p = probes_for(&apps, Uuid::from_u128(1), &expectations);
        assert_eq!(p[0].http.as_ref().unwrap().expect, Expect::Ok2xx);
        assert_eq!(p[1].container, "db-or-worker");
        assert!(p[1].http.is_none());
    }

    #[tokio::test]
    async fn a_stalled_server_holds_back_neither_the_others_nor_the_next_round() {
        let busy = InFlight::default();
        let (done, mut answered) = tokio::sync::mpsc::unbounded_channel();
        let stall = Arc::new(tokio::sync::Notify::new());
        let job = |s: ServerRecord| {
            let (done, stall) = (done.clone(), stall.clone());
            async move {
                if s.id == Uuid::from_u128(1) {
                    stall.notified().await;
                }
                let _ = done.send(s.id.as_u128());
            }
        };
        let mut second = server();
        second.id = Uuid::from_u128(2);
        let servers = vec![server(), second];

        // Two rounds while server 1 hangs: server 2 is read both times, server 1 is not
        // started again.
        for _ in 0..2 {
            dispatch(servers.clone(), &busy, job);
            assert_eq!(answered.recv().await, Some(2));
            tokio::task::yield_now().await;
        }
        stall.notify_one();
        assert_eq!(answered.recv().await, Some(1));
        assert!(answered.try_recv().is_err(), "server 1 ran once");

        // Once it answered it is read again.
        tokio::task::yield_now().await;
        assert!(busy.claim(Uuid::from_u128(1)).is_some());
    }

    #[test]
    fn a_probe_of_a_replaced_container_is_dropped() {
        let probed = [app(1, Some("old")), app(2, Some("same"))];
        let current = [app(1, Some("new")), app(2, Some("same"))];
        let samples = vec![
            sample(Entity::Server, "cpu_pct", 1.0),
            sample(Entity::App(probed[0].id), "app_health_ok", 0.0),
            sample(Entity::App(probed[1].id), "app_health_ok", 0.0),
        ];
        let kept = drop_replaced_probes(samples, &probed, &current);
        assert_eq!(kept.len(), 2);
        assert_eq!(kept[1].entity, Entity::App(probed[1].id));
    }

    #[test]
    fn samples_become_observations_with_labels_and_apps() {
        let s = server();
        let apps = [app(9, Some("web-1"))];
        let samples = [
            sample(Entity::Server, "cpu_pct", 50.0),
            sample(Entity::Server, "load1", 2.0),
            sample(Entity::Disk("/".into()), "disk_pct", 90.0),
            sample(Entity::Container("web-1".into()), "container_running", 1.0),
            sample(Entity::Container("web-1".into()), "container_mem_pct", 12.0),
            sample(Entity::App(Uuid::from_u128(9)), "app_health_ok", 1.0),
        ];
        let obs = observations(&s, &samples, &HashMap::new(), &apps);
        let metrics: Vec<_> = obs.iter().map(|o| o.metric).collect();
        assert_eq!(
            metrics,
            [
                "cpu_pct",
                "disk_pct",
                "container_running",
                "container_mem_pct",
                "app_health_ok"
            ]
        );
        assert_eq!(obs[1].label, "srv-1:/");
        assert_eq!(
            obs[3].app_id,
            Some(Uuid::from_u128(9)),
            "the container belongs to the app"
        );
        assert_eq!(obs[4].label, "app-9");
        assert!(obs.iter().all(|o| o.server_id == s.id));
    }

    #[test]
    fn restarts_in_the_window_come_from_the_lowest_count() {
        let s = server();
        let t = Entity::Container("db".into()).target(s.id);
        let samples = [sample(
            Entity::Container("db".into()),
            "container_restart_count",
            9.0,
        )];
        let lowest = HashMap::from([(t, 4.0)]);
        let obs = observations(&s, &samples, &lowest, &[]);
        assert_eq!(obs.len(), 1);
        assert_eq!(obs[0].metric, "container_restarts_10m");
        assert!((obs[0].value - 5.0).abs() < f64::EPSILON);
        let first_sight = observations(&s, &samples, &HashMap::new(), &[]);
        assert!(first_sight[0].value.abs() < f64::EPSILON);
    }

    fn obs_of(metric: &'static str, target: &str, value: f64) -> Obs {
        Obs {
            target: target.into(),
            label: target.into(),
            metric,
            value,
            server_id: Uuid::from_u128(1),
            app_id: None,
        }
    }

    #[test]
    fn a_breach_alerts_once_across_rounds_and_resolves_once() {
        let rules = [rule("mem_pct", Op::Gt, 90.0, 300, 0)];
        let mut states = HashMap::new();
        let mut told = Vec::new();
        for (t, v) in [
            (0, 95.0),
            (60, 96.0),
            (299, 96.0),
            (300, 97.0),
            (360, 98.0),
            (420, 40.0),
            (480, 40.0),
        ] {
            let (ev, _) = evaluate(&rules, &mut states, &[obs_of("mem_pct", "server:1", v)], t);
            told.extend(ev.iter().map(|e| (t, e.fire)));
        }
        assert_eq!(told, [(300, true), (420, false)]);
    }

    #[test]
    fn each_target_has_its_own_clock_and_dedupe() {
        let rules = [rule("disk_pct", Op::Gt, 85.0, 0, 3600)];
        let mut states = HashMap::new();
        let both = [
            obs_of("disk_pct", "server:1/disk:/", 90.0),
            obs_of("disk_pct", "server:1/disk:/data", 91.0),
        ];
        let (ev, changed) = evaluate(&rules, &mut states, &both, 0);
        assert_eq!(ev.len(), 2);
        assert_eq!(changed.len(), 2);
        let (ev, changed) = evaluate(&rules, &mut states, &both, 60);
        assert!(
            ev.is_empty() && changed.is_empty(),
            "nothing new, nothing saved"
        );
    }

    #[test]
    fn a_state_loaded_from_the_database_continues_where_it_stopped() {
        let rules = [rule("cpu_pct", Op::Gt, 90.0, 600, 0)];
        let key = (rules[0].id, "server:1".to_owned());
        // The panel restarted 9 minutes into a breach.
        let mut states = HashMap::from([(
            key,
            State {
                breach_since: Some(0),
                firing: false,
                last_fired_at: None,
            },
        )]);
        let (ev, _) = evaluate(
            &rules,
            &mut states,
            &[obs_of("cpu_pct", "server:1", 95.0)],
            599,
        );
        assert!(ev.is_empty());
        let (ev, _) = evaluate(
            &rules,
            &mut states,
            &[obs_of("cpu_pct", "server:1", 95.0)],
            600,
        );
        assert_eq!(ev.len(), 1);
    }

    #[test]
    fn rules_outside_their_scope_or_disabled_stay_quiet() {
        let mut scoped = rule("mem_pct", Op::Gt, 10.0, 0, 0);
        scoped.server_id = Some(Uuid::from_u128(99));
        let mut off = rule("mem_pct", Op::Gt, 10.0, 0, 0);
        off.enabled = false;
        let mut states = HashMap::new();
        let (ev, _) = evaluate(
            &[scoped, off],
            &mut states,
            &[obs_of("mem_pct", "server:1", 99.0)],
            0,
        );
        assert!(ev.is_empty());
    }

    #[test]
    fn an_unreachable_server_fires_only_after_three_minutes() {
        let rules = [rule("server_up", Op::Lt, 1.0, 180, 900)];
        let mut states = HashMap::new();
        let mut told = Vec::new();
        for (t, up) in [(0, 0.0), (60, 0.0), (120, 0.0), (180, 0.0), (240, 1.0)] {
            let (ev, _) = evaluate(
                &rules,
                &mut states,
                &[obs_of("server_up", "server:1", up)],
                t,
            );
            told.extend(ev.iter().map(|e| (t, e.fire)));
        }
        assert_eq!(told, [(180, true), (240, false)]);
    }

    #[tokio::test]
    #[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
    async fn a_server_lost_twice_counts_against_its_published_apps() {
        use qalaa_core::secret::Secret;
        let url = std::env::var("QALAA_TEST_DATABASE_URL").expect("QALAA_TEST_DATABASE_URL");
        let pool = qalaa_core::db::connect(&Secret::new(url)).await.unwrap();
        qalaa_core::db::migrate(&pool).await.unwrap();
        let mut key = [0u8; 32];
        getrandom::fill(&mut key).unwrap();
        let vault = qalaa_core::auth::crypto::SecretBox::from_key_bytes(&key).unwrap();
        let st = AppState::new(pool.clone(), vault, super::super::state::Config::default());
        let tag = Uuid::new_v4().simple().to_string();
        let mut rec = server();
        rec.name = format!("srv-{tag}");
        rec.host_key_fingerprint = "SHA256:test".into();
        assert!(store::add_server(&pool, &rec).await.unwrap());
        let rec = store::list_server_records(&pool)
            .await
            .unwrap()
            .into_iter()
            .find(|s| s.name == rec.name)
            .unwrap();
        let id = Uuid::new_v4();
        let env = apps::seal_env(&st.vault, id, &[]).unwrap();
        let digest = format!("sha256:{}", "a".repeat(64));
        let new = apps::NewApp {
            id,
            name: &format!("app-{}", &tag[..12]),
            server_id: rec.id,
            image_repo: "registry.example/web",
            digest: &digest,
            port: 8080,
            health_path: "/",
            env_enc: &env,
        };
        apps::create_app(&pool, &new).await.unwrap();
        sqlx::query("UPDATE apps SET current_container = 'web-1' WHERE id = $1")
            .bind(id)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("INSERT INTO status_monitors (app_id, name) VALUES ($1, 'Site')")
            .bind(id)
            .execute(&pool)
            .await
            .unwrap();
        let listed = Arc::new(apps::list_apps(&pool).await.unwrap());
        let counted = || async {
            sqlx::query_as::<_, (i64, i64)>(
                "SELECT coalesce(sum(ok), 0)::bigint, coalesce(sum(total), 0)::bigint
                 FROM status_daily WHERE app_id = $1",
            )
            .bind(id)
            .fetch_one(&pool)
            .await
            .unwrap()
        };
        let round = || watch_server(st.clone(), rec.clone(), Vec::new(), listed.clone(), 0);
        round().await;
        assert_eq!(counted().await, (0, 0), "one lost round is not an outage");
        round().await;
        assert_eq!(counted().await, (0, 1));
        let rollback_sees = mstore::series(
            &pool,
            &[Entity::App(id).target(rec.id)],
            &["app_health_ok"],
            600,
        )
        .await
        .unwrap();
        assert!(rollback_sees.is_empty(), "no stored probe to roll back on");
        sqlx::query("DELETE FROM apps WHERE id = $1")
            .bind(id)
            .execute(&pool)
            .await
            .unwrap();
    }

    #[test]
    fn only_what_a_good_reading_no_longer_lists_is_gone() {
        let sid = server().id;
        let old = Entity::Container("web-1".into()).target(sid);
        let mount = Entity::Disk("/data".into()).target(sid);
        let listed = [
            mstore::server_up(true),
            sample(Entity::Server, "containers_listed", 1.0),
            sample(Entity::Container("web-2".into()), "container_cpu_pct", 1.0),
        ];
        let is_gone = gone(sid, &listed);
        assert!(is_gone(&old));
        assert!(!is_gone(&Entity::Container("web-2".into()).target(sid)));
        assert!(!is_gone(&mount), "no disk was listed at all");
        assert!(!is_gone(&format!("server:{sid}/security:ssh")));
        assert!(!is_gone(&Entity::Server.target(sid)));
        assert!(
            !gone(sid, &[mstore::server_up(false)])(&old),
            "unreachable is not gone"
        );
        let partial = sample(Entity::Container("web-2".into()), "container_cpu_pct", 1.0);
        assert!(
            !gone(sid, &[mstore::server_up(true), partial])(&old),
            "a list that was not read whole removes nothing"
        );
        let empty = sample(Entity::Server, "containers_listed", 1.0);
        assert!(gone(sid, &[empty])(&old), "the last container was removed");

        let servers = [server()];
        let apps = [app(7, None)];
        assert!(!unregistered(&old, &servers, &apps));
        assert!(unregistered(&old, &[], &apps));
        assert!(!unregistered(
            &format!("app:{}", apps[0].id),
            &servers,
            &apps
        ));
        assert!(unregistered(
            &format!("app:{}", Uuid::from_u128(99)),
            &servers,
            &apps
        ));
    }

    #[tokio::test]
    #[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
    async fn ending_a_firing_alert_writes_one_resolved_row() {
        use qalaa_core::secret::Secret;
        let url = std::env::var("QALAA_TEST_DATABASE_URL").expect("QALAA_TEST_DATABASE_URL");
        let pool = qalaa_core::db::connect(&Secret::new(url)).await.unwrap();
        qalaa_core::db::migrate(&pool).await.unwrap();
        let rule: Uuid = sqlx::query_scalar(
            "INSERT INTO alert_rules (metric, op, threshold, for_secs, severity, cooldown_secs, enabled)
             VALUES ('cpu_pct', 'gt', 90, 0, 'warning', 0, false) RETURNING id",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        let target = format!("server:{}", Uuid::new_v4());
        let state = State {
            firing: true,
            ..State::default()
        };
        mstore::save_state(&pool, rule, &target, &state)
            .await
            .unwrap();
        assert!(
            !mstore::firing_targets(&pool)
                .await
                .unwrap()
                .contains(&target)
        );
        let ended = mstore::end_firing(&pool, rule, &target)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            (ended.metric.as_str(), ended.target.as_str()),
            ("cpu_pct", target.as_str())
        );
        assert!(
            mstore::end_firing(&pool, rule, &target)
                .await
                .unwrap()
                .is_none()
        );
        mstore::delete_rule(&pool, rule).await.unwrap();
    }

    #[tokio::test]
    #[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
    async fn a_transition_is_stored_whole_and_not_between_an_end_and_a_delete() {
        use qalaa_core::secret::Secret;
        let url = std::env::var("QALAA_TEST_DATABASE_URL").expect("QALAA_TEST_DATABASE_URL");
        let pool = qalaa_core::db::connect(&Secret::new(url)).await.unwrap();
        qalaa_core::db::migrate(&pool).await.unwrap();
        let mut key = [0u8; 32];
        getrandom::fill(&mut key).unwrap();
        let vault = qalaa_core::auth::crypto::SecretBox::from_key_bytes(&key).unwrap();
        let st = AppState::new(pool.clone(), vault, super::super::state::Config::default());
        let rule: Uuid = sqlx::query_scalar(
            "INSERT INTO alert_rules (metric, op, threshold, for_secs, severity, cooldown_secs)
             VALUES ('cpu_pct', 'gt', 90, 0, 'warning', 0) RETURNING id",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        let sid = Uuid::new_v4();
        let target = format!("server:{sid}");
        let obs = [Obs {
            target: target.clone(),
            label: "srv".into(),
            metric: "cpu_pct",
            value: 99.0,
            server_id: sid,
            app_id: None,
        }];
        let rows = || async {
            sqlx::query_scalar::<_, i64>("SELECT count(*) FROM alert_history WHERE target = $1")
                .bind(&target)
                .fetch_one(&pool)
                .await
                .unwrap()
        };
        // The state of this one target cannot be saved.
        let block = format!("block_{}", sid.simple());
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "CREATE FUNCTION {block}() RETURNS trigger LANGUAGE plpgsql
             AS $$ BEGIN RAISE EXCEPTION 'blocked'; END $$;
             CREATE TRIGGER {block} BEFORE INSERT ON alert_state
             FOR EACH ROW WHEN (NEW.target = '{target}') EXECUTE FUNCTION {block}()"
        )))
        .execute(&pool)
        .await
        .unwrap();
        assert!(check_rules(&st, &obs, 1).await.is_err());
        assert_eq!(
            rows().await,
            0,
            "no row for a transition that was not saved"
        );
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "DROP FUNCTION {block}() CASCADE"
        )))
        .execute(&pool)
        .await
        .unwrap();

        // An alert whose delete did not happen is still firing.
        sqlx::query("UPDATE alert_rules SET server_id = NULL WHERE id = $1")
            .bind(rule)
            .execute(&pool)
            .await
            .unwrap();
        check_rules(&st, &obs, 2).await.unwrap();
        assert_eq!(rows().await, 1);
        drop(retire_rule(&st, rule).await.unwrap());
        assert_eq!(rows().await, 1, "no notice of an end that did not happen");

        let mut held = retire_rule(&st, rule).await.unwrap();
        let checked = tokio::spawn({
            let st = st.clone();
            let obs = obs.clone();
            async move { check_rules(&st, &obs, 3).await }
        });
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        assert!(!checked.is_finished(), "rules wait for the delete");
        mstore::delete_rule(&mut *held.tx, rule).await.unwrap();
        held.commit(&st).await.unwrap();
        checked.await.unwrap().unwrap();
        assert_eq!(
            rows().await,
            2,
            "one firing, one end, and no more of a deleted rule"
        );
    }

    #[tokio::test]
    #[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
    async fn a_rule_added_while_a_delete_waits_is_ended_with_it() {
        use qalaa_core::secret::Secret;
        let url = std::env::var("QALAA_TEST_DATABASE_URL").expect("QALAA_TEST_DATABASE_URL");
        let pool = qalaa_core::db::connect(&Secret::new(url)).await.unwrap();
        qalaa_core::db::migrate(&pool).await.unwrap();
        let mut key = [0u8; 32];
        getrandom::fill(&mut key).unwrap();
        let vault = qalaa_core::auth::crypto::SecretBox::from_key_bytes(&key).unwrap();
        let st = AppState::new(pool.clone(), vault, super::super::state::Config::default());
        let mut rec = server();
        rec.name = format!("srv-{}", Uuid::new_v4().simple());
        assert!(store::add_server(&pool, &rec).await.unwrap());
        let sid = store::list_server_records(&pool)
            .await
            .unwrap()
            .into_iter()
            .find(|s| s.name == rec.name)
            .unwrap()
            .id;

        let checking = st.alert_states.lock().await;
        let retiring = tokio::spawn({
            let st = st.clone();
            async move { retire_scoped(&st, sid).await }
        });
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        let rule: Uuid = sqlx::query_scalar(
            "INSERT INTO alert_rules (metric, op, threshold, for_secs, severity, cooldown_secs, server_id)
             VALUES ('cpu_pct', 'gt', 90, 0, 'warning', 0, $1) RETURNING id",
        )
        .bind(sid)
        .fetch_one(&pool)
        .await
        .unwrap();
        let firing = State {
            firing: true,
            ..State::default()
        };
        mstore::save_state(&pool, rule, &format!("server:{sid}"), &firing)
            .await
            .unwrap();
        drop(checking);
        assert_eq!(retiring.await.unwrap().unwrap().notices.len(), 1);
        assert!(store::remove_server(&pool, sid).await.unwrap());
    }

    #[test]
    fn a_stopped_container_is_watched_only_if_it_should_run() {
        let samples = ["qalaa-proxy", "web-now", "one-off-job"]
            .map(|n| sample(Entity::Container(n.into()), "container_running", 0.0));
        let apps = [app(7, Some("web-now"))];
        let seen: Vec<String> = observations(&server(), &samples, &HashMap::new(), &apps)
            .into_iter()
            .map(|o| o.label)
            .collect();
        assert_eq!(seen, ["srv-1/qalaa-proxy", "srv-1/web-now"]);
        let obs = observations(&server(), &samples, &HashMap::new(), &apps);
        assert_eq!(
            unwatched(server().id, &samples, &obs),
            HashSet::from([samples[2].entity.target(server().id)])
        );
    }

    #[tokio::test]
    #[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
    async fn a_muted_alert_is_held_and_sent_when_the_mute_ends() {
        use qalaa_core::secret::Secret;
        let url = std::env::var("QALAA_TEST_DATABASE_URL").expect("QALAA_TEST_DATABASE_URL");
        let pool = qalaa_core::db::connect(&Secret::new(url)).await.unwrap();
        qalaa_core::db::migrate(&pool).await.unwrap();
        let mut key = [0u8; 32];
        getrandom::fill(&mut key).unwrap();
        let vault = qalaa_core::auth::crypto::SecretBox::from_key_bytes(&key).unwrap();
        let st = AppState::new(pool.clone(), vault, super::super::state::Config::default());
        let mut rec = server();
        rec.name = format!("srv-{}", Uuid::new_v4().simple());
        assert!(store::add_server(&pool, &rec).await.unwrap());
        let sid: Uuid = sqlx::query_scalar("SELECT id FROM servers WHERE name = $1")
            .bind(&rec.name)
            .fetch_one(&pool)
            .await
            .unwrap();
        let rule: Uuid = sqlx::query_scalar(
            "INSERT INTO alert_rules (metric, op, threshold, for_secs, severity, cooldown_secs, server_id)
             VALUES ('cpu_pct', 'gt', 90, 0, 'warning', 0, $1) RETURNING id",
        )
        .bind(sid)
        .fetch_one(&pool)
        .await
        .unwrap();
        mutes::add(&pool, Some(sid), None, 60).await.unwrap();
        let obs = [Obs {
            target: format!("server:{sid}"),
            label: "srv".into(),
            metric: "cpu_pct",
            value: 99.0,
            server_id: sid,
            app_id: None,
        }];
        check_rules(&st, &obs, 1).await.unwrap();
        let delivery = || async {
            sqlx::query_scalar::<_, String>("SELECT delivery FROM alert_history WHERE rule_id = $1")
                .bind(rule)
                .fetch_one(&pool)
                .await
                .unwrap()
        };
        assert_eq!(delivery().await, mutes::MUTED);
        release_muted(&st).await;
        assert_eq!(delivery().await, mutes::MUTED, "still muted");
        sqlx::query("DELETE FROM alert_mutes WHERE server_id = $1")
            .bind(sid)
            .execute(&pool)
            .await
            .unwrap();
        release_muted(&st).await;
        assert_ne!(delivery().await, mutes::MUTED);
        mstore::delete_rule(&pool, rule).await.unwrap();
        assert!(store::remove_server(&pool, sid).await.unwrap());
    }
}
