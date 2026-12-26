//! Automatic rollback. Per app and off by default: after a deploy succeeds the new version is
//! watched for a set time, and if the share of failed health probes (the ones the monitor
//! already takes every minute) reaches the threshold, the previous good version is deployed
//! again through the normal rollback path (`begin_rollback` and `run_job`, so the same
//! per-app exclusion, health check and proxy switch) and an alert mail goes out. The watch
//! is stored while it runs, so a panel restart during the window picks it up again.
//! A rollback is never watched itself, so two bad versions cannot bounce each other.

use crate::html;
use crate::web::markup::Markup;
use std::future::Future;
use std::time::{Duration, Instant};

use axum::Form;
use axum::extract::{Extension, Path, State};
use axum::http::StatusCode;
use axum::response::Response;
use qalaa_core::apps::{self, AppRecord, Begin, DeploymentRow};
use qalaa_core::audit::Outcome;
use qalaa_core::auth::policy::Action;
use qalaa_core::autorollback::store::{self as store_of, Watched};
use qalaa_core::autorollback::{self, Verdict, Watch};
use qalaa_core::deploy::Digest;
use qalaa_core::deploy::flow as deploy_flow;
use qalaa_core::i18n::t;
use qalaa_core::monitor::Entity;
use qalaa_core::monitor::store as mstore;
use qalaa_core::runtime::Runtime;
use qalaa_core::store;
use serde::Deserialize;
use uuid::Uuid;

use crate::web::actions;
use crate::web::common::{audit, authorize, internal, not_found, who};
use crate::web::ctx::Ctx;
use crate::web::deploys::deploy::{Job, refused, run_job};
use crate::web::html::{alert, app_done, esc, field, form, submit};
use crate::web::monitoring::alerts::{self, FailureAlert, Kind};
use crate::web::state::AppState;

/// How often the watch looks at the probes.
const TICK: Duration = Duration::from_secs(15);
/// What is kept of a bad version's output, and the longest its read may delay the rollback.
const LOG_TAIL: u32 = 200;
const LOG_TIMEOUT: Duration = Duration::from_secs(20);

// ---- the section on the app page -----------------------------------------------------

pub async fn section(st: &AppState, cx: &Ctx, app: &AppRecord, can_manage: bool) -> Markup {
    let l = cx.locale;
    let title = esc(&t(l, "autorollback.title"));
    let w = match store_of::get(&st.pool, app.id).await {
        Ok(w) => w,
        Err(e) => {
            tracing::error!("auto rollback settings of app {} unavailable: {e}", app.id);
            return html!(
                "<h2>{title}</h2>{}",
                alert(l, "error.internal"),
                title = title
            );
        }
    };
    let intro = esc(&t(l, "autorollback.intro"));
    if !can_manage {
        let state = if w.enabled {
            t(l, "autorollback.state.on")
        } else {
            t(l, "autorollback.state.off")
        };
        return html!(
            "<h2>{title}</h2><p>{intro}</p><p>{}</p>",
            esc(&state),
            title = title,
            intro = intro
        );
    }
    let inner = html!(
        "<p><label><input type=\"checkbox\" name=\"enabled\" value=\"on\"{}> {}</label></p>{}{}{}",
        if w.enabled { " checked" } else { "" },
        esc(&t(l, "autorollback.enabled")),
        field(
            l,
            "autorollback.watch",
            "watch",
            "number",
            &w.watch_secs.to_string(),
            "required min=\"120\" max=\"3600\"",
        ),
        field(
            l,
            "autorollback.percent",
            "percent",
            "number",
            &w.fail_percent.to_string(),
            "required min=\"1\" max=\"100\"",
        ),
        submit(l, "autorollback.save"),
    );
    html!(
        "<h2>{title}</h2><p>{intro}</p>{}",
        form(&format!("/apps/{}/auto-rollback", app.id), &cx.csrf, &inner),
        title = title,
        intro = intro
    )
}

#[derive(Deserialize)]
pub struct WatchForm {
    /// A checkbox: present ("on") when ticked, absent otherwise.
    #[serde(default)]
    enabled: String,
    watch: String,
    percent: String,
}

/// Input checked into the stored shape. The error is the i18n key to show.
fn validate(f: &WatchForm) -> Result<Watch, &'static str> {
    Ok(Watch {
        enabled: !f.enabled.is_empty(),
        watch_secs: autorollback::parse_watch(&f.watch)?,
        fail_percent: autorollback::parse_percent(&f.percent)?,
    })
}

pub async fn set_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path(id): Path<Uuid>,
    Form(f): Form<WatchForm>,
) -> Response {
    let resource = format!("app:{id}");
    let a = match authorize(&st, &cx, Action::ManageApps, &resource).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let w = match validate(&f) {
        Ok(w) => w,
        Err(k) => return refused(&cx, StatusCode::UNPROCESSABLE_ENTITY, k),
    };
    match store_of::set(&st.pool, id, &w).await {
        Ok(true) => {
            audit(
                &st,
                who(a),
                actions::AUTO_ROLLBACK_SET,
                &resource,
                Outcome::Success,
                serde_json::json!({
                    "enabled": w.enabled, "watch_secs": w.watch_secs, "fail_percent": w.fail_percent,
                }),
            )
            .await;
            app_done(id, "autorollback_saved")
        }
        Ok(false) => not_found(cx.locale),
        Err(e) => internal(
            cx.locale,
            format_args!("saving auto rollback of app {id} failed: {e}"),
        ),
    }
}

// ---- the watch -----------------------------------------------------------------------

/// Starts the watch of a deploy that just succeeded. Returns at once. The watch belongs to
/// the container this deploy started: a later deploy of the same image has another container,
/// so an old watch never judges, or rolls back, a newer one.
pub(in crate::web) fn watch_after_deploy(
    st: &AppState,
    app: Uuid,
    dep: Uuid,
    digest: &Digest,
    container: &str,
) {
    let (digest, container) = (digest.as_str().to_owned(), container.to_owned());
    st.tasks.clone().job(
        "health watch",
        begin(st.clone(), app, dep, digest, container),
    );
}

/// Whether the app still runs the container this watch belongs to.
fn still_current(app: &AppRecord, container: &str) -> bool {
    app.current_container.as_deref() == Some(container)
}

/// Stores the watch, so a panel restart picks it up, and runs it.
async fn begin(st: AppState, app: Uuid, dep: Uuid, digest: String, container: String) {
    let watch = match store_of::get(&st.pool, app).await {
        Ok(w) if w.enabled => w,
        Ok(_) => return,
        Err(e) => return tracing::error!("auto rollback settings of app {app} not read: {e}"),
    };
    let w = Watched {
        app,
        deployment: dep,
        container,
        digest,
        watch,
        elapsed_secs: 0,
    };
    if let Err(e) = store_of::start_watch(&st.pool, &w).await {
        tracing::error!(
            "auto rollback watch of app {app} not stored, a restart would drop it: {e}"
        );
    }
    watch_to_the_end(st, w).await;
}

/// Picks up the watches that a stop of the panel interrupted. One whose time ran out while
/// the panel was down is dropped, and the audit log says so. One that a later deploy made
/// obsolete ends by itself at its first look.
pub(in crate::web) async fn resume(st: &AppState) -> Result<(), sqlx::Error> {
    for w in store_of::watches(&st.pool).await? {
        if w.elapsed_secs < u64::from(w.watch.watch_secs) {
            st.tasks
                .clone()
                .job("health watch", watch_to_the_end(st.clone(), w));
            continue;
        }
        store_of::end_watch(&st.pool, w.deployment).await?;
        audit(
            st,
            None,
            actions::AUTO_ROLLBACK,
            &format!("app:{}", w.app),
            Outcome::Failure,
            serde_json::json!({
                "deployment": w.deployment, "digest": w.digest,
                "reason": "watch_ran_out_while_the_panel_was_down",
            }),
        )
        .await;
    }
    Ok(())
}

async fn watch_to_the_end(st: AppState, w: Watched) {
    let dep = w.deployment;
    watch(&st, w).await;
    if let Err(e) = store_of::end_watch(&st.pool, dep).await {
        tracing::error!("auto rollback watch of deployment {dep} not removed: {e}");
    }
}

#[expect(
    clippy::cognitive_complexity,
    reason = "a linear flow; the logging macros make up much of the score"
)]
async fn watch(st: &AppState, watched: Watched) {
    let Watched {
        app: app_id,
        deployment: dep,
        container,
        digest,
        watch: w,
        elapsed_secs,
    } = watched;
    // The version to go back to is fixed now: the newest earlier digest that deployed fine.
    let target = match apps::list_rollback_targets(&st.pool, app_id, 1).await {
        Ok(mut v) if !v.is_empty() => v.swap_remove(0),
        Ok(_) => return,
        Err(e) => return tracing::error!("rollback target of app {app_id} not read: {e}"),
    };
    let started = Instant::now();
    loop {
        tokio::time::sleep(TICK).await;
        let elapsed = Duration::from_secs(elapsed_secs) + started.elapsed();
        // The time is up even if reads kept failing: a late rollback is not this watch's.
        let over = elapsed >= Duration::from_secs(u64::from(w.watch_secs));
        // Someone deployed or rolled back meanwhile: this version is not the one to judge.
        let app = match apps::get_app(&st.pool, app_id).await {
            Ok(Some(a)) if still_current(&a, &container) => a,
            Ok(_) => return,
            Err(e) => {
                tracing::error!("auto rollback watch of app {app_id}: app not read: {e}");
                if over {
                    return;
                }
                continue;
            }
        };
        match probes_since(st, app_id, elapsed.as_secs()).await {
            Ok(probes) => {
                if let Verdict::RollBack { failed, total } = autorollback::decide(&probes, &w) {
                    roll_back(
                        st,
                        app,
                        dep,
                        (&digest, &container),
                        target,
                        (failed, total),
                        &w,
                    )
                    .await;
                    return;
                }
            }
            Err(e) => tracing::error!("auto rollback watch of app {app_id}: probes not read: {e}"),
        }
        if over {
            return;
        }
    }
}

/// The app's health probe samples of the last `secs` seconds, oldest first.
async fn probes_since(st: &AppState, app: Uuid, secs: u64) -> Result<Vec<f64>, sqlx::Error> {
    // The target text of an app sample does not name the server, so the nil id is harmless.
    let key = Entity::App(app).target(Uuid::nil());
    let window = i64::try_from(secs).unwrap_or(i64::MAX);
    let mut all = mstore::series(
        &st.pool,
        std::slice::from_ref(&key),
        &["app_health_ok"],
        window,
    )
    .await?;
    Ok(all
        .remove(&(key, "app_health_ok".to_owned()))
        .unwrap_or_default())
}

/// The redacted last lines of the bad container. None when they cannot be read in time: a
/// failed read never holds the rollback back.
async fn last_lines<E: std::fmt::Display>(
    read: impl Future<Output = Result<String, E>>,
    env: &[(String, String)],
) -> Option<String> {
    match tokio::time::timeout(LOG_TIMEOUT, read).await {
        Ok(Ok(logs)) => Some(deploy_flow::redact(&logs, env)),
        Ok(Err(e)) => {
            tracing::warn!("auto rollback: logs of the bad container not read: {e}");
            None
        }
        Err(_) => {
            tracing::warn!("auto rollback: reading the logs of the bad container timed out");
            None
        }
    }
}

#[expect(
    clippy::too_many_lines,
    clippy::cognitive_complexity,
    reason = "the steps of one operation, each failure handled where it happens"
)]
async fn roll_back(
    st: &AppState,
    app: AppRecord,
    dep: Uuid,
    (bad_digest, container): (&str, &str),
    target: DeploymentRow,
    (failed, total): (usize, usize),
    w: &Watch,
) {
    let resource = format!("app:{}", app.id);
    let reason = serde_json::json!({
        "deployment": dep, "digest": bad_digest, "back_to": target.digest, "reason": "health",
        "failed": failed, "total": total, "fail_percent": w.fail_percent,
    });
    let (digest, server) = match (
        Digest::parse(&target.digest),
        store::get_server(&st.pool, app.server_id).await,
    ) {
        (Ok(d), Ok(Some(s))) => (d, s),
        other => {
            tracing::error!("auto rollback of app {} cannot start: {other:?}", app.id);
            audit(
                st,
                None,
                actions::AUTO_ROLLBACK,
                &resource,
                Outcome::Failure,
                reason,
            )
            .await;
            return;
        }
    };
    // Read again right before the rollback is reserved: if the app moved on to another
    // container meanwhile, this watch has nothing to undo. A deploy that is only starting
    // is refused as busy by the reservation itself.
    match apps::get_app(&st.pool, app.id).await {
        Ok(Some(now)) if still_current(&now, container) => {}
        _ => return,
    }
    // The deploy id is the idempotency key: one version can cause one automatic rollback.
    let key = format!("auto-{dep}");
    match apps::begin_rollback(
        &st.pool,
        app.id,
        digest.as_str(),
        &key,
        Uuid::nil(),
        target.id,
    )
    .await
    {
        Ok(Begin::Started(rb)) => {
            let mut detail = reason;
            detail["rollback"] = serde_json::json!(rb);
            audit(
                st,
                None,
                actions::AUTO_ROLLBACK,
                &resource,
                Outcome::Success,
                detail,
            )
            .await;
            let env = apps::open_env(&st.vault, app.id, &app.env_enc);
            // The rollback removes the bad container, and with it the only trace of why it
            // failed. Without the env the secrets in its output cannot be blanked, so then
            // nothing is kept.
            match &env {
                Ok(env) => {
                    let docker = st.docker(&server);
                    if let Some(logs) = last_lines(docker.logs(container, LOG_TAIL), env).await
                        && let Err(e) = apps::save_deployment_logs(&st.pool, dep, &logs).await
                    {
                        tracing::error!("auto rollback of app {}: logs not saved: {e}", app.id);
                    }
                }
                Err(e) => tracing::error!(
                    "auto rollback of app {}: logs not kept, the env cannot be opened: {e}",
                    app.id
                ),
            }
            let env = env.unwrap_or_default();
            let done = FailureAlert {
                kind: Kind::AutoRollback,
                app_id: app.id,
                app: app.name.clone(),
                server: server.name.clone(),
                digest: bad_digest.to_owned(),
                code: "health_failed".to_owned(),
                error: format!(
                    "{failed} of {total} health probes failed; back to {}",
                    target.digest
                ),
            };
            let job = Job {
                app,
                server,
                dep: rb,
                digest,
                actor: None,
                rollback_of: Some(target.id),
            };
            // The mail says the app is back only once it is: a rollback that failed has its
            // own failure mail from `run_job`, which this one must not use up. The answer of
            // `run_job` itself is used, so no further read can lose the mail.
            if run_job(st.clone(), job).await {
                alerts::spawn_failure(st, done, env);
            }
        }
        // Another deploy holds the app, or this one already rolled back: nothing to do.
        Ok(_) => {
            audit(
                st,
                None,
                actions::AUTO_ROLLBACK,
                &resource,
                Outcome::Denied,
                reason,
            )
            .await;
        }
        Err(e) => {
            tracing::error!("auto rollback of app {} not started: {e}", app.id);
            audit(
                st,
                None,
                actions::AUTO_ROLLBACK,
                &resource,
                Outcome::Failure,
                reason,
            )
            .await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn the_kept_lines_are_redacted_and_a_failed_read_keeps_nothing() {
        let env = [("KEY".to_owned(), "s3cret-value".to_owned())];
        let read = async { Ok::<_, String>("boot\ntoken=s3cret-value".to_owned()) };
        assert_eq!(
            last_lines(read, &env).await.as_deref(),
            Some("boot\ntoken=[redacted]")
        );
        let failed = async { Err::<String, _>("no such container".to_owned()) };
        assert_eq!(last_lines(failed, &env).await, None);
    }

    fn form(enabled: &str, watch: &str, percent: &str) -> WatchForm {
        WatchForm {
            enabled: enabled.into(),
            watch: watch.into(),
            percent: percent.into(),
        }
    }

    #[test]
    fn a_watch_belongs_to_the_container_it_started_with() {
        let mut app = AppRecord {
            id: Uuid::nil(),
            name: "web".into(),
            server_id: Uuid::nil(),
            server_name: String::new(),
            image_repo: String::new(),
            pinned_digest: String::new(),
            internal_port: 80,
            health_path: "/".into(),
            env_enc: Vec::new(),
            current_container: Some("qalaa-web-1".into()),
        };
        assert!(still_current(&app, "qalaa-web-1"));
        // The same image deployed again runs in another container: the old watch stops.
        app.current_container = Some("qalaa-web-2".into());
        assert!(!still_current(&app, "qalaa-web-1"));
        app.current_container = None;
        assert!(!still_current(&app, "qalaa-web-1"));
    }

    #[test]
    fn the_form_becomes_the_settings() {
        let w = validate(&form("on", " 600 ", "30")).unwrap();
        assert_eq!(
            w,
            Watch {
                enabled: true,
                watch_secs: 600,
                fail_percent: 30
            }
        );
        assert!(!validate(&form("", "300", "50")).unwrap().enabled);
    }

    #[test]
    fn bad_input_is_refused_with_the_matching_key() {
        assert_eq!(
            validate(&form("on", "5", "50")).unwrap_err(),
            "autorollback.invalid.watch"
        );
        assert_eq!(
            validate(&form("on", "300", "0")).unwrap_err(),
            "autorollback.invalid.percent"
        );
    }
}
