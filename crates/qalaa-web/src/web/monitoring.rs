//! The monitoring pages: the overview with live values and sparklines, the rules editor
//! and the alert history. Everyone signed in reads; the Owner and Admin change rules.

use std::collections::HashMap;

use axum::Form;
use axum::extract::{Extension, Path, State};
use axum::http::StatusCode;
use axum::response::Response;
use qalaa_core::apps::{self, AppRecord};
use qalaa_core::audit::Outcome;
use qalaa_core::auth::policy::{self, Action};
use qalaa_core::i18n::{Locale, t};
use qalaa_core::monitor::RULE_METRICS;
use qalaa_core::monitor::mutes::{self, Mute};
use qalaa_core::monitor::rules::{Rule, RuleForm, validate_rule};
use qalaa_core::monitor::store::{self as mstore, Latest};
use qalaa_core::store::{self, ServerRecord};
use uuid::Uuid;

use super::actions;
use super::common::{audit, authorize, internal, nav, not_found, who};
use super::confirm;
use super::ctx::Ctx;
use super::deploy::refused;
use super::html::{
    alert, err_attrs, err_msg, esc, form, hidden, latest_note, page, redirect, submit,
    submit_danger, time,
};
use super::monitor_worker::{end_alerts, retire_rule};
use super::sparkline::sparkline;
use super::state::AppState;

/// Samples older than this are not shown as current.
const FRESH_SECS: f64 = 180.0;
const SPARK_SECS: i64 = 3 * 3600;

type LatestMap = HashMap<(String, String), Latest>;

fn pct(l: Option<&Latest>) -> String {
    match l.filter(|l| l.age_secs <= FRESH_SECS) {
        Some(l) => format!("{:.0}%", l.value),
        None => "-".to_owned(),
    }
}

fn num(l: Option<&Latest>, digits: usize) -> String {
    match l.filter(|l| l.age_secs <= FRESH_SECS) {
        Some(l) => format!("{:.digits$}", l.value),
        None => "-".to_owned(),
    }
}

fn at<'a>(m: &'a LatestMap, target: &str, metric: &str) -> Option<&'a Latest> {
    m.get(&(target.to_owned(), metric.to_owned()))
}

fn links(l: Locale) -> String {
    format!(
        "<p><a href=\"/monitoring\">{}</a> <a href=\"/monitoring/rules\">{}</a> <a href=\"/monitoring/history\">{}</a> <a href=\"/monitoring/usage\">{}</a> <a href=\"/status\">{}</a></p>",
        esc(&t(l, "monitoring.title")),
        esc(&t(l, "monitoring.rules")),
        esc(&t(l, "monitoring.history")),
        esc(&t(l, "usage.ranking")),
        esc(&t(l, "status.title")),
    )
}

fn row(cells: &[String]) -> String {
    let inner: String = cells.iter().map(|c| format!("<td>{c}</td>")).collect();
    format!("<tr>{inner}</tr>")
}

fn head(l: Locale, keys: &[&str]) -> String {
    let inner: String = keys
        .iter()
        .map(|k| format!("<th scope=\"col\">{}</th>", esc(&t(l, k))))
        .collect();
    format!("<tr>{inner}</tr>")
}

// ---- overview --------------------------------------------------------------

fn server_status(l: Locale, m: &LatestMap, target: &str) -> String {
    let key = match at(m, target, "server_up").filter(|u| u.age_secs <= FRESH_SECS) {
        Some(u) if u.value >= 1.0 => "monitoring.status.up",
        Some(_) => "monitoring.status.down",
        None => "monitoring.status.nodata",
    };
    esc(&t(l, key))
}

/// The names that follow `prefix` in the targets of `m`, in order.
fn names_after(m: &LatestMap, prefix: &str) -> Vec<String> {
    let set: std::collections::BTreeSet<String> = m
        .keys()
        .filter_map(|(target, _)| target.strip_prefix(prefix).map(str::to_owned))
        .collect();
    set.into_iter().collect()
}

/// Like `names_after`, but only the names seen in the newest round of samples. One round
/// is written in one statement, so its rows share a time. A container removed by a deploy
/// or rollback keeps its older rows for minutes and must not be listed as present.
fn names_in_latest_round(m: &LatestMap, prefix: &str) -> Vec<String> {
    let mut age: HashMap<&str, f64> = HashMap::new();
    for ((target, _), l) in m {
        if let Some(name) = target.strip_prefix(prefix) {
            let e = age.entry(name).or_insert(l.age_secs);
            *e = e.min(l.age_secs);
        }
    }
    let newest = age.values().copied().fold(f64::INFINITY, f64::min);
    let mut names: Vec<String> = age
        .into_iter()
        .filter(|(_, a)| *a <= newest + 1.0)
        .map(|(n, _)| n.to_owned())
        .collect();
    names.sort();
    names
}

fn server_section(
    l: Locale,
    s: &ServerRecord,
    apps: &[AppRecord],
    m: &LatestMap,
    series: &HashMap<(String, String), Vec<f64>>,
) -> String {
    let target = format!("server:{}", s.id);
    let spark = |metric: &str| {
        let v = series
            .get(&(target.clone(), metric.to_owned()))
            .map_or(&[][..], Vec::as_slice);
        sparkline(l, v, 100.0, &t(l, &format!("metric.{metric}")))
    };
    let mut out = format!(
        "<section><h2>{} <small>({})</small></h2><table>{}",
        esc(&s.name),
        server_status(l, m, &target),
        head(
            l,
            &[
                "monitoring.col.metric",
                "monitoring.col.now",
                "monitoring.col.trend"
            ]
        ),
    );
    out.push_str(&row(&[
        esc(&t(l, "metric.cpu_pct")),
        pct(at(m, &target, "cpu_pct")),
        spark("cpu_pct"),
    ]));
    out.push_str(&row(&[
        esc(&t(l, "metric.mem_pct")),
        pct(at(m, &target, "mem_pct")),
        spark("mem_pct"),
    ]));
    out.push_str(&row(&[
        esc(&t(l, "metric.load1")),
        num(at(m, &target, "load1"), 2),
        String::new(),
    ]));
    if at(m, &target, "load_per_core").is_some() {
        out.push_str(&row(&[
            esc(&t(l, "metric.load_per_core")),
            num(at(m, &target, "load_per_core"), 2),
            String::new(),
        ]));
    }
    for mount in names_after(m, &format!("{target}/disk:")) {
        let tg = format!("{target}/disk:{mount}");
        out.push_str(&row(&[
            format!(
                "{} <code>{}</code>",
                esc(&t(l, "metric.disk_pct")),
                esc(&mount)
            ),
            pct(at(m, &tg, "disk_pct")),
            String::new(),
        ]));
        // Shown only for a mount that reports inode counts.
        if at(m, &tg, "inode_pct").is_some() {
            out.push_str(&row(&[
                format!(
                    "{} <code>{}</code>",
                    esc(&t(l, "metric.inode_pct")),
                    esc(&mount)
                ),
                pct(at(m, &tg, "inode_pct")),
                String::new(),
            ]));
        }
    }
    for host in names_after(m, &format!("{target}/tls:")) {
        let tg = format!("{target}/tls:{host}");
        out.push_str(&row(&[
            format!(
                "{} <code>{}</code>",
                esc(&t(l, "metric.tls_days_left")),
                esc(&host)
            ),
            num(at(m, &tg, "tls_days_left"), 0),
            String::new(),
        ]));
    }
    out.push_str("</table>");

    let prefix = format!("container:{}/", s.id);
    let containers = names_in_latest_round(m, &prefix);
    if !containers.is_empty() {
        out.push_str(&format!(
            "<h3>{}</h3><table>{}",
            esc(&t(l, "monitoring.containers")),
            head(
                l,
                &[
                    "monitoring.col.name",
                    "monitoring.col.state",
                    "metric.container_cpu_pct",
                    "metric.container_mem_pct",
                    "monitoring.col.restarts",
                ]
            )
        ));
        for name in containers {
            let tg = format!("{prefix}{name}");
            let state = match at(m, &tg, "container_running").filter(|r| r.age_secs <= FRESH_SECS) {
                Some(r) if r.value >= 1.0 => t(l, "monitoring.state.running"),
                Some(_) => t(l, "monitoring.state.stopped"),
                None => "-".to_owned(),
            };
            out.push_str(&row(&[
                format!("<code>{}</code>", esc(&name)),
                esc(&state),
                pct(at(m, &tg, "container_cpu_pct")),
                pct(at(m, &tg, "container_mem_pct")),
                num(at(m, &tg, "container_restart_count"), 0),
            ]));
        }
        out.push_str("</table>");
    }

    let mine: Vec<&AppRecord> = apps.iter().filter(|a| a.server_id == s.id).collect();
    if !mine.is_empty() {
        out.push_str(&format!(
            "<h3>{}</h3><table>{}",
            esc(&t(l, "monitoring.apps")),
            head(l, &["monitoring.col.name", "monitoring.col.health"])
        ));
        for a in mine {
            let health = match at(m, &format!("app:{}", a.id), "app_health_ok")
                .filter(|h| h.age_secs <= FRESH_SECS)
            {
                Some(h) if h.value >= 1.0 => t(l, "monitoring.health.ok"),
                Some(_) => t(l, "monitoring.health.failing"),
                None => "-".to_owned(),
            };
            out.push_str(&row(&[
                format!("<a href=\"/apps/{}\">{}</a>", a.id, esc(&a.name)),
                esc(&health),
            ]));
        }
        out.push_str("</table>");
    }
    out.push_str("</section>");
    out
}

/// Past this without a finished reading the page warns that the monitor has stopped.
const STALLED_SECS: i64 = 300;

/// The mutes in force, the apps in maintenance, and for those who may, the form to mute.
fn mutes_section(
    cx: &Ctx,
    mutes: &[Mute],
    maintenance: &[Uuid],
    servers: &[ServerRecord],
    apps: &[AppRecord],
) -> String {
    let l = cx.locale;
    let manage = cx
        .session
        .as_ref()
        .is_some_and(|a| policy::allowed(a.info.role, Action::ManageMonitoring));
    let server_name = |id: Uuid| {
        let name = servers.iter().find(|s| s.id == id).map(|s| s.name.as_str());
        format!(
            "{}: {}",
            t(l, "monitoring.scope.server"),
            name.unwrap_or("-")
        )
    };
    let app_name = |id: Uuid| {
        let name = apps.iter().find(|a| a.id == id).map(|a| a.name.as_str());
        format!("{}: {}", t(l, "monitoring.scope.app"), name.unwrap_or("-"))
    };
    let mut out = format!(
        "<h2>{}</h2><p>{}</p>",
        esc(&t(l, "monitoring.mute.title")),
        esc(&t(l, "monitoring.mute.intro"))
    );
    for m in mutes {
        let name = match (m.server_id, m.app_id) {
            (Some(s), _) => server_name(s),
            (_, a) => app_name(a.unwrap_or_default()),
        };
        out.push_str(&format!(
            "<p role=\"status\">{} - {} <span dir=\"ltr\">{}</span></p>",
            esc(&name),
            esc(&t(l, "monitoring.mute.until")),
            esc(&utc_text(m.until)),
        ));
        if manage {
            out.push_str(&form(
                &format!("/monitoring/mutes/{}/delete", m.id),
                &cx.csrf,
                &submit(l, "monitoring.mute.end"),
            ));
        }
    }
    for a in apps.iter().filter(|a| maintenance.contains(&a.id)) {
        out.push_str(&format!(
            "<p role=\"status\">{} - {}</p>",
            esc(&app_name(a.id)),
            esc(&t(l, "monitoring.mute.maintenance"))
        ));
    }
    if !manage || (servers.is_empty() && apps.is_empty()) {
        return out;
    }
    let targets: Vec<(String, String)> = servers
        .iter()
        .map(|s| (format!("server:{}", s.id), server_name(s.id)))
        .chain(
            apps.iter()
                .map(|a| (format!("app:{}", a.id), app_name(a.id))),
        )
        .collect();
    let lengths: Vec<(String, String)> = mutes::MINUTES
        .iter()
        .map(|m| (m.to_string(), t(l, &format!("monitoring.mute.minutes.{m}"))))
        .collect();
    let inner = format!(
        "{}{}{}",
        labelled(l, "monitoring.form.scope", &select("target", &targets, "")),
        labelled(
            l,
            "monitoring.mute.length",
            &select("minutes", &lengths, "60")
        ),
        submit(l, "monitoring.mute.add"),
    );
    out.push_str(&form("/monitoring/mutes", &cx.csrf, &inner));
    out
}

#[derive(serde::Deserialize)]
pub struct MuteForm {
    /// `server:<uuid>` or `app:<uuid>`.
    target: String,
    minutes: i64,
}

pub async fn mute_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Form(f): Form<MuteForm>,
) -> Response {
    let a = match authorize(&st, &cx, Action::ManageMonitoring, "monitoring").await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let id_after = |prefix| {
        f.target
            .strip_prefix(prefix)
            .and_then(|s| s.parse::<Uuid>().ok())
    };
    let (server, app) = (id_after("server:"), id_after("app:"));
    if (server.is_none() && app.is_none()) || !mutes::MINUTES.contains(&f.minutes) {
        return not_found(cx.locale);
    }
    match mutes::add(&st.pool, server, app, f.minutes).await {
        Ok(Some(id)) => {
            audit(
                &st,
                who(a),
                actions::MONITOR_MUTE,
                &f.target,
                Outcome::Success,
                serde_json::json!({ "mute": id, "minutes": f.minutes }),
            )
            .await;
            redirect("/monitoring")
        }
        Ok(None) => not_found(cx.locale),
        Err(e) => {
            tracing::error!("mute not added: {e}");
            internal(cx.locale)
        }
    }
}

pub async fn unmute_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path(id): Path<Uuid>,
) -> Response {
    let a = match authorize(&st, &cx, Action::ManageMonitoring, "monitoring").await {
        Ok(a) => a,
        Err(r) => return r,
    };
    match mutes::remove(&st.pool, id).await {
        Ok(true) => {
            audit(
                &st,
                who(a),
                actions::MONITOR_UNMUTE,
                &format!("alert-mute:{id}"),
                Outcome::Success,
                serde_json::json!({}),
            )
            .await;
            redirect("/monitoring")
        }
        Ok(false) => not_found(cx.locale),
        Err(e) => {
            tracing::error!("mute not removed: {e}");
            internal(cx.locale)
        }
    }
}

pub async fn overview_get(State(st): State<AppState>, Extension(cx): Extension<Ctx>) -> Response {
    if let Err(r) = authorize(&st, &cx, Action::ViewMonitoring, "monitoring").await {
        return r;
    }
    let l = cx.locale;
    let loaded = tokio::try_join!(
        async { store::list_server_records(&st.pool).await },
        async { apps::list_apps(&st.pool).await },
        async { mstore::latest(&st.pool).await },
        async { mstore::firing_targets(&st.pool).await },
    );
    let (servers, apps, latest, firing) = match loaded {
        Ok(v) => v,
        Err(e) => {
            tracing::error!("monitoring overview failed: {e}");
            return internal(l);
        }
    };
    let targets: Vec<String> = servers.iter().map(|s| format!("server:{}", s.id)).collect();
    let series = mstore::series(&st.pool, &targets, &["cpu_pct", "mem_pct"], SPARK_SECS)
        .await
        .unwrap_or_else(|e| {
            tracing::error!("monitoring series failed: {e}");
            HashMap::new()
        });
    let m: LatestMap = latest
        .into_iter()
        .map(|x| ((x.target.clone(), x.metric.clone()), x))
        .collect();

    let mut body = links(l);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(0));
    if st.monitor_age(now).is_some_and(|age| age > STALLED_SECS) {
        body.push_str(&format!(
            "<p role=\"alert\" class=\"err\">{}</p>",
            esc(&t(l, "monitoring.stalled"))
        ));
    }
    if firing.is_empty() {
        body.push_str(&format!("<p>{}</p>", esc(&t(l, "monitoring.firing.none"))));
    } else {
        body.push_str(&format!(
            "<p role=\"alert\" class=\"err\"><a href=\"/monitoring/history\">{}: {}</a></p>",
            esc(&t(l, "monitoring.firing.some")),
            firing.len()
        ));
    }
    if servers.is_empty() {
        body.push_str(&format!("<p>{}</p>", esc(&t(l, "monitoring.no_servers"))));
    }
    for s in &servers {
        body.push_str(&server_section(l, s, &apps, &m, &series));
    }
    match tokio::try_join!(mutes::list(&st.pool), mutes::in_maintenance(&st.pool)) {
        Ok((list, held)) => body.push_str(&mutes_section(&cx, &list, &held, &servers, &apps)),
        Err(e) => tracing::error!("mutes not read: {e}"),
    }
    page(l, StatusCode::OK, "monitoring.title", &nav(&cx), &body)
}

// ---- rules -----------------------------------------------------------------

fn select(name: &str, options: &[(String, String)], chosen: &str) -> String {
    let opts: String = options
        .iter()
        .map(|(v, label)| {
            format!(
                "<option value=\"{}\"{}>{}</option>",
                esc(v),
                if v == chosen { " selected" } else { "" },
                esc(label)
            )
        })
        .collect();
    format!("<select name=\"{}\">{opts}</select>", esc(name))
}

fn labelled(l: Locale, key: &str, control: &str) -> String {
    format!("<p><label>{}<br>{control}</label></p>", esc(&t(l, key)))
}

/// Like `labelled`, for a control named `name` that owns the error key `own`. When the form
/// failed with that key the control is marked invalid and a message follows it. `control` is
/// one of our own elements, so its first `>` closes the opening tag.
fn labelled_err(
    l: Locale,
    key: &str,
    name: &str,
    control: &str,
    own: &str,
    error: Option<&str>,
) -> String {
    if error != Some(own) {
        return labelled(l, key, control);
    }
    let marked = control.replacen('>', &format!("{}>", err_attrs(name)), 1);
    format!(
        "<p><label>{}<br>{marked}</label>{}</p>",
        esc(&t(l, key)),
        err_msg(l, name, own)
    )
}

fn number_input(name: &str, value: &str, step: &str) -> String {
    format!(
        "<input type=\"number\" name=\"{}\" value=\"{}\" step=\"{step}\" required>",
        esc(name),
        esc(value)
    )
}

fn scope_label(l: Locale, r: &Rule, servers: &[ServerRecord], apps: &[AppRecord]) -> String {
    if let Some(id) = r.server_id {
        let name = servers
            .iter()
            .find(|s| s.id == id)
            .map_or_else(|| id.to_string(), |s| s.name.clone());
        return format!("{}: {name}", t(l, "monitoring.scope.server"));
    }
    if let Some(id) = r.app_id {
        let name = apps
            .iter()
            .find(|a| a.id == id)
            .map_or_else(|| id.to_string(), |a| a.name.clone());
        return format!("{}: {name}", t(l, "monitoring.scope.app"));
    }
    t(l, "monitoring.scope.all")
}

fn minutes_text(secs: i64) -> String {
    format!("{}", secs / 60)
}

fn rule_form_html(
    cx: &Ctx,
    servers: &[ServerRecord],
    apps: &[AppRecord],
    error: Option<&str>,
) -> String {
    let l = cx.locale;
    let metrics: Vec<(String, String)> = RULE_METRICS
        .iter()
        .map(|m| ((*m).to_owned(), t(l, &format!("metric.{m}"))))
        .collect();
    let ops = vec![
        ("gt".to_owned(), t(l, "monitoring.op.gt")),
        ("lt".to_owned(), t(l, "monitoring.op.lt")),
    ];
    let sev = vec![
        ("warning".to_owned(), t(l, "severity.warning")),
        ("critical".to_owned(), t(l, "severity.critical")),
    ];
    let mut scopes = vec![("all".to_owned(), t(l, "monitoring.scope.all"))];
    scopes.extend(servers.iter().map(|s| {
        (
            format!("server:{}", s.id),
            format!("{}: {}", t(l, "monitoring.scope.server"), s.name),
        )
    }));
    scopes.extend(apps.iter().map(|a| {
        (
            format!("app:{}", a.id),
            format!("{}: {}", t(l, "monitoring.scope.app"), a.name),
        )
    }));
    let inner = format!(
        "{}{}{}{}{}{}{}{}{}",
        error.map(|k| alert(l, k)).unwrap_or_default(),
        labelled_err(
            l,
            "monitoring.form.metric",
            "metric",
            &select("metric", &metrics, "cpu_pct"),
            "monitoring.invalid.metric",
            error
        ),
        labelled_err(
            l,
            "monitoring.form.op",
            "op",
            &select("op", &ops, "gt"),
            "monitoring.invalid.op",
            error
        ),
        labelled_err(
            l,
            "monitoring.form.threshold",
            "threshold",
            &number_input("threshold", "90", "any"),
            "monitoring.invalid.threshold",
            error
        ),
        labelled_err(
            l,
            "monitoring.form.for",
            "for_minutes",
            &number_input("for_minutes", "5", "1"),
            "monitoring.invalid.duration",
            error
        ),
        labelled_err(
            l,
            "monitoring.form.severity",
            "severity",
            &select("severity", &sev, "warning"),
            "monitoring.invalid.severity",
            error
        ),
        labelled_err(
            l,
            "monitoring.form.cooldown",
            "cooldown_minutes",
            &number_input("cooldown_minutes", "30", "1"),
            "monitoring.invalid.cooldown",
            error
        ),
        labelled_err(
            l,
            "monitoring.form.scope",
            "scope",
            &select("scope", &scopes, "all"),
            "monitoring.invalid.scope",
            error
        ),
        submit(l, "monitoring.form.add"),
    );
    format!(
        "<h2>{}</h2>{}",
        esc(&t(l, "monitoring.form.title")),
        form("/monitoring/rules", &cx.csrf, &inner)
    )
}

async fn rules_page(
    st: &AppState,
    cx: &Ctx,
    status: StatusCode,
    can_manage: bool,
    error: Option<&str>,
) -> Response {
    let l = cx.locale;
    let loaded = tokio::try_join!(
        async { mstore::list_rules(&st.pool).await },
        async { store::list_server_records(&st.pool).await },
        async { apps::list_apps(&st.pool).await },
    );
    let (rules, servers, apps) = match loaded {
        Ok(v) => v,
        Err(e) => {
            tracing::error!("rules page failed: {e}");
            return internal(l);
        }
    };
    let mut body = format!(
        "{}<p>{}</p><table>{}",
        links(l),
        esc(&t(l, "monitoring.rules.intro")),
        head(
            l,
            &[
                "monitoring.col.metric",
                "monitoring.col.condition",
                "monitoring.col.for",
                "monitoring.col.severity",
                "monitoring.col.cooldown",
                "monitoring.col.scope",
                "monitoring.col.enabled",
                "monitoring.col.actions",
            ]
        )
    );
    for r in &rules {
        let actions = if can_manage {
            let toggle = form(
                &format!("/monitoring/rules/{}/toggle", r.id),
                &cx.csrf,
                &format!(
                    "{}{}",
                    hidden("on", if r.enabled { "0" } else { "1" }),
                    submit(
                        l,
                        if r.enabled {
                            "monitoring.rule.disable"
                        } else {
                            "monitoring.rule.enable"
                        }
                    )
                ),
            );
            let del = form(
                &format!("/monitoring/rules/{}/delete", r.id),
                &cx.csrf,
                &submit_danger(l, "monitoring.rule.delete"),
            );
            format!("{toggle}{del}")
        } else {
            String::new()
        };
        body.push_str(&row(&[
            esc(&t(l, &format!("metric.{}", r.metric))),
            format!(
                "{} {}",
                esc(&t(l, &format!("monitoring.op.{}", r.op.as_str()))),
                r.threshold
            ),
            esc(&minutes_text(r.for_secs)),
            esc(&t(l, &format!("severity.{}", r.severity.as_str()))),
            esc(&minutes_text(r.cooldown_secs)),
            esc(&scope_label(l, r, &servers, &apps)),
            esc(&t(
                l,
                if r.enabled {
                    "monitoring.yes"
                } else {
                    "monitoring.no"
                },
            )),
            actions,
        ]));
    }
    body.push_str("</table>");
    if can_manage {
        body.push_str(&rule_form_html(cx, &servers, &apps, error));
    }
    page(l, status, "monitoring.rules", &nav(cx), &body)
}

pub async fn rules_get(State(st): State<AppState>, Extension(cx): Extension<Ctx>) -> Response {
    let a = match authorize(&st, &cx, Action::ViewMonitoring, "monitoring").await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let can = policy::allowed(a.info.role, Action::ManageMonitoring);
    rules_page(&st, &cx, StatusCode::OK, can, None).await
}

pub async fn rules_add_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Form(f): Form<RuleForm>,
) -> Response {
    let a = match authorize(&st, &cx, Action::ManageMonitoring, "monitoring").await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let rule = match validate_rule(&f) {
        Ok(r) => r,
        Err(e) => {
            return rules_page(
                &st,
                &cx,
                StatusCode::UNPROCESSABLE_ENTITY,
                true,
                Some(e.key()),
            )
            .await;
        }
    };
    match mstore::add_rule(&st.pool, &rule).await {
        Ok(Some(id)) => {
            audit(
                &st,
                who(a),
                actions::MONITOR_RULE_ADD,
                &format!("alert-rule:{id}"),
                Outcome::Success,
                serde_json::json!({
                    "metric": rule.metric,
                    "op": rule.op.as_str(),
                    "threshold": rule.threshold,
                    "for_secs": rule.for_secs,
                    "severity": rule.severity.as_str(),
                    "server": rule.server_id,
                    "app": rule.app_id,
                }),
            )
            .await;
            redirect("/monitoring/rules")
        }
        Ok(None) => {
            rules_page(
                &st,
                &cx,
                StatusCode::UNPROCESSABLE_ENTITY,
                true,
                Some("monitoring.invalid.scope"),
            )
            .await
        }
        Err(e) => {
            tracing::error!("rule not added: {e}");
            internal(cx.locale)
        }
    }
}

#[derive(serde::Deserialize)]
pub struct ToggleForm {
    on: String,
}

pub async fn rule_toggle_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path(id): Path<Uuid>,
    Form(f): Form<ToggleForm>,
) -> Response {
    let a = match authorize(&st, &cx, Action::ManageMonitoring, "monitoring").await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let on = f.on == "1";
    match mstore::set_rule_enabled(&st.pool, id, on).await {
        Ok(true) => {
            if !on {
                end_alerts(&st, |rule, _, _| {
                    (rule == id).then_some("the rule was switched off")
                })
                .await;
                if let Err(e) = mstore::forget_breaches(&st.pool, id).await {
                    tracing::error!("breaches of a switched off rule not cleared: {e}");
                }
            }
            audit(
                &st,
                who(a),
                actions::MONITOR_RULE_TOGGLE,
                &format!("alert-rule:{id}"),
                Outcome::Success,
                serde_json::json!({ "enabled": on }),
            )
            .await;
            redirect("/monitoring/rules")
        }
        Ok(false) => not_found(cx.locale),
        Err(e) => {
            tracing::error!("rule not toggled: {e}");
            internal(cx.locale)
        }
    }
}

pub async fn rule_delete_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path(id): Path<Uuid>,
) -> Response {
    let a = match authorize(&st, &cx, Action::ManageMonitoring, "monitoring").await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let rules = match mstore::list_rules(&st.pool).await {
        Ok(v) => v,
        Err(e) => {
            tracing::error!("alert rules not read: {e}");
            return internal(cx.locale);
        }
    };
    let Some(rule) = rules.into_iter().find(|r| r.id == id) else {
        return refused(&cx, StatusCode::NOT_FOUND, "error.not_found");
    };
    let name = format!(
        "{} {} {}",
        t(cx.locale, &format!("metric.{}", rule.metric)),
        t(cx.locale, &format!("monitoring.op.{}", rule.op.as_str())),
        rule.threshold
    );
    if let Some(r) = confirm::ask(
        &cx,
        "monitoring.rule.delete",
        &name,
        "confirm.rule",
        "/monitoring/rules",
        &[],
    ) {
        return r;
    }
    // Its alerts end only if it is deleted: one without the other loses or invents a notice.
    let mut ending = match retire_rule(&st, id).await {
        Ok(e) => e,
        Err(e) => {
            tracing::error!("monitoring: alerts of the rule not ended: {e}");
            return internal(cx.locale);
        }
    };
    match mstore::delete_rule(&mut *ending.tx, id).await {
        Ok(true) => {
            if let Err(e) = ending.commit(&st).await {
                tracing::error!("delete rule not committed: {e}");
                return internal(cx.locale);
            }
            audit(
                &st,
                who(a),
                actions::MONITOR_RULE_DELETE,
                &format!("alert-rule:{id}"),
                Outcome::Success,
                serde_json::json!({}),
            )
            .await;
            redirect("/monitoring/rules")
        }
        Ok(false) => refused(&cx, StatusCode::NOT_FOUND, "error.not_found"),
        Err(e) => {
            tracing::error!("rule not deleted: {e}");
            internal(cx.locale)
        }
    }
}

// ---- history ---------------------------------------------------------------

const HISTORY_ROWS: i64 = 200;

/// The stored words, for example `email:ok slack:failed`, as catalog text; a word this panel
/// does not know is shown as is.
fn delivery_text(l: Locale, delivery: &str) -> String {
    let word = |p: &str| {
        let Some((channel, result @ ("ok" | "failed"))) = p.split_once(':') else {
            return p.to_owned();
        };
        let name = match channel {
            "email" | "webhook" | "channels" => t(l, &format!("delivery.via.{channel}")),
            "slack" | "discord" | "telegram" | "ntfy" => t(l, &format!("channel.kind.{channel}")),
            _ => return p.to_owned(),
        };
        format!("{name}: {}", t(l, &format!("delivery.result.{result}")))
    };
    if delivery.is_empty() {
        return "-".to_owned();
    }
    if delivery == mutes::MUTED {
        return t(l, "delivery.muted");
    }
    let words: Vec<String> = delivery.split(' ').map(word).collect();
    words.join(&t(l, "delivery.separator"))
}

/// `2026-12-09 14:03 UTC` from unix seconds, without a date library.
pub fn utc_text(secs: i64) -> String {
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    // Howard Hinnant's civil-from-days.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02} UTC",
        rem / 3600,
        rem % 3600 / 60
    )
}

pub async fn history_get(State(st): State<AppState>, Extension(cx): Extension<Ctx>) -> Response {
    if let Err(r) = authorize(&st, &cx, Action::ViewMonitoring, "monitoring").await {
        return r;
    }
    let l = cx.locale;
    let rows = match mstore::list_history(&st.pool, HISTORY_ROWS).await {
        Ok(r) => r,
        Err(e) => {
            tracing::error!("history failed: {e}");
            return internal(l);
        }
    };
    let mut body = format!(
        "{}<table>{}",
        links(l),
        head(
            l,
            &[
                "monitoring.col.time",
                "monitoring.col.event",
                "monitoring.col.metric",
                "monitoring.col.target",
                "monitoring.col.value",
                "monitoring.col.severity",
                "monitoring.col.delivery",
            ]
        )
    );
    if rows.is_empty() {
        body = format!(
            "{}<p>{}</p>",
            links(l),
            esc(&t(l, "monitoring.history.empty"))
        );
    } else {
        for r in &rows {
            let event = if r.event == "firing" {
                "monitoring.event.firing"
            } else {
                "monitoring.event.resolved"
            };
            body.push_str(&row(&[
                time(&utc_text(r.at)),
                esc(&t(l, event)),
                esc(&t(l, &format!("metric.{}", r.metric))),
                format!("<code>{}</code>", esc(&r.label)),
                r.value.map_or_else(
                    || "-".to_owned(),
                    |v| format!("{v:.1} / {:.1}", r.threshold),
                ),
                esc(&t(l, &format!("severity.{}", r.severity))),
                esc(&delivery_text(l, &r.delivery)),
            ]));
        }
        body.push_str("</table>");
        body.push_str(&latest_note(l, rows.len(), HISTORY_ROWS));
    }
    page(l, StatusCode::OK, "monitoring.history", &nav(&cx), &body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times_are_formatted_from_unix_seconds() {
        assert_eq!(utc_text(0), "1970-01-01 00:00 UTC");
        assert_eq!(utc_text(951_782_400), "2000-02-29 00:00 UTC");
        assert_eq!(utc_text(1_796_825_040), "2026-12-09 14:04 UTC");
        assert_eq!(utc_text(-1), "1969-12-31 23:59 UTC");
    }

    #[test]
    fn a_stale_sample_is_not_shown_as_current() {
        let fresh = Latest {
            target: "t".into(),
            metric: "m".into(),
            value: 41.6,
            age_secs: 30.0,
        };
        let stale = Latest {
            age_secs: 900.0,
            ..fresh.clone()
        };
        assert_eq!(pct(Some(&fresh)), "42%");
        assert_eq!(pct(Some(&stale)), "-");
        assert_eq!(pct(None), "-");
        assert_eq!(num(Some(&fresh), 1), "41.6");
    }

    #[test]
    fn select_marks_the_choice_and_escapes_everything() {
        let s = select(
            "a\"b",
            &[("x".into(), "<X>".into()), ("y".into(), "Y".into())],
            "y",
        );
        assert!(s.contains("name=\"a&quot;b\""));
        assert!(s.contains("&lt;X&gt;") && s.contains("value=\"y\" selected"));
    }

    #[test]
    fn a_rule_error_marks_only_its_own_control() {
        let sel = select("op", &[("gt".into(), "a".into())], "gt");
        let hit = labelled_err(
            Locale::En,
            "monitoring.form.op",
            "op",
            &sel,
            "monitoring.invalid.op",
            Some("monitoring.invalid.op"),
        );
        assert!(
            hit.contains("<select name=\"op\" aria-invalid=\"true\" aria-describedby=\"op-err\">")
        );
        assert!(hit.contains("<span id=\"op-err\""));
        let miss = labelled_err(
            Locale::En,
            "monitoring.form.op",
            "op",
            &sel,
            "monitoring.invalid.op",
            Some("monitoring.invalid.scope"),
        );
        assert_eq!(miss, labelled(Locale::En, "monitoring.form.op", &sel));
    }

    #[test]
    fn names_are_listed_once_in_order() {
        let mk = |tg: &str, m: &str| {
            (
                (tg.to_owned(), m.to_owned()),
                Latest {
                    target: tg.into(),
                    metric: m.into(),
                    value: 1.0,
                    age_secs: 1.0,
                },
            )
        };
        let m: LatestMap = [
            mk("c:1/b", "x"),
            mk("c:1/b", "y"),
            mk("c:1/a", "x"),
            mk("other", "x"),
        ]
        .into();
        assert_eq!(names_after(&m, "c:1/"), ["a", "b"]);
    }

    #[test]
    fn a_container_missing_from_the_newest_round_is_not_listed() {
        let mk = |tg: &str, m: &str, age: f64| {
            (
                (tg.to_owned(), m.to_owned()),
                Latest {
                    target: tg.into(),
                    metric: m.into(),
                    value: 1.0,
                    age_secs: age,
                },
            )
        };
        // Two removed containers last seen 60 s ago, one new one seen now.
        let m: LatestMap = [
            mk("container:1/old-a", "container_running", 60.0),
            mk("container:1/old-b", "container_running", 60.0),
            mk("container:1/new", "container_running", 2.0),
            mk("container:1/new", "container_cpu_pct", 2.0),
            mk("container:2/other", "container_running", 40.0),
        ]
        .into();
        assert_eq!(names_in_latest_round(&m, "container:1/"), ["new"]);
        assert_eq!(names_in_latest_round(&m, "container:2/"), ["other"]);
        assert!(names_in_latest_round(&m, "container:3/").is_empty());
    }

    #[test]
    fn delivery_results_are_words_and_unknown_ones_stay() {
        assert_eq!(
            delivery_text(Locale::En, "email:ok webhook:failed"),
            "Email: sent, Webhook: failed"
        );
        assert_eq!(delivery_text(Locale::En, "sms:ok odd"), "sms:ok, odd");
        assert_eq!(delivery_text(Locale::En, ""), "-");
    }
}
