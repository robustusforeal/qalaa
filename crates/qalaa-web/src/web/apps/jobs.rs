//! Scheduled jobs of an app: a cron expression, a command and a zone. The command runs
//! inside the app's current container through `docker exec ... sh -c '<command>'`, with the
//! command as one quoted argument. Only Owner and Admin see or change jobs: a command may
//! hold secrets and its output may print them, which is why logs are limited the same way.
//! A job never overlaps itself, which the database enforces (see `jobs_store`).

use crate::html;
use crate::web::markup::Markup;
use axum::Form;
use axum::extract::{Extension, Path, State};
use axum::http::StatusCode;
use axum::response::Response;
use qalaa_core::apps::{self, AppRecord};
use qalaa_core::audit::Outcome;
use qalaa_core::auth::policy::Action;
use qalaa_core::i18n::{Locale, t};
use qalaa_core::jobs::store::{self as jobs_store, AddOutcome, JobRow, RunRow};
use qalaa_core::jobs::{self, JobInput};
use serde::Deserialize;
use uuid::Uuid;

use crate::web::actions;
use crate::web::common::{audit, authorize, internal, nav, not_found, who};
use crate::web::confirm;
use crate::web::ctx::Ctx;
use crate::web::deploys::deploy::refused;
use crate::web::html::{
    alert, anchored, app_done, empty_section, esc, field_err, form, form_l, hidden, page, submit,
    submit_danger, submit_quiet, textarea_err, time,
};
use crate::web::monitoring::monitoring_pages::utc_text;
use crate::web::state::AppState;
use qalaa_core::clock::now_secs;

/// Runs shown under each job.
const RUNS_SHOWN: i64 = 5;

#[derive(Deserialize, Default)]
pub struct JobForm {
    name: String,
    cron: String,
    #[serde(default)]
    timezone: String,
    command: String,
}

fn status_label(l: Locale, status: &str) -> Markup {
    let key = match status {
        "succeeded" => "jobs.status.succeeded",
        "failed" => "jobs.status.failed",
        "running" => "jobs.status.running",
        _ => "jobs.status.due",
    };
    esc(&t(l, key))
}

fn run_row(l: Locale, r: &RunRow) -> Markup {
    let exit = r
        .exit_code
        .map_or_else(|| "-".to_owned(), |c| c.to_string());
    let why = r
        .error_code
        .as_deref()
        .map(|c| esc(&t(l, &format!("jobs.code.{c}"))))
        .unwrap_or_default();
    let output = if r.output.is_empty() {
        Markup::default()
    } else {
        html!(
            "<details><summary>{}</summary><pre class=\"mono\" dir=\"ltr\">{}</pre></details>",
            esc(&t(l, "jobs.output")),
            esc(&r.output)
        )
    };
    html!(
        "<tr><td>{}</td><td>{}</td><td>{}</td><td class=\"mono\">{}</td><td>{why}{output}</td></tr>",
        time(&utc_text(r.created_at)),
        esc(&t(l, &format!("jobs.trigger.{}", r.trigger))),
        status_label(l, &r.status),
        esc(&exit),
        why = why,
        output = output,
    )
}

fn job_block(cx: &Ctx, app: Uuid, j: &JobRow, runs: &[RunRow]) -> Markup {
    let l = cx.locale;
    let last = runs.first().map_or_else(
        || esc(&t(l, "jobs.never")),
        |r| {
            html!(
                "{} ({})",
                status_label(l, &r.status),
                time(&utc_text(r.finished_at.unwrap_or(r.created_at)))
            )
        },
    );
    let next = if j.enabled {
        time(&utc_text(j.next_run_at))
    } else {
        esc(&t(l, "jobs.disabled"))
    };
    let post = |tail: &str, inner: &Markup| {
        form(
            &format!("/apps/{app}/jobs/{}/{tail}", j.id),
            &cx.csrf,
            inner,
        )
    };
    let toggle = post(
        "toggle",
        &html!(
            "{}{}",
            hidden("on", if j.enabled { "0" } else { "1" }),
            submit_quiet(
                l,
                if j.enabled {
                    "jobs.disable"
                } else {
                    "jobs.enable"
                }
            )
        ),
    );
    let history = if runs.is_empty() {
        Markup::default()
    } else {
        let rows: Markup = runs.iter().map(|r| run_row(l, r)).collect::<Markup>();
        html!(
            "<details><summary>{}</summary><table><thead><tr><th scope=\"col\">{}</th><th scope=\"col\">{}</th><th scope=\"col\">{}</th>\
             <th scope=\"col\">{}</th><th scope=\"col\"></th></tr></thead><tbody>{rows}</tbody></table></details>",
            esc(&t(l, "jobs.recent")),
            esc(&t(l, "apps.col.time")),
            esc(&t(l, "jobs.col.trigger")),
            esc(&t(l, "apps.col.status")),
            esc(&t(l, "jobs.col.exit")),
            rows = rows,
        )
    };
    html!(
        "<tr><td>{}</td><td class=\"mono\">{} {}</td><td><code>{}</code></td><td>{next}</td><td>{last}</td>\
         <td>{}{toggle}{}</td></tr><tr><td colspan=\"6\">{history}</td></tr>",
        esc(&j.name),
        esc(&j.cron),
        esc(&j.timezone),
        esc(&j.command),
        post("run", &submit_quiet(l, "jobs.run_now")),
        post("delete", &submit_danger(l, "jobs.delete")),
        next = next,
        last = last,
        toggle = toggle,
        history = history,
    )
}

/// The section of the app page. Empty for anyone who may not manage the app.
pub async fn section(st: &AppState, cx: &Ctx, app: &AppRecord, can_manage: bool) -> Markup {
    if !can_manage {
        return Markup::default();
    }
    let l = cx.locale;
    let title = esc(&t(l, "jobs.title"));
    let list = match jobs_store::list_jobs(&st.pool, app.id).await {
        Ok(v) => v,
        Err(e) => {
            tracing::error!("jobs of app {} unavailable: {e}", app.id);
            return html!(
                "<h2>{title}</h2>{}",
                crate::web::html::alert(l, "error.internal"),
                title = title
            );
        }
    };
    let mut blocks = Markup::default();
    for j in &list {
        let runs = jobs_store::list_runs(&st.pool, j.id, RUNS_SHOWN)
            .await
            .unwrap_or_else(|e| {
                tracing::error!("runs of job {} unavailable: {e}", j.id);
                Vec::new()
            });
        blocks.push(job_block(cx, app.id, j, &runs));
    }
    let table = if list.is_empty() {
        empty_section(
            l,
            true,
            "jobs.empty_title",
            "jobs.empty",
            "#add-job",
            "jobs.add",
        )
    } else {
        html!(
            "<table><thead><tr><th scope=\"col\">{}</th><th scope=\"col\">{}</th><th scope=\"col\">{}</th><th scope=\"col\">{}</th><th scope=\"col\">{}</th><th scope=\"col\"></th></tr></thead>\
             <tbody>{blocks}</tbody></table>",
            esc(&t(l, "jobs.col.name")),
            esc(&t(l, "jobs.col.schedule")),
            esc(&t(l, "jobs.col.command")),
            esc(&t(l, "jobs.col.next")),
            esc(&t(l, "jobs.col.last")),
            blocks = blocks,
        )
    };
    let add = add_form(l, &cx.csrf, app.id, &JobForm::default(), None);
    html!(
        "<h2>{title}</h2><p>{}</p>{table}{}",
        esc(&t(l, "jobs.intro")),
        anchored("add-job", &add),
        title = title,
        table = table,
    )
}

/// The new-job form, filled with `v`. `error` is the key of what was wrong with it, shown
/// beside the field it is about.
fn add_form(l: Locale, csrf: &str, app: Uuid, v: &JobForm, error: Option<&str>) -> Markup {
    let at = |part: &str| error.filter(|k| k.ends_with(part));
    let name_err = error.filter(|k| k.ends_with("name") || k.ends_with("duplicate"));
    let timezone = if error.is_none() {
        "UTC"
    } else {
        v.timezone.as_str()
    };
    form_l(
        l,
        &format!("/apps/{app}/jobs"),
        csrf,
        &html!(
            "{}{}{}{}{}",
            field_err(
                l,
                "jobs.field.name",
                "name",
                "text",
                &v.name,
                "required maxlength=\"64\"",
                name_err
            ),
            field_err(
                l,
                "jobs.field.cron",
                "cron",
                "text",
                &v.cron,
                "required maxlength=\"100\" dir=\"ltr\" spellcheck=\"false\" placeholder=\"30 3 * * *\"",
                at("cron")
            ),
            field_err(
                l,
                "jobs.field.timezone",
                "timezone",
                "text",
                timezone,
                "maxlength=\"6\" dir=\"ltr\" spellcheck=\"false\" placeholder=\"UTC\"",
                at("timezone")
            ),
            textarea_err(
                l,
                "jobs.field.command",
                "command",
                &v.command,
                "required maxlength=\"4000\" dir=\"ltr\" spellcheck=\"false\"",
                at("command")
            ),
            submit(l, "jobs.add"),
        ),
    )
}

/// A refused new job: the reason and the form again with what was typed.
fn refused_add(cx: &Ctx, status: StatusCode, app: Uuid, v: &JobForm, key: &str) -> Response {
    let l = cx.locale;
    let form = add_form(l, &cx.csrf, app, v, Some(key));
    let body = html!("{}{form}", alert(l, key), form = form);
    page(l, status, "error.title", &nav(cx), &body)
}

async fn load_app(st: &AppState, cx: &Ctx, id: Uuid) -> Result<AppRecord, Response> {
    match apps::get_app(&st.pool, id).await {
        Ok(Some(a)) => Ok(a),
        Ok(None) => Err(not_found(cx.locale)),
        Err(e) => Err(internal(cx.locale, format_args!("get app failed: {e}"))),
    }
}

pub async fn add_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path(id): Path<Uuid>,
    Form(f): Form<JobForm>,
) -> Response {
    let resource = format!("app:{id}");
    let a = match authorize(&st, &cx, Action::ManageApps, &resource).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let input = JobInput {
        name: f.name.clone(),
        cron: f.cron.clone(),
        timezone: f.timezone.clone(),
        command: jobs::normalize_newlines(&f.command),
    };
    let spec = match jobs::validate(&input, now_secs()) {
        Ok(s) => s,
        Err(k) => return refused_add(&cx, StatusCode::UNPROCESSABLE_ENTITY, id, &f, k),
    };
    if let Err(r) = load_app(&st, &cx, id).await {
        return r;
    }
    match jobs_store::add_job(&st.pool, id, &spec).await {
        Ok(AddOutcome::Added(job)) => {
            // The command is never written to the audit log: it may hold a secret.
            audit(
                &st,
                who(a),
                actions::JOB_ADD,
                &resource,
                Outcome::Success,
                serde_json::json!({
                    "job": job,
                    "name": spec.name,
                    "cron": spec.cron,
                    "timezone": spec.timezone,
                    "command_chars": spec.command.chars().count(),
                }),
            )
            .await;
            app_done(id, "job_added")
        }
        Ok(AddOutcome::NoApp) => not_found(cx.locale),
        Ok(AddOutcome::Duplicate) => {
            refused_add(&cx, StatusCode::CONFLICT, id, &f, "jobs.error.duplicate")
        }
        Ok(AddOutcome::TooMany) => {
            refused_add(&cx, StatusCode::CONFLICT, id, &f, "jobs.error.too_many")
        }
        Err(e) => internal(
            cx.locale,
            format_args!("adding a job to app {id} failed: {e}"),
        ),
    }
}

/// The job, only if it belongs to this app.
async fn load_job(st: &AppState, cx: &Ctx, app: Uuid, job: Uuid) -> Result<JobRow, Response> {
    match jobs_store::get_job(&st.pool, job).await {
        Ok(Some(j)) if j.app_id == app => Ok(j),
        Ok(_) => Err(not_found(cx.locale)),
        Err(e) => Err(internal(cx.locale, format_args!("get job failed: {e}"))),
    }
}

pub async fn run_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path((id, job)): Path<(Uuid, Uuid)>,
) -> Response {
    let resource = format!("app:{id}");
    let a = match authorize(&st, &cx, Action::ManageApps, &resource).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    if let Err(r) = load_job(&st, &cx, id, job).await {
        return r;
    }
    match jobs_store::enqueue_now(&st.pool, id, job, a.info.user_id).await {
        Ok(true) => {
            audit(
                &st,
                who(a),
                actions::JOB_RUN,
                &resource,
                Outcome::Success,
                serde_json::json!({ "job": job }),
            )
            .await;
            st.wake.ops.notify_one();
            app_done(id, "job_queued")
        }
        Ok(false) => refused(&cx, StatusCode::CONFLICT, "jobs.error.busy"),
        Err(e) => internal(cx.locale, format_args!("queueing job {job} failed: {e}")),
    }
}

#[derive(Deserialize)]
pub struct ToggleForm {
    on: String,
}

pub async fn toggle_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path((id, job)): Path<(Uuid, Uuid)>,
    Form(f): Form<ToggleForm>,
) -> Response {
    let resource = format!("app:{id}");
    let a = match authorize(&st, &cx, Action::ManageApps, &resource).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let on = f.on == "1";
    if let Err(r) = load_job(&st, &cx, id, job).await {
        return r;
    }
    match jobs_store::set_enabled(&st.pool, id, job, on, now_secs()).await {
        Ok(true) => {
            audit(
                &st,
                who(a),
                actions::JOB_TOGGLE,
                &resource,
                Outcome::Success,
                serde_json::json!({ "job": job, "enabled": on }),
            )
            .await;
            app_done(id, "job_saved")
        }
        Ok(false) => refused(&cx, StatusCode::UNPROCESSABLE_ENTITY, "jobs.invalid.cron"),
        Err(e) => internal(cx.locale, format_args!("switching job {job} failed: {e}")),
    }
}

pub async fn delete_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path((id, job)): Path<(Uuid, Uuid)>,
) -> Response {
    let resource = format!("app:{id}");
    let a = match authorize(&st, &cx, Action::ManageApps, &resource).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let found = match jobs_store::get_job(&st.pool, job).await {
        Ok(v) => v,
        Err(e) => {
            return internal(cx.locale, format_args!("job not read: {e}"));
        }
    };
    let Some(found) = found.filter(|j| j.app_id == id) else {
        return not_found(cx.locale);
    };
    let back = format!("/apps/{id}");
    if let Some(r) = confirm::ask(&cx, "jobs.delete", &found.name, "confirm.job", &back, &[]) {
        return r;
    }
    match jobs_store::delete_job(&st.pool, id, job).await {
        Ok(true) => {
            audit(
                &st,
                who(a),
                actions::JOB_DELETE,
                &resource,
                Outcome::Success,
                serde_json::json!({ "job": job }),
            )
            .await;
            app_done(id, "job_deleted")
        }
        Ok(false) => not_found(cx.locale),
        Err(e) => internal(cx.locale, format_args!("deleting job {job} failed: {e}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(status: &str, exit: Option<i32>, output: &str, code: Option<&str>) -> RunRow {
        RunRow {
            id: Uuid::nil(),
            status: status.into(),
            trigger: "schedule".into(),
            exit_code: exit,
            output: output.into(),
            error_code: code.map(str::to_owned),
            created_at: 1_767_225_600,
            finished_at: Some(1_767_225_660),
        }
    }

    #[test]
    fn output_and_commands_are_escaped_in_the_page() {
        let r = run("failed", Some(2), "<script>alert(1)</script>", None);
        let h = run_row(Locale::En, &r);
        assert!(h.contains("&lt;script&gt;") && !h.contains("<script>"));
        assert!(h.contains(">2<"), "the exit code is shown");
        let job = JobRow {
            id: Uuid::nil(),
            app_id: Uuid::nil(),
            name: "<b>x</b>".into(),
            cron: "0 3 * * *".into(),
            timezone: "UTC".into(),
            command: "echo \"$(id)\" <x>".into(),
            enabled: true,
            next_run_at: 1_767_225_600,
        };
        let cx = Ctx {
            locale: Locale::En,
            csrf: "tok".into(),
            ip: String::new(),
            side: Default::default(),
            session: None,
        };
        let h = job_block(&cx, Uuid::nil(), &job, &[]);
        assert!(!h.contains("<b>x</b>") && !h.contains("<x>"));
        assert!(h.contains("&lt;x&gt;") && h.contains("name=\"csrf\" value=\"tok\""));
        assert!(h.contains("/run\"") && h.contains("/toggle\"") && h.contains("/delete\""));
    }

    #[test]
    fn a_run_with_an_error_code_shows_the_reason() {
        let h = run_row(Locale::En, &run("failed", None, "", Some("no_container")));
        assert!(h.contains(&*esc(&t(Locale::En, "jobs.code.no_container"))));
        // A missing key would show as itself, so look for the key prefix (built, not a literal).
        assert!(
            !h.contains(&format!("{}.code.", "jobs")),
            "the key must be translated"
        );
    }
}
