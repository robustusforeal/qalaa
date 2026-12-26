//! Outgoing webhooks, the Owner's page and the delivery. An event is posted from its own task,
//! so a slow or dead receiver never delays the request that caused it. Each delivery is one
//! row with its own id: it is retried with a wait between tries (3 attempts), and a failed one
//! can be sent again from the page. The address is checked before every attempt (public
//! addresses only, https only), exactly as for the alert webhook.

use crate::html;
use crate::web::markup::Markup;
use qalaa_core::clock::now_secs;
use std::time::Duration;

use axum::Form;
use axum::extract::{Extension, Path, State};
use axum::http::StatusCode;
use axum::response::Response;
use qalaa_core::audit::Outcome;
use qalaa_core::auth::policy::Action;
use qalaa_core::i18n::{Locale, t};
use qalaa_core::monitor::webhook::{check, sign};
use qalaa_core::outgoing::{self, DeliveryRow, EVENTS, HookConfig, HookView, Job, MAX_ATTEMPTS};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::web::actions;
use crate::web::common::{audit, authorize, internal, nav, not_found, who};
use crate::web::ctx::Ctx;
use crate::web::deploys::deploy::refused;
use crate::web::html::{alert, err_if, esc, field_err, form, page, redirect, time};
use crate::web::monitoring::alerts::one_line;
use crate::web::monitoring::alerts_page::shown_address;
use crate::web::monitoring::monitor_notify::{SystemResolver, new_secret_hex, post_json_status};
use crate::web::monitoring::monitoring_pages::utc_text;
use crate::web::state::AppState;

const HISTORY_ROWS: i64 = 50;

/// The webhook event an audit row stands for, if any.
pub fn event_for(action: &str, outcome: Outcome) -> Option<&'static str> {
    match (action, outcome) {
        (actions::DEPLOY_START, Outcome::Success) => Some(outgoing::DEPLOY_STARTED),
        (actions::DEPLOY_FINISH, Outcome::Success) => Some(outgoing::DEPLOY_FINISHED),
        (actions::DEPLOY_FINISH | actions::STACK_DEPLOY_FINISH, Outcome::Failure) => {
            Some(outgoing::DEPLOY_FAILED)
        }
        (actions::BUILD_FINISH, Outcome::Failure) => Some(outgoing::BUILD_FAILED),
        (actions::AUTO_ROLLBACK, Outcome::Success) => Some(outgoing::DEPLOY_AUTO_ROLLBACK),
        (actions::BACKUP_FINISH, Outcome::Failure) => Some(outgoing::BACKUP_FAILED),
        _ => None,
    }
}

/// The event for an alert on the availability of a server or an app. The measured value
/// decides (1 is up, 0 is down), not whether the rule fired: a rule may also be written to
/// fire while the target is healthy. With no value the alert state is the best guess.
pub fn monitor_event(metric: &str, firing: bool, value: Option<f64>) -> Option<&'static str> {
    if !matches!(metric, "server_up" | "app_health_ok") {
        return None;
    }
    let down = value.map_or(firing, |v| v < 0.5);
    Some(if down {
        outgoing::MONITOR_DOWN
    } else {
        outgoing::MONITOR_UP
    })
}

pub fn outcome_word(o: Outcome) -> &'static str {
    match o {
        Outcome::Success => "success",
        Outcome::Denied => "denied",
        Outcome::Failure => "failure",
    }
}

/// Queues the webhook event an audit row stands for, if any. Every audit writer calls this.
pub fn emit_for_audit(st: &AppState, action: &str, resource: &str, outcome: Outcome, data: Value) {
    if let Some(event) = event_for(action, outcome) {
        emit(st, event, resource.to_owned(), outcome_word(outcome), data);
    }
}

/// What the "send test" button sends. No webhook subscribes to it.
const TEST_EVENT: &str = "webhook.test";

/// Queues `event` for every webhook that listens to it and returns at once.
pub fn emit(
    st: &AppState,
    event: &'static str,
    resource: String,
    outcome: &'static str,
    data: Value,
) {
    let st = st.clone();
    st.tasks.clone().job("webhook delivery", async move {
        let hooks = match outgoing::subscribers(&st.pool, &st.vault, event).await {
            Ok(h) => h,
            Err(e) => return tracing::error!("outgoing webhooks not read: {e}"),
        };
        for hook in hooks {
            let (id, at) = (Uuid::new_v4(), now_secs());
            let body = outgoing::body(event, id, at, &resource, outcome, &data);
            if let Err(e) = outgoing::create_delivery(&st.pool, id, hook.id, event, &body).await {
                tracing::error!("outgoing delivery not recorded: {e}");
                continue;
            }
            let job = Job {
                id,
                webhook: hook.id,
                event: event.to_owned(),
                body,
            };
            st.tasks
                .clone()
                .job("webhook delivery", run(st.clone(), hook, job, 0));
        }
    });
}

/// Picks up the deliveries a stop of the panel left unsent, under the same delivery id and
/// with the tries they have left. Call once at start, before the workers.
pub(in crate::web) async fn resume(st: &AppState) -> Result<(), sqlx::Error> {
    for (job, tried) in outgoing::claim_pending(&st.pool).await? {
        match outgoing::config(&st.pool, &st.vault, job.webhook).await {
            Ok(Some(hook)) => {
                st.tasks
                    .clone()
                    .job("webhook delivery", run(st.clone(), hook, job, tried));
            }
            // The webhook was removed, and its deliveries with it.
            Ok(None) => {}
            Err(e) => {
                tracing::error!("outgoing delivery {} not resumed: {e}", job.id);
                let reason = "settings not read";
                outgoing::record_attempt(&st.pool, job.id, tried, "failed", None, reason).await?;
            }
        }
    }
    Ok(())
}

/// What one attempt came to: ok, the HTTP status if there was an answer, a short reason.
fn judge(res: Result<u16, String>) -> (bool, Option<u16>, String) {
    match res {
        Ok(c) if (200..300).contains(&c) => (true, Some(c), String::new()),
        Ok(c) => (false, Some(c), format!("the receiver answered {c}")),
        Err(e) => (false, None, one_line(&e, 200)),
    }
}

/// The status to store after attempt `done`: `ok`, `pending` while a retry is due, else `failed`.
fn next_status(ok: bool, done: u32, code: Option<u16>) -> &'static str {
    if ok {
        "ok"
    } else if done < MAX_ATTEMPTS && outgoing::retryable(code) {
        "pending"
    } else {
        "failed"
    }
}

/// Runs one delivery to its end: tries, waits, records each try.
#[expect(
    clippy::cognitive_complexity,
    reason = "a linear flow; the logging macros make up much of the score"
)]
async fn run(st: AppState, mut hook: HookConfig, job: Job, tried: u32) {
    // A stop between a last try and its result leaves one more try, not none.
    let mut done = tried.min(MAX_ATTEMPTS - 1);
    loop {
        done += 1;
        let ts = now_secs();
        let headers = [
            ("x-qalaa-event", job.event.clone()),
            ("x-qalaa-timestamp", ts.to_string()),
            ("x-qalaa-delivery", job.id.to_string()),
            ("x-qalaa-signature", sign(&hook.secret, ts, &job.body)),
        ];
        let (ok, code, reason) =
            judge(post_json_status(&hook.url, &headers, job.body.clone()).await);
        let status = next_status(ok, done, code);
        if let Err(e) =
            outgoing::record_attempt(&st.pool, job.id, done, status, code, &reason).await
        {
            tracing::error!("outgoing delivery result not recorded: {e}");
        }
        match status {
            "pending" => {
                tokio::time::sleep(outgoing::backoff(done).unwrap_or(Duration::from_secs(300)))
                    .await;
                // Removed while waiting: stop, and use the current address and secret.
                match outgoing::config(&st.pool, &st.vault, job.webhook).await {
                    Ok(Some(h)) => hook = h,
                    Ok(None) => return,
                    Err(e) => {
                        // End the delivery as failed, so it never stays pending without a
                        // worker. The old settings are not used.
                        tracing::error!("outgoing webhook not read before a retry: {e}");
                        let reason = "settings not read";
                        let end = outgoing::record_attempt(
                            &st.pool, job.id, done, "failed", None, reason,
                        )
                        .await;
                        if let Err(e) = end {
                            tracing::error!("outgoing delivery result not recorded: {e}");
                        }
                        audit(
                            &st,
                            None,
                            actions::WEBHOOK_OUT_FAILED,
                            &format!("webhook:{}", job.webhook),
                            Outcome::Failure,
                            json!({ "delivery": job.id, "event": job.event, "status": null, "reason": reason }),
                        )
                        .await;
                        return;
                    }
                }
            }
            "failed" => {
                audit(
                    &st,
                    None,
                    actions::WEBHOOK_OUT_FAILED,
                    &format!("webhook:{}", job.webhook),
                    Outcome::Failure,
                    json!({ "delivery": job.id, "event": job.event, "status": code, "reason": reason }),
                )
                .await;
                return;
            }
            _ => return,
        }
    }
}

// ---- page ------------------------------------------------------------------

fn event_name(l: Locale, e: &str) -> String {
    t(l, &format!("hooks.event.{e}"))
}

/// An edit that was refused: its form stays open with what was typed and why.
struct Refused<'a> {
    id: Uuid,
    url: &'a str,
    events: Vec<String>,
    error: &'a str,
}

fn hooks_block(l: Locale, cx: &Ctx, hooks: &[HookView], refused: Option<&Refused>) -> Markup {
    if hooks.is_empty() {
        return html!("<p>{}</p>", esc(&t(l, "hooks.none")));
    }
    let mut out = html!("<ul>");
    for h in hooks {
        let test = form(
            &format!("/integrations/webhooks/{}/test", h.id),
            &cx.csrf,
            &html!(
                "<p><button type=\"submit\">{}</button></p>",
                esc(&t(l, "hooks.test"))
            ),
        );
        let edit = edit_form(l, cx, h, refused.filter(|r| r.id == h.id));
        let names: Vec<Markup> = h.events.iter().map(|e| esc(&event_name(l, e))).collect();
        out.push(html!(
            "<li><code dir=\"ltr\">{}</code>: {}{test}{edit}{}</li>",
            esc(&shown_address(&h.url)),
            Markup::join(&names, ", "),
            form(
                &format!("/integrations/webhooks/{}/delete", h.id),
                &cx.csrf,
                &html!(
                    "<p><button type=\"submit\">{}</button></p>",
                    esc(&t(l, "hooks.delete"))
                ),
            ),
            test = test,
            edit = edit,
        ));
    }
    out.push("</ul>");
    out
}

fn event_boxes(l: Locale, chosen: &[String]) -> Markup {
    EVENTS
        .iter()
        .map(|e| {
            let checked = if chosen.iter().any(|c| c == e) {
                " checked"
            } else {
                ""
            };
            html!(
                "<p><label><input type=\"checkbox\" name=\"events\" value=\"{e}\"{checked}> {}</label></p>",
                esc(&event_name(l, e)), e = e, checked = checked
            )
        })
        .collect()
}

/// The stored address is never shown in full, so an empty field keeps it.
fn edit_form(l: Locale, cx: &Ctx, h: &HookView, refused: Option<&Refused>) -> Markup {
    let inner = html!(
        "{}<fieldset><legend>{}</legend>{}</fieldset><p><button type=\"submit\">{}</button></p>",
        field_err(
            l,
            "hooks.edit.url",
            "url",
            "url",
            refused.map_or("", |r| r.url),
            "autocomplete=\"off\" placeholder=\"https://\"",
            err_if(refused.map(|r| r.error), &URL_ERRORS)
        ),
        esc(&t(l, "hooks.events")),
        event_boxes(l, refused.map_or(&h.events, |r| &r.events)),
        esc(&t(l, "hooks.edit.save")),
    );
    html!(
        "<details{}><summary>{}</summary>{}</details>",
        if refused.is_some() { " open" } else { "" },
        esc(&t(l, "hooks.edit")),
        form(
            &format!("/integrations/webhooks/{}/edit", h.id),
            &cx.csrf,
            &inner
        )
    )
}

/// Every refusal of the address, which the `url` field owns.
const URL_ERRORS: [&str; 5] = [
    "webhook.invalid.scheme",
    "webhook.invalid.syntax",
    "webhook.invalid.host",
    "webhook.invalid.private",
    "webhook.invalid.resolve",
];

fn add_form(l: Locale, cx: &Ctx, error: Option<&str>) -> Markup {
    let boxes = event_boxes(l, &[]);
    let inner = html!(
        "{}<fieldset><legend>{}</legend>{boxes}</fieldset><p><button type=\"submit\">{}</button></p>",
        field_err(
            l,
            "webhook.url",
            "url",
            "url",
            "",
            "required autocomplete=\"off\" placeholder=\"https://\"",
            err_if(error, &URL_ERRORS)
        ),
        esc(&t(l, "hooks.events")),
        esc(&t(l, "hooks.add")),
        boxes = boxes,
    );
    form("/integrations/webhooks", &cx.csrf, &inner)
}

fn deliveries_block(l: Locale, cx: &Ctx, rows: &[DeliveryRow]) -> Markup {
    if rows.is_empty() {
        return html!("<p>{}</p>", esc(&t(l, "hooks.history.empty")));
    }
    let mut out = html!(
        "<table><tr><th scope=\"col\">{}</th><th scope=\"col\">{}</th><th scope=\"col\">{}</th><th scope=\"col\">{}</th><th scope=\"col\">{}</th><th scope=\"col\">{}</th><th scope=\"col\"></th></tr>",
        esc(&t(l, "hooks.col.time")),
        esc(&t(l, "hooks.col.address")),
        esc(&t(l, "hooks.col.event")),
        esc(&t(l, "hooks.col.status")),
        esc(&t(l, "hooks.col.tries")),
        esc(&t(l, "hooks.col.code")),
    );
    for r in rows {
        let again = if r.status == "failed" {
            form(
                &format!("/integrations/webhooks/deliveries/{}/resend", r.id),
                &cx.csrf,
                &html!(
                    "<button type=\"submit\">{}</button>",
                    esc(&t(l, "hooks.resend"))
                ),
            )
        } else {
            Markup::default()
        };
        out.push(html!(
            "<tr><td>{}</td><td><code dir=\"ltr\">{}</code></td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{again}</td></tr>",
            time(&utc_text(r.at)),
            esc(&shown_address(&r.url)),
            esc(&event_name(l, &r.event)),
            esc(&t(l, &format!("hooks.status.{}", r.status))),
            r.attempts,
            esc(&r.code.map_or_else(|| "-".to_owned(), |c| c.to_string())), again = again,
        ));
    }
    out.push("</table>");
    out
}

async fn render(st: &AppState, cx: &Ctx, status: StatusCode, error: Option<&str>) -> Response {
    render_page(st, cx, status, error, None).await
}

async fn render_page(
    st: &AppState,
    cx: &Ctx,
    status: StatusCode,
    error: Option<&str>,
    refused: Option<Refused<'_>>,
) -> Response {
    let l = cx.locale;
    let loaded = tokio::try_join!(
        outgoing::list(&st.pool),
        outgoing::list_deliveries(&st.pool, HISTORY_ROWS)
    );
    let (hooks, rows) = match loaded {
        Ok(v) => v,
        Err(e) => {
            return internal(l, format_args!("outgoing webhooks page failed: {e}"));
        }
    };
    let body = html!(
        "{}<p>{}</p><h2>{}</h2>{}<h2>{}</h2>{}<h2>{}</h2>{}",
        error
            .or(refused.as_ref().map(|r| r.error))
            .map(|k| alert(l, k))
            .unwrap_or_default(),
        esc(&t(l, "hooks.intro")),
        esc(&t(l, "hooks.list")),
        hooks_block(l, cx, &hooks, refused.as_ref()),
        esc(&t(l, "hooks.new")),
        add_form(l, cx, error),
        esc(&t(l, "hooks.history")),
        deliveries_block(l, cx, &rows),
    );
    page(l, status, "hooks.title", &nav(cx), &body)
}

pub async fn get(State(st): State<AppState>, Extension(cx): Extension<Ctx>) -> Response {
    if let Err(r) = authorize(&st, &cx, Action::ManageAlerts, "integrations").await {
        return r;
    }
    render(&st, &cx, StatusCode::OK, None).await
}

pub async fn add_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Form(pairs): Form<Vec<(String, String)>>,
) -> Response {
    let a = match authorize(&st, &cx, Action::ManageAlerts, "integrations").await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let url = pairs
        .iter()
        .find(|(k, _)| k == "url")
        .map(|(_, v)| v.trim().to_owned())
        .unwrap_or_default();
    let chosen: Vec<&str> = pairs
        .iter()
        .filter(|(k, _)| k == "events")
        .map(|(_, v)| v.as_str())
        .collect();
    let unproc = StatusCode::UNPROCESSABLE_ENTITY;
    let Some(events) = outgoing::parse_events(&chosen) else {
        return render(&st, &cx, unproc, Some("hooks.invalid.events")).await;
    };
    // The whole check, with the lookup, so a bad address is refused when it is saved.
    if let Err(e) = check(&url, &SystemResolver).await {
        return render(&st, &cx, unproc, Some(e.key())).await;
    }
    let secret = match new_secret_hex() {
        Ok(v) => v,
        Err(e) => return internal(cx.locale, format_args!("new_secret_hex failed: {e}")),
    };
    let id = Uuid::new_v4();
    match outgoing::add(&st.pool, &st.vault, id, &url, &events, secret.as_bytes()).await {
        Ok(true) => {}
        Ok(false) => {
            return render(&st, &cx, StatusCode::CONFLICT, Some("hooks.invalid.limit")).await;
        }
        Err(e) => {
            return internal(cx.locale, format_args!("outgoing webhook not saved: {e}"));
        }
    }
    audit(
        &st,
        who(a),
        actions::WEBHOOK_OUT_ADD,
        &format!("webhook:{id}"),
        Outcome::Success,
        json!({ "events": events }),
    )
    .await;
    // Shown once, here, and never again: the page only keeps the sealed copy.
    let l = cx.locale;
    let body = html!(
        "<p>{}</p><p><code dir=\"ltr\">{}</code></p><p>{}</p><p><a href=\"/integrations/webhooks\">{}</a></p>",
        esc(&t(l, "webhook.secret.intro")),
        esc(&secret),
        esc(&t(l, "hooks.secret.how")),
        esc(&t(l, "hooks.secret.done")),
    );
    page(l, StatusCode::OK, "webhook.secret.title", &nav(&cx), &body)
}

pub async fn edit_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path(id): Path<Uuid>,
    Form(pairs): Form<Vec<(String, String)>>,
) -> Response {
    let a = match authorize(&st, &cx, Action::ManageAlerts, "integrations").await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let url = pairs
        .iter()
        .find(|(k, _)| k == "url")
        .map(|(_, v)| v.trim())
        .filter(|v| !v.is_empty());
    let chosen: Vec<&str> = pairs
        .iter()
        .filter(|(k, _)| k == "events")
        .map(|(_, v)| v.as_str())
        .collect();
    let unproc = StatusCode::UNPROCESSABLE_ENTITY;
    let refused = |error| Refused {
        id,
        url: url.unwrap_or_default(),
        events: chosen.iter().map(|c| (*c).to_owned()).collect(),
        error,
    };
    let Some(events) = outgoing::parse_events(&chosen) else {
        let r = refused("hooks.invalid.events");
        return render_page(&st, &cx, unproc, None, Some(r)).await;
    };
    if let Some(url) = url
        && let Err(e) = check(url, &SystemResolver).await
    {
        return render_page(&st, &cx, unproc, None, Some(refused(e.key()))).await;
    }
    match outgoing::update(&st.pool, id, url, &events).await {
        Ok(true) => {}
        Ok(false) => return not_found(cx.locale),
        Err(e) => {
            return internal(cx.locale, format_args!("outgoing webhook not changed: {e}"));
        }
    }
    audit(
        &st,
        who(a),
        actions::WEBHOOK_OUT_UPDATE,
        &format!("webhook:{id}"),
        Outcome::Success,
        json!({ "events": events, "address_changed": url.is_some() }),
    )
    .await;
    redirect("/integrations/webhooks")
}

/// Sends one delivery of the event `webhook.test`, recorded like any other.
pub async fn test_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path(id): Path<Uuid>,
) -> Response {
    let a = match authorize(&st, &cx, Action::ManageAlerts, "integrations").await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let hook = match outgoing::config(&st.pool, &st.vault, id).await {
        Ok(Some(h)) => h,
        Ok(None) => return not_found(cx.locale),
        Err(e) => {
            return internal(cx.locale, format_args!("outgoing webhook not read: {e}"));
        }
    };
    let (delivery, at) = (Uuid::new_v4(), now_secs());
    let body = outgoing::body(
        TEST_EVENT,
        delivery,
        at,
        &format!("webhook:{id}"),
        "success",
        &json!({}),
    );
    if let Err(e) = outgoing::create_delivery(&st.pool, delivery, id, TEST_EVENT, &body).await {
        return internal(cx.locale, format_args!("test delivery not recorded: {e}"));
    }
    audit(
        &st,
        who(a),
        actions::WEBHOOK_OUT_TEST,
        &format!("webhook:{id}"),
        Outcome::Success,
        json!({ "delivery": delivery }),
    )
    .await;
    let job = Job {
        id: delivery,
        webhook: id,
        event: TEST_EVENT.to_owned(),
        body,
    };
    st.tasks
        .clone()
        .job("webhook delivery", run(st.clone(), hook, job, 0));
    redirect("/integrations/webhooks")
}

pub async fn delete_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path(id): Path<Uuid>,
) -> Response {
    let a = match authorize(&st, &cx, Action::ManageAlerts, "integrations").await {
        Ok(a) => a,
        Err(r) => return r,
    };
    match outgoing::delete(&st.pool, id).await {
        Ok(true) => {}
        Ok(false) => return not_found(cx.locale),
        Err(e) => {
            return internal(cx.locale, format_args!("outgoing webhook not deleted: {e}"));
        }
    }
    audit(
        &st,
        who(a),
        actions::WEBHOOK_OUT_DELETE,
        &format!("webhook:{id}"),
        Outcome::Success,
        json!({}),
    )
    .await;
    redirect("/integrations/webhooks")
}

pub async fn resend_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path(id): Path<Uuid>,
) -> Response {
    let a = match authorize(&st, &cx, Action::ManageAlerts, "integrations").await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let job = match outgoing::begin_resend(&st.pool, id).await {
        Ok(Some(j)) => j,
        Ok(None) => return refused(&cx, StatusCode::CONFLICT, "hooks.resend.not_failed"),
        Err(e) => {
            return internal(cx.locale, format_args!("outgoing delivery not reset: {e}"));
        }
    };
    let hook = match outgoing::config(&st.pool, &st.vault, job.webhook).await {
        Ok(Some(h)) => h,
        Ok(None) => return not_found(cx.locale),
        Err(e) => {
            tracing::error!("outgoing webhook not read: {e}");
            // Put the claimed delivery back, so it can be sent again.
            let back =
                outgoing::record_attempt(&st.pool, job.id, 0, "failed", None, "settings not read")
                    .await;
            if let Err(e) = back {
                tracing::error!("outgoing delivery not restored: {e}");
            }
            return internal(cx.locale, "outgoing delivery not queued");
        }
    };
    audit(
        &st,
        who(a),
        actions::WEBHOOK_OUT_RESEND,
        &format!("webhook:{}", job.webhook),
        Outcome::Success,
        json!({ "delivery": job.id, "event": job.event }),
    )
    .await;
    st.tasks
        .clone()
        .job("webhook delivery", run(st.clone(), hook, job, 0));
    redirect("/integrations/webhooks")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_address_error_marks_the_url_field_and_other_errors_do_not() {
        let cx = Ctx {
            locale: Locale::En,
            csrf: "tok".into(),
            ip: "203.0.113.9".into(),
            side: Default::default(),
            session: None,
        };
        for key in URL_ERRORS {
            let h = add_form(Locale::En, &cx, Some(key));
            assert!(
                h.contains("aria-invalid=\"true\" aria-describedby=\"url-err\""),
                "{key}"
            );
            assert!(h.contains("<span id=\"url-err\""), "{key}");
        }
        let other = add_form(Locale::En, &cx, Some("hooks.invalid.limit"));
        assert!(!other.contains("aria-invalid"));
        assert!(!add_form(Locale::En, &cx, None).contains("aria-describedby"));
    }

    #[test]
    fn only_the_listed_audit_rows_become_events() {
        assert_eq!(
            event_for(actions::DEPLOY_START, Outcome::Success),
            Some(outgoing::DEPLOY_STARTED)
        );
        assert_eq!(
            event_for(actions::DEPLOY_FINISH, Outcome::Success),
            Some(outgoing::DEPLOY_FINISHED)
        );
        assert_eq!(
            event_for(actions::DEPLOY_FINISH, Outcome::Failure),
            Some(outgoing::DEPLOY_FAILED)
        );
        assert_eq!(
            event_for(actions::BACKUP_FINISH, Outcome::Failure),
            Some(outgoing::BACKUP_FAILED)
        );
        assert_eq!(
            event_for(actions::BUILD_FINISH, Outcome::Failure),
            Some(outgoing::BUILD_FAILED)
        );
        assert_eq!(
            event_for(actions::STACK_DEPLOY_FINISH, Outcome::Failure),
            Some(outgoing::DEPLOY_FAILED)
        );
        for (a, o) in [
            (actions::BUILD_FINISH, Outcome::Success),
            (actions::STACK_DEPLOY_FINISH, Outcome::Success),
            (actions::DEPLOY_START, Outcome::Failure),
            (actions::DEPLOY_START, Outcome::Denied),
            (actions::DEPLOY_FINISH, Outcome::Denied),
            (actions::BACKUP_FINISH, Outcome::Success),
            (actions::ROLLBACK_FINISH, Outcome::Failure),
            (actions::LOGIN_FAILURE, Outcome::Failure),
            // A delivery's own audit rows must never start another delivery.
            (actions::WEBHOOK_OUT_FAILED, Outcome::Failure),
            (actions::WEBHOOK_OUT_ADD, Outcome::Success),
            (actions::WEBHOOK_OUT_RESEND, Outcome::Success),
        ] {
            assert_eq!(event_for(a, o), None, "{a} {o:?}");
        }
    }

    #[test]
    fn every_event_the_code_emits_is_one_a_webhook_can_choose() {
        for e in [
            event_for(actions::DEPLOY_START, Outcome::Success),
            event_for(actions::DEPLOY_FINISH, Outcome::Success),
            event_for(actions::DEPLOY_FINISH, Outcome::Failure),
            event_for(actions::BACKUP_FINISH, Outcome::Failure),
            monitor_event("server_up", true, Some(0.0)),
            monitor_event("server_up", false, Some(1.0)),
        ] {
            assert!(EVENTS.contains(&e.unwrap()), "{e:?}");
        }
    }

    #[test]
    fn down_and_up_follow_the_alert_state_of_the_two_availability_metrics() {
        assert_eq!(
            monitor_event("server_up", true, Some(0.0)),
            Some(outgoing::MONITOR_DOWN)
        );
        assert_eq!(
            monitor_event("server_up", false, Some(1.0)),
            Some(outgoing::MONITOR_UP)
        );
        assert_eq!(
            monitor_event("app_health_ok", true, Some(0.0)),
            Some(outgoing::MONITOR_DOWN)
        );
        assert_eq!(
            monitor_event("app_health_ok", false, Some(1.0)),
            Some(outgoing::MONITOR_UP)
        );
        assert_eq!(monitor_event("cpu_pct", true, Some(99.0)), None);
        // A rule written to fire while the target is healthy must not say "down".
        assert_eq!(
            monitor_event("server_up", true, Some(1.0)),
            Some(outgoing::MONITOR_UP)
        );
        assert_eq!(
            monitor_event("server_up", false, Some(0.0)),
            Some(outgoing::MONITOR_DOWN)
        );
        assert_eq!(
            monitor_event("server_up", true, None),
            Some(outgoing::MONITOR_DOWN)
        );
        assert_eq!(
            monitor_event("server_up", false, None),
            Some(outgoing::MONITOR_UP)
        );
    }

    #[test]
    fn an_attempt_is_judged_by_its_status_and_a_retry_only_where_it_can_help() {
        assert_eq!(judge(Ok(204)), (true, Some(204), String::new()));
        assert_eq!(
            judge(Ok(500)),
            (false, Some(500), "the receiver answered 500".into())
        );
        let (ok, code, reason) = judge(Err("connection failed".into()));
        assert!(!ok && code.is_none() && reason == "connection failed");

        assert_eq!(next_status(true, 1, Some(200)), "ok");
        assert_eq!(next_status(false, 1, Some(500)), "pending");
        assert_eq!(
            next_status(false, 2, None),
            "pending",
            "no answer is worth a retry"
        );
        assert_eq!(
            next_status(false, MAX_ATTEMPTS, Some(500)),
            "failed",
            "out of attempts"
        );
        assert_eq!(
            next_status(false, 1, Some(404)),
            "failed",
            "a refusal is final"
        );
        assert_eq!(next_status(false, 1, Some(429)), "pending");
    }

    #[test]
    fn the_secret_never_reaches_the_page_or_the_history() {
        let rows = vec![DeliveryRow {
            id: Uuid::nil(),
            url: "https://hooks.example.com/in/SECRETTOKEN?k=v".into(),
            event: outgoing::DEPLOY_FAILED.into(),
            status: "failed".into(),
            attempts: 3,
            code: Some(500),
            error: String::new(),
            at: 1_800_000_000,
        }];
        let cx = Ctx {
            locale: Locale::En,
            csrf: "tok".into(),
            ip: String::new(),
            side: Default::default(),
            session: None,
        };
        let h = deliveries_block(Locale::En, &cx, &rows);
        assert!(!h.contains("SECRETTOKEN") && !h.contains("k=v"), "{h}");
        assert!(h.contains("example") && h.contains("/resend"), "{h}");
        let ok = DeliveryRow {
            status: "ok".into(),
            ..rows[0].clone()
        };
        assert!(!deliveries_block(Locale::En, &cx, &[ok]).contains("/resend"));
    }

    #[test]
    fn every_page_text_exists_in_both_languages() {
        use qalaa_core::i18n::{AR_JSON, EN_JSON, parse};
        let (ar, en) = (parse(AR_JSON).unwrap(), parse(EN_JSON).unwrap());
        let mut keys: Vec<String> = [
            "hooks.title",
            "hooks.intro",
            "hooks.list",
            "hooks.none",
            "hooks.new",
            "hooks.events",
            "hooks.add",
            "hooks.delete",
            "hooks.history",
            "hooks.history.empty",
            "hooks.resend",
            "hooks.resend.not_failed",
            "hooks.col.time",
            "hooks.col.address",
            "hooks.col.event",
            "hooks.col.status",
            "hooks.col.tries",
            "hooks.col.code",
            "hooks.invalid.events",
            "hooks.invalid.limit",
            "hooks.secret.how",
            "hooks.secret.done",
            "nav.webhooks",
        ]
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
        keys.extend(EVENTS.iter().map(|e| format!("hooks.event.{e}")));
        keys.extend(
            ["pending", "ok", "failed"]
                .iter()
                .map(|s| format!("hooks.status.{s}")),
        );
        for k in keys {
            assert!(ar.contains_key(&k) && en.contains_key(&k), "{k}");
        }
    }
}
