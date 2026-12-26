//! The Owner's alerts page: whether email alerts are on, a button that sends a test mail,
//! and the webhook. The mail settings come only from environment variables, so nothing
//! here can change them. The webhook address and its signing secret are stored sealed.

use crate::html;
use crate::web::markup::Markup;
use std::collections::HashMap;

use axum::Form;
use axum::extract::{Extension, Path, Query, State};
use axum::http::StatusCode;
use axum::response::Response;
use qalaa_core::audit::Outcome;
use qalaa_core::auth::policy::Action;
use qalaa_core::i18n::{Locale, REFERENCE, t};
use qalaa_core::monitor::channels::{self, ChannelError, ChannelView, Kind};
use qalaa_core::monitor::store as mstore;
use qalaa_core::monitor::webhook::{check, parse_url};
use uuid::Uuid;

use crate::web::actions;
use crate::web::common::{audit, authorize, internal, nav, not_found, who};
use crate::web::confirm;
use crate::web::ctx::Ctx;
use crate::web::deploys::deploy::refused;
use crate::web::html::{alert, esc, field, form, page, redirect, submit, submit_danger};
use crate::web::lang_switch;
use crate::web::monitoring::alerts::{self, FailureAlert, Kind as FailKind};
use crate::web::monitoring::monitor_notify::{
    Hook, SystemResolver, new_secret_hex, send_channel_test, send_test,
};
use crate::web::monitoring::monitoring_pages::utc_text;
use crate::web::state::AppState;
use qalaa_core::monitor::outbox;

fn flag(l: Locale, key: &str) -> Markup {
    html!("<p>{}</p>", esc(&t(l, key)))
}

/// The address without its path: the path of a webhook address is often a token.
pub(in crate::web) fn shown_address(url: &str) -> String {
    parse_url(url).map_or_else(
        |_| "-".to_owned(),
        |u| format!("https://{}:{}/...", u.host, u.port),
    )
}

fn channel_block(l: Locale, cx: &Ctx, views: &[ChannelView], kind: Kind) -> Markup {
    let k = kind.as_str();
    let current = views.iter().find(|v| v.kind == kind);
    let mut out = html!("<h3>{}</h3>", esc(&t(l, &format!("channel.kind.{k}"))));
    let (secret_key, chat) = (
        if kind.is_token() {
            "channel.secret.token"
        } else if kind == Kind::Ntfy {
            "channel.secret.topic"
        } else {
            "channel.secret.url"
        },
        current.map_or("", |v| v.chat_id.as_str()),
    );
    out.push(&match current {
        None => html!("<p>{}</p>", esc(&t(l, "channel.state.none"))),
        Some(v) => html!(
            "<p>{}</p>",
            esc(&t(
                l,
                if v.enabled {
                    "channel.state.on"
                } else {
                    "channel.state.off"
                }
            ))
        ),
    });
    // The saved secret is never written into the page: the field starts empty.
    let mut inner = field(
        l,
        secret_key,
        "secret",
        "password",
        "",
        html!(
            "autocomplete=\"off\"{}",
            if current.is_none() { " required" } else { "" }
        ),
    );
    if current.is_some() {
        inner.push(flag(l, "channel.secret.keep"));
    }
    if kind.is_token() {
        inner.push(field(
            l,
            "channel.chat_id",
            "chat_id",
            "text",
            chat,
            "required autocomplete=\"off\"",
        ));
    }
    inner.push(html!(
        "<p><label>{}<br><select name=\"language\">{}</select></label></p>",
        esc(&t(l, "channel.language")),
        lang_switch::options(current.map_or(REFERENCE, |v| v.language))
    ));
    inner.push(html!(
        "<p><label><input type=\"checkbox\" name=\"enabled\" value=\"1\"{}> {}</label></p>",
        if current.is_none_or(|v| v.enabled) {
            " checked"
        } else {
            ""
        },
        esc(&t(l, "channel.enabled"))
    ));
    inner.push(submit(l, "channel.save"));
    out.push(form(&format!("/alerts/channels/{k}"), &cx.csrf, &inner));
    if current.is_some() {
        out.push(form(
            &format!("/alerts/channels/{k}/test"),
            &cx.csrf,
            &submit(l, "channel.test"),
        ));
        out.push(form(
            &format!("/alerts/channels/{k}/delete"),
            &cx.csrf,
            &submit_danger(l, "channel.delete"),
        ));
    }
    out
}

async fn channels_block(st: &AppState, cx: &Ctx) -> Result<Markup, ()> {
    let l = cx.locale;
    let views = channels::list_views(&st.pool).await.map_err(|e| {
        tracing::error!("alert channels not read: {e}");
    })?;
    let mut out = html!(
        "<h2>{}</h2><p>{}</p>",
        esc(&t(l, "channel.title")),
        esc(&t(l, "channel.intro"))
    );
    for kind in Kind::ALL {
        out.push(channel_block(l, cx, &views, kind));
    }
    Ok(out)
}

async fn webhook_block(st: &AppState, cx: &Ctx) -> Result<Markup, ()> {
    let l = cx.locale;
    let current = mstore::webhook_view(&st.pool).await.map_err(|e| {
        tracing::error!("webhook settings not read: {e}");
    })?;
    let url_field = field(
        l,
        "webhook.url",
        "url",
        "url",
        "",
        "required autocomplete=\"off\" placeholder=\"https://\"",
    );
    let enabled = html!(
        "<p><label><input type=\"checkbox\" name=\"enabled\" value=\"1\" checked> {}</label></p>",
        esc(&t(l, "webhook.enabled"))
    );
    let mut out = html!(
        "<h2>{}</h2><p>{}</p>",
        esc(&t(l, "webhook.title")),
        esc(&t(l, "webhook.intro")),
    );
    match current {
        None => {
            out.push(form(
                "/alerts/webhook",
                &cx.csrf,
                &html!(
                    "{url_field}{enabled}{}",
                    submit(l, "webhook.save"),
                    url_field = url_field,
                    enabled = enabled
                ),
            ));
        }
        Some(w) => {
            out.push(html!(
                "<p>{}: <code dir=\"ltr\">{}</code> ({})</p>",
                esc(&t(l, "webhook.current")),
                esc(&shown_address(&w.url)),
                esc(&t(
                    l,
                    if w.enabled {
                        "webhook.state.on"
                    } else {
                        "webhook.state.off"
                    }
                )),
            ));
            let rotate = html!(
                "<p><label><input type=\"checkbox\" name=\"rotate\" value=\"1\"> {}</label></p>",
                esc(&t(l, "webhook.rotate"))
            );
            out.push(form(
                "/alerts/webhook",
                &cx.csrf,
                &html!(
                    "{url_field}{enabled}{rotate}{}",
                    submit(l, "webhook.save"),
                    url_field = url_field,
                    enabled = enabled,
                    rotate = rotate
                ),
            ));
            out.push(form(
                "/alerts/webhook/test",
                &cx.csrf,
                &submit(l, "webhook.test"),
            ));
            out.push(form(
                "/alerts/webhook/delete",
                &cx.csrf,
                &submit_danger(l, "webhook.delete"),
            ));
        }
    }
    Ok(out)
}

/// The notifications that were given up on in the last week. Empty when there are none.
fn failures_block(l: Locale, rows: &[outbox::Failed]) -> Markup {
    if rows.is_empty() {
        return Markup::default();
    }
    let heads: Markup = [
        "monitoring.col.time",
        "alerts.failed.channel",
        "monitoring.col.event",
        "monitoring.col.metric",
        "monitoring.col.target",
        "alerts.failed.reason",
    ]
    .iter()
    .map(|k| html!("<th scope=\"col\">{}</th>", esc(&t(l, k))))
    .collect::<Markup>();
    let body: Markup = rows
        .iter()
        .map(|r| {
            html!(
                "<tr><td><span dir=\"ltr\">{}</span></td><td>{}</td><td>{}</td><td>{}</td>\
                 <td><code>{}</code></td><td dir=\"ltr\">{}</td></tr>",
                esc(&utc_text(r.at)),
                esc(&r.channel),
                esc(&t(l, &format!("monitoring.event.{}", r.event))),
                esc(&t(l, &format!("metric.{}", r.metric))),
                esc(&r.label),
                esc(&r.error),
            )
        })
        .collect::<Markup>();
    html!(
        "<h2>{}</h2><table><tr>{heads}</tr>{body}</table>",
        esc(&t(l, "alerts.failed.title")),
        heads = heads,
        body = body
    )
}

async fn render(
    st: &AppState,
    cx: &Ctx,
    status: StatusCode,
    notes: &Markup,
    error: Option<&str>,
) -> Response {
    let l = cx.locale;
    let email = if st.alerts.enabled() {
        html!(
            "<p>{}</p><p>{}</p>{}",
            esc(&t(l, "alerts.intro")),
            esc(&t(l, "alerts.state.on")),
            form("/alerts/test", &cx.csrf, &submit(l, "alerts.test")),
        )
    } else {
        html!(
            "<p>{}</p>{}",
            esc(&t(l, "alerts.intro")),
            alert(l, "alerts.state.off")
        )
    };
    let (Ok(hook), Ok(chat)) = (webhook_block(st, cx).await, channels_block(st, cx).await) else {
        return internal(l, "alert channel settings not read");
    };
    let error = error.map(|k| alert(l, k)).unwrap_or_default();
    let failed = match outbox::recent_failures(&st.pool).await {
        Ok(rows) => failures_block(l, &rows),
        Err(e) => {
            tracing::error!("failed notifications not read: {e}");
            alert(l, "error.internal")
        }
    };
    page(
        l,
        status,
        "alerts.title",
        &nav(cx),
        &html!(
            "{error}{notes}{failed}{email}{hook}{chat}",
            error = error,
            notes = notes,
            failed = failed,
            email = email,
            hook = hook,
            chat = chat
        ),
    )
}

pub async fn get(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    if let Err(r) = authorize(&st, &cx, Action::ManageAlerts, "alerts").await {
        return r;
    }
    let l = cx.locale;
    let mut notes = Markup::default();
    if q.contains_key("sent") {
        notes.push(flag(l, "alerts.test.queued"));
    }
    match q.get("hook").map(String::as_str) {
        Some("ok") => notes.push(flag(l, "webhook.test.ok")),
        Some("off") => notes.push(alert(l, "webhook.test.off")),
        Some("failed") => notes.push(alert(l, "webhook.test.failed")),
        _ => {}
    }
    match q.get("chan").map(String::as_str) {
        Some("ok") => notes.push(flag(l, "channel.test.ok")),
        Some("off") => notes.push(alert(l, "channel.test.off")),
        Some("failed") => notes.push(alert(l, "channel.test.failed")),
        _ => {}
    }
    render(&st, &cx, StatusCode::OK, &notes, None).await
}

pub async fn test_post(State(st): State<AppState>, Extension(cx): Extension<Ctx>) -> Response {
    let a = match authorize(&st, &cx, Action::ManageAlerts, "alerts").await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let test = FailureAlert {
        kind: FailKind::Test,
        app_id: Uuid::nil(),
        app: String::new(),
        server: String::new(),
        digest: String::new(),
        code: String::new(),
        error: String::new(),
    };
    let Some(mail) = st.alerts.prepare_test(&test) else {
        return refused(&cx, StatusCode::CONFLICT, "alerts.test.off");
    };
    audit(
        &st,
        who(a),
        actions::ALERT_TEST,
        "alerts",
        Outcome::Success,
        serde_json::json!({}),
    )
    .await;
    alerts::spawn_send(&st, test, mail);
    redirect("/alerts?sent=1")
}

#[derive(serde::Deserialize)]
pub struct WebhookForm {
    url: String,
    #[serde(default)]
    enabled: Option<String>,
    #[serde(default)]
    rotate: Option<String>,
}

pub async fn webhook_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Form(f): Form<WebhookForm>,
) -> Response {
    let a = match authorize(&st, &cx, Action::ManageAlerts, "alerts").await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let url = f.url.trim().to_owned();
    // The whole check, with the lookup, so a bad address is refused when it is saved.
    if let Err(e) = check(&url, &SystemResolver).await {
        return render(
            &st,
            &cx,
            StatusCode::UNPROCESSABLE_ENTITY,
            &Markup::default(),
            Some(e.key()),
        )
        .await;
    }
    let exists = match mstore::webhook_view(&st.pool).await {
        Ok(v) => v.is_some(),
        Err(e) => {
            return internal(cx.locale, format_args!("webhook settings not read: {e}"));
        }
    };
    let new_secret = if !exists || f.rotate.is_some() {
        match new_secret_hex() {
            Ok(s) => Some(s),
            Err(e) => return internal(cx.locale, format_args!("no new webhook secret: {e}")),
        }
    } else {
        None
    };
    let enabled = f.enabled.is_some();
    match mstore::put_webhook(
        &st.pool,
        &st.vault,
        &url,
        new_secret.as_deref().map(str::as_bytes),
        enabled,
    )
    .await
    {
        Ok(true) => {}
        Ok(false) => return internal(cx.locale, "webhook settings not saved: no row written"),
        Err(e) => {
            return internal(cx.locale, format_args!("webhook not saved: {e}"));
        }
    }
    audit(
        &st,
        who(a),
        actions::WEBHOOK_SET,
        "alerts",
        Outcome::Success,
        serde_json::json!({ "enabled": enabled, "new_secret": new_secret.is_some() }),
    )
    .await;
    match new_secret {
        // Shown once, here, and never again: the page only keeps the sealed copy.
        Some(secret) => {
            let l = cx.locale;
            let body = html!(
                "<p>{}</p><p><code dir=\"ltr\">{}</code></p><p>{}</p><p><a href=\"/alerts\">{}</a></p>",
                esc(&t(l, "webhook.secret.intro")),
                esc(&secret),
                esc(&t(l, "webhook.secret.how")),
                esc(&t(l, "webhook.secret.done")),
            );
            page(l, StatusCode::OK, "webhook.secret.title", &nav(&cx), &body)
        }
        None => redirect("/alerts"),
    }
}

pub async fn webhook_delete_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
) -> Response {
    let a = match authorize(&st, &cx, Action::ManageAlerts, "alerts").await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let hook = match mstore::webhook_view(&st.pool).await {
        Ok(v) => v,
        Err(e) => {
            return internal(cx.locale, format_args!("webhook not read: {e}"));
        }
    };
    if let Some(w) = hook {
        let name = shown_address(&w.url);
        if let Some(r) = confirm::ask(
            &cx,
            "webhook.delete",
            &name,
            "confirm.webhook",
            "/alerts",
            &[],
        ) {
            return r;
        }
    }
    if let Err(e) = mstore::delete_webhook(&st.pool).await {
        return internal(cx.locale, format_args!("webhook not deleted: {e}"));
    }
    audit(
        &st,
        who(a),
        actions::WEBHOOK_DELETE,
        "alerts",
        Outcome::Success,
        serde_json::json!({}),
    )
    .await;
    redirect("/alerts")
}

pub async fn webhook_test_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
) -> Response {
    let a = match authorize(&st, &cx, Action::ManageAlerts, "alerts").await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let (outcome, result) = match send_test(&st).await {
        Hook::Sent => (Outcome::Success, "ok"),
        Hook::Off => (Outcome::Failure, "off"),
        Hook::Failed(_) => (Outcome::Failure, "failed"),
    };
    audit(
        &st,
        who(a),
        actions::WEBHOOK_TEST,
        "alerts",
        outcome,
        serde_json::json!({ "result": result }),
    )
    .await;
    redirect(&format!("/alerts?hook={result}"))
}

#[derive(serde::Deserialize)]
pub struct ChannelForm {
    #[serde(default)]
    secret: String,
    #[serde(default)]
    chat_id: String,
    #[serde(default)]
    enabled: Option<String>,
    #[serde(default)]
    language: String,
}

pub async fn channel_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path(kind): Path<String>,
    Form(f): Form<ChannelForm>,
) -> Response {
    let a = match authorize(&st, &cx, Action::ManageAlerts, "alerts").await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let Some(kind) = Kind::parse(&kind) else {
        return not_found(cx.locale);
    };
    let exists = match channels::list_views(&st.pool).await {
        Ok(v) => v.iter().any(|c| c.kind == kind),
        Err(e) => {
            return internal(cx.locale, format_args!("alert channels not read: {e}"));
        }
    };
    let secret = f.secret.trim();
    let chat = if kind.is_token() {
        f.chat_id.trim()
    } else {
        ""
    };
    let refused = if secret.is_empty() {
        if exists {
            channels::validate_chat(kind, chat).err()
        } else {
            Some(ChannelError::Missing)
        }
    } else {
        let mut bad = channels::validate(kind, secret, chat).err();
        // The whole check, with the lookup, so a bad address is refused when it is saved.
        if bad.is_none() && !kind.is_token() {
            bad = check(secret, &SystemResolver)
                .await
                .err()
                .map(ChannelError::Url);
        }
        bad
    };
    if let Some(e) = refused {
        return render(
            &st,
            &cx,
            StatusCode::UNPROCESSABLE_ENTITY,
            &Markup::default(),
            Some(e.key()),
        )
        .await;
    }
    let language = Locale::from_code(f.language.trim()).unwrap_or(REFERENCE);
    let enabled = f.enabled.is_some();
    let new_secret = (!secret.is_empty()).then_some(secret);
    match channels::put(
        &st.pool, &st.vault, kind, new_secret, chat, enabled, language,
    )
    .await
    {
        Ok(true) => {}
        Ok(false) => return internal(cx.locale, "alert channel not saved: no row written"),
        Err(e) => {
            return internal(cx.locale, format_args!("alert channel not saved: {e}"));
        }
    }
    audit(
        &st,
        who(a),
        actions::CHANNEL_SET,
        &format!("alert-channel:{}", kind.as_str()),
        Outcome::Success,
        serde_json::json!({
            "enabled": enabled,
            "secret_changed": new_secret.is_some(),
            "language": language.code(),
        }),
    )
    .await;
    redirect("/alerts")
}

pub async fn channel_delete_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path(kind): Path<String>,
) -> Response {
    let a = match authorize(&st, &cx, Action::ManageAlerts, "alerts").await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let Some(kind) = Kind::parse(&kind) else {
        return not_found(cx.locale);
    };
    let name = t(cx.locale, &format!("channel.kind.{}", kind.as_str()));
    if let Some(r) = confirm::ask(
        &cx,
        "channel.delete",
        &name,
        "confirm.channel",
        "/alerts",
        &[],
    ) {
        return r;
    }
    if let Err(e) = channels::delete(&st.pool, kind).await {
        return internal(cx.locale, format_args!("alert channel not deleted: {e}"));
    }
    audit(
        &st,
        who(a),
        actions::CHANNEL_DELETE,
        &format!("alert-channel:{}", kind.as_str()),
        Outcome::Success,
        serde_json::json!({}),
    )
    .await;
    redirect("/alerts")
}

pub async fn channel_test_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path(kind): Path<String>,
) -> Response {
    let a = match authorize(&st, &cx, Action::ManageAlerts, "alerts").await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let Some(kind) = Kind::parse(&kind) else {
        return not_found(cx.locale);
    };
    let (outcome, result, reason) = match send_channel_test(&st, kind).await {
        Hook::Sent => (Outcome::Success, "ok", String::new()),
        Hook::Off => (Outcome::Failure, "off", String::new()),
        Hook::Failed(e) => (Outcome::Failure, "failed", e),
    };
    audit(
        &st,
        who(a),
        actions::CHANNEL_TEST,
        &format!("alert-channel:{}", kind.as_str()),
        outcome,
        serde_json::json!({ "result": result, "reason": reason }),
    )
    .await;
    redirect(&format!("/alerts?chan={result}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_address_shown_never_holds_the_path_or_query() {
        let s = shown_address("https://hooks.example.com/services/T000/B000/tokentoken?x=1");
        assert_eq!(s, "https://hooks.example.com:443/...");
        assert!(!s.contains("token"));
        assert_eq!(shown_address("http://nope"), "-");
    }
}
