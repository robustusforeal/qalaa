//! The Owner's alerts page: whether email alerts are on, a button that sends a test mail,
//! and the webhook. The mail settings come only from environment variables, so nothing
//! here can change them. The webhook address and its signing secret are stored sealed.

use std::collections::HashMap;

use axum::Form;
use axum::extract::{Extension, Query, State};
use axum::http::StatusCode;
use axum::response::Response;
use qalaa_core::audit::Outcome;
use qalaa_core::auth::policy::Action;
use qalaa_core::i18n::{Locale, t};
use qalaa_core::monitor::store as mstore;
use qalaa_core::monitor::webhook::{check, parse_url};
use uuid::Uuid;

use super::actions;
use super::alerts::{self, FailureAlert, Kind};
use super::common::{audit, authorize, internal, nav, who};
use super::ctx::Ctx;
use super::deploy::refused;
use super::html::{alert, esc, field, form, page, redirect, submit};
use super::monitor_notify::{Hook, SystemResolver, new_secret_hex, send_test};
use super::state::AppState;

fn flag(l: Locale, key: &str) -> String {
    format!("<p>{}</p>", esc(&t(l, key)))
}

/// The address without its path: the path of a webhook address is often a token.
fn shown_address(url: &str) -> String {
    parse_url(url).map_or_else(
        |_| "-".to_owned(),
        |u| format!("https://{}:{}/...", u.host, u.port),
    )
}

async fn webhook_block(st: &AppState, cx: &Ctx, error: Option<&str>) -> Result<String, ()> {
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
    let enabled = "<p><label><input type=\"checkbox\" name=\"enabled\" value=\"1\" checked> "
        .to_owned()
        + &esc(&t(l, "webhook.enabled"))
        + "</label></p>";
    let mut out = format!(
        "<h3>{}</h3><p>{}</p>{}",
        esc(&t(l, "webhook.title")),
        esc(&t(l, "webhook.intro")),
        error.map(|k| alert(l, k)).unwrap_or_default(),
    );
    match current {
        None => {
            out.push_str(&form(
                "/alerts/webhook",
                &cx.csrf,
                &format!("{url_field}{enabled}{}", submit(l, "webhook.save")),
            ));
        }
        Some(w) => {
            out.push_str(&format!(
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
            let rotate = format!(
                "<p><label><input type=\"checkbox\" name=\"rotate\" value=\"1\"> {}</label></p>",
                esc(&t(l, "webhook.rotate"))
            );
            out.push_str(&form(
                "/alerts/webhook",
                &cx.csrf,
                &format!("{url_field}{enabled}{rotate}{}", submit(l, "webhook.save")),
            ));
            out.push_str(&form(
                "/alerts/webhook/test",
                &cx.csrf,
                &submit(l, "webhook.test"),
            ));
            out.push_str(&form(
                "/alerts/webhook/delete",
                &cx.csrf,
                &submit(l, "webhook.delete"),
            ));
        }
    }
    Ok(out)
}

async fn render(
    st: &AppState,
    cx: &Ctx,
    status: StatusCode,
    notes: &str,
    error: Option<&str>,
) -> Response {
    let l = cx.locale;
    let email = if st.alerts.enabled() {
        format!(
            "<p>{}</p><p>{}</p>{}",
            esc(&t(l, "alerts.intro")),
            esc(&t(l, "alerts.state.on")),
            form("/alerts/test", &cx.csrf, &submit(l, "alerts.test")),
        )
    } else {
        format!(
            "<p>{}</p>{}",
            esc(&t(l, "alerts.intro")),
            alert(l, "alerts.state.off")
        )
    };
    let Ok(hook) = webhook_block(st, cx, error).await else {
        return internal(l);
    };
    page(
        l,
        status,
        "alerts.title",
        &nav(cx),
        &format!("{notes}{email}{hook}"),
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
    let mut notes = String::new();
    if q.contains_key("sent") {
        notes.push_str(&flag(l, "alerts.test.queued"));
    }
    match q.get("hook").map(String::as_str) {
        Some("ok") => notes.push_str(&flag(l, "webhook.test.ok")),
        Some("off") => notes.push_str(&alert(l, "webhook.test.off")),
        Some("failed") => notes.push_str(&alert(l, "webhook.test.failed")),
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
        kind: Kind::Test,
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
            "",
            Some(e.key()),
        )
        .await;
    }
    let exists = match mstore::webhook_view(&st.pool).await {
        Ok(v) => v.is_some(),
        Err(e) => {
            tracing::error!("webhook settings not read: {e}");
            return internal(cx.locale);
        }
    };
    let new_secret = if !exists || f.rotate.is_some() {
        match new_secret_hex() {
            Ok(s) => Some(s),
            Err(_) => return internal(cx.locale),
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
        Ok(false) => return internal(cx.locale),
        Err(e) => {
            tracing::error!("webhook not saved: {e}");
            return internal(cx.locale);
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
            let body = format!(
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
    if let Err(e) = mstore::delete_webhook(&st.pool).await {
        tracing::error!("webhook not deleted: {e}");
        return internal(cx.locale);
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
