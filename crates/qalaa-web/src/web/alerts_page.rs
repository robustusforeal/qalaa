//! The Owner's alerts page: whether email alerts are on, and a button that sends a test
//! mail. The settings themselves come only from environment variables, so nothing here
//! can change them.

use std::collections::HashMap;

use axum::extract::{Extension, Query, State};
use axum::http::StatusCode;
use axum::response::Response;
use qalaa_core::audit::Outcome;
use qalaa_core::auth::policy::Action;
use qalaa_core::i18n::t;
use uuid::Uuid;

use super::actions;
use super::alerts::{self, FailureAlert, Kind};
use super::common::{audit, authorize, nav, who};
use super::ctx::Ctx;
use super::deploy::refused;
use super::html::{alert, esc, form, page, redirect, submit};
use super::state::AppState;

pub async fn get(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    if let Err(r) = authorize(&st, &cx, Action::ManageAlerts, "alerts").await {
        return r;
    }
    let l = cx.locale;
    let sent = if q.contains_key("sent") {
        format!("<p>{}</p>", esc(&t(l, "alerts.test.queued")))
    } else {
        String::new()
    };
    let body = if st.alerts.enabled() {
        format!(
            "<p>{}</p><p>{}</p>{sent}{}",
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
    page(l, StatusCode::OK, "alerts.title", &nav(&cx), &body)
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
