//! The sessions page: the caller's own sessions, with "end one" and "end all others".
//! Every query is filtered by the caller's user id. A session is named by a short public
//! handle derived from its stored hash, so it can neither be used as a credential nor
//! reveal the cookie. An unknown, foreign or current handle answers exactly like a missing page.

use axum::extract::{Extension, Path, Query, State};
use axum::http::StatusCode;
use axum::response::Response;
use qalaa_core::audit::Outcome;
use qalaa_core::i18n::{Locale, t};
use qalaa_core::store::{self, SessionItem};
use std::collections::HashMap;

use super::actions;
use super::common::{audit, internal, nav, need_full, not_found, who};
use super::ctx::Ctx;
use super::html::{esc, form, page, redirect, submit_danger, time};
use super::state::AppState;

fn row(l: Locale, cx: &Ctx, s: &SessionItem) -> String {
    let action = if s.current {
        format!("<strong>{}</strong>", esc(&t(l, "sessions.current")))
    } else {
        form(
            &format!("/settings/sessions/{}/end", s.handle),
            &cx.csrf,
            &submit_danger(l, "sessions.end"),
        )
    };
    format!(
        "<tr><td>{}</td><td>{}</td><td class=\"mono\" dir=\"ltr\">{}</td><td dir=\"ltr\">{}</td>\
         <td class=\"mono\">{}</td><td>{action}</td></tr>",
        time(&s.created_at),
        time(&s.last_seen_at),
        esc(s.client_ip.as_deref().unwrap_or("-")),
        esc(s.user_agent.as_deref().unwrap_or("-")),
        esc(&s.handle),
    )
}

fn table(cx: &Ctx, items: &[SessionItem]) -> String {
    let l = cx.locale;
    let th = |k: &str| format!("<th scope=\"col\">{}</th>", esc(&t(l, k)));
    let rows: String = items.iter().map(|s| row(l, cx, s)).collect();
    let others = if items.iter().any(|s| !s.current) {
        form(
            "/settings/sessions/end-others",
            &cx.csrf,
            &submit_danger(l, "sessions.end_others"),
        )
    } else {
        format!("<p>{}</p>", esc(&t(l, "sessions.empty")))
    };
    format!(
        "<table><thead><tr>{}{}{}{}{}<th scope=\"col\"></th></tr></thead><tbody>{rows}</tbody></table>{others}",
        th("sessions.col.started"),
        th("sessions.col.seen"),
        th("sessions.col.address"),
        th("sessions.col.browser"),
        th("sessions.col.handle"),
    )
}

pub async fn get(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let a = match need_full(&cx) {
        Ok(a) => a,
        Err(r) => return r,
    };
    let l = cx.locale;
    let items = match store::list_user_sessions(
        &st.pool,
        a.info.user_id,
        &a.id_hash,
        st.cfg.idle_timeout.as_secs_f64(),
        st.cfg.absolute_timeout.as_secs_f64(),
    )
    .await
    {
        Ok(i) => i,
        Err(e) => {
            tracing::error!("list sessions failed: {e}");
            return internal(l);
        }
    };
    let note = ["ended", "ended_others"]
        .into_iter()
        .find(|k| q.contains_key(*k))
        .map(|k| format!("<p>{}</p>", esc(&t(l, &format!("sessions.{k}")))))
        .unwrap_or_default();
    let body = format!(
        "<p>{}</p>{note}{}",
        esc(&t(l, "sessions.intro")),
        table(&cx, &items)
    );
    page(l, StatusCode::OK, "sessions.title", &nav(&cx), &body)
}

pub async fn end_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path(handle): Path<String>,
) -> Response {
    let a = match need_full(&cx) {
        Ok(a) => a,
        Err(r) => return r,
    };
    match store::revoke_user_session(&st.pool, a.info.user_id, &handle, &a.id_hash).await {
        Ok(true) => {
            audit(
                &st,
                who(a),
                actions::SESSION_REVOKE,
                &format!("session:{handle}"),
                Outcome::Success,
                serde_json::json!({}),
            )
            .await;
            redirect("/settings/sessions?ended=1")
        }
        Ok(false) => not_found(cx.locale),
        Err(e) => {
            tracing::error!("end session failed: {e}");
            internal(cx.locale)
        }
    }
}

pub async fn end_others_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
) -> Response {
    let a = match need_full(&cx) {
        Ok(a) => a,
        Err(r) => return r,
    };
    match store::revoke_other_sessions(&st.pool, a.info.user_id, &a.id_hash).await {
        Ok(n) => {
            audit(
                &st,
                who(a),
                actions::SESSION_REVOKE_OTHERS,
                "sessions",
                Outcome::Success,
                serde_json::json!({ "ended": n }),
            )
            .await;
            redirect("/settings/sessions?ended_others=1")
        }
        Err(e) => {
            tracing::error!("end other sessions failed: {e}");
            internal(cx.locale)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item(handle: &str, current: bool) -> SessionItem {
        SessionItem {
            client_ip: None,
            user_agent: None,
            handle: handle.into(),
            created_at: "2026-01-01 10:00:00".into(),
            last_seen_at: "2026-01-01 11:00:00".into(),
            current,
        }
    }

    fn ctx() -> Ctx {
        Ctx {
            locale: Locale::En,
            session: None,
            csrf: "csrf-value".into(),
            ip: "127.0.0.1".into(),
            side: Default::default(),
        }
    }

    #[test]
    fn the_current_session_is_marked_and_has_no_end_button() {
        let html = table(&ctx(), &[item("0123456789abcdef", true)]);
        assert!(html.contains("This session"));
        assert!(!html.contains("/end\""));
        assert!(!html.contains("end-others"));
    }

    #[test]
    fn other_sessions_get_a_csrf_protected_end_button_and_an_end_all_button() {
        let html = table(
            &ctx(),
            &[
                item("0123456789abcdef", true),
                item("fedcba9876543210", false),
            ],
        );
        assert!(html.contains("/settings/sessions/fedcba9876543210/end"));
        assert!(html.contains("/settings/sessions/end-others"));
        assert_eq!(html.matches("name=\"csrf\"").count(), 2);
    }
}
