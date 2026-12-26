//! The sessions page: the caller's own sessions, with "end one" and "end all others".
//! Every query is filtered by the caller's user id. A session is named by a short public
//! handle derived from its stored hash, so it can neither be used as a credential nor
//! reveal the cookie. An unknown, foreign or current handle answers exactly like a missing page.

use crate::html;
use crate::web::markup::Markup;
use axum::extract::{Extension, Path, Query, State};
use axum::http::StatusCode;
use axum::response::Response;
use qalaa_core::audit::Outcome;
use qalaa_core::i18n::{Locale, t};
use qalaa_core::store::{self, SessionItem};
use std::collections::HashMap;

use crate::web::actions;
use crate::web::common::{audit, internal, nav, need_full, not_found, who};
use crate::web::ctx::Ctx;
use crate::web::html::{esc, form, page, redirect, submit_danger, time};
use crate::web::state::AppState;

fn row(l: Locale, cx: &Ctx, s: &SessionItem) -> Markup {
    let action = if s.current {
        html!("<strong>{}</strong>", esc(&t(l, "sessions.current")))
    } else {
        form(
            &format!("/settings/sessions/{}/end", s.handle),
            &cx.csrf,
            &submit_danger(l, "sessions.end"),
        )
    };
    html!(
        "<tr><td>{}</td><td>{}</td><td class=\"mono\" dir=\"ltr\">{}</td><td dir=\"ltr\">{}</td>\
         <td class=\"mono\">{}</td><td>{action}</td></tr>",
        time(&s.created_at),
        time(&s.last_seen_at),
        esc(s.client_ip.as_deref().unwrap_or("-")),
        esc(s.user_agent.as_deref().unwrap_or("-")),
        esc(&s.handle),
        action = action,
    )
}

fn table(cx: &Ctx, items: &[SessionItem]) -> Markup {
    let l = cx.locale;
    let th = |k: &str| html!("<th scope=\"col\">{}</th>", esc(&t(l, k)));
    let rows: Markup = items.iter().map(|s| row(l, cx, s)).collect::<Markup>();
    let others = if items.iter().any(|s| !s.current) {
        form(
            "/settings/sessions/end-others",
            &cx.csrf,
            &submit_danger(l, "sessions.end_others"),
        )
    } else {
        html!("<p>{}</p>", esc(&t(l, "sessions.empty")))
    };
    html!(
        "<table><thead><tr>{}{}{}{}{}<th scope=\"col\"></th></tr></thead><tbody>{rows}</tbody></table>{others}",
        th("sessions.col.started"),
        th("sessions.col.seen"),
        th("sessions.col.address"),
        th("sessions.col.browser"),
        th("sessions.col.handle"),
        rows = rows,
        others = others,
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
            return internal(l, format_args!("list sessions failed: {e}"));
        }
    };
    let note = ["ended", "ended_others"]
        .into_iter()
        .find(|k| q.contains_key(*k))
        .map(|k| html!("<p>{}</p>", esc(&t(l, &format!("sessions.{k}")))))
        .unwrap_or_default();
    let body = html!(
        "<p>{}</p>{note}{}",
        esc(&t(l, "sessions.intro")),
        table(&cx, &items),
        note = note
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
        Err(e) => internal(cx.locale, format_args!("end session failed: {e}")),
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
        Err(e) => internal(cx.locale, format_args!("end other sessions failed: {e}")),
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
