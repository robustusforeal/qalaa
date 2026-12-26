//! The security and updates page of one server. It shows the stored result of each
//! read-only check with a short fix, and "Check now" runs them again. Nothing here changes
//! the server: the fix text tells the person what to do themselves. The checks also run
//! every few hours in `ops_worker`, which alerts when a check turns from pass to warn.

use crate::html;
use crate::web::markup::Markup;
use axum::extract::{Extension, Path, State};
use axum::http::StatusCode;
use axum::response::Response;
use qalaa_core::audit::Outcome;
use qalaa_core::auth::policy::{self, Action};
use qalaa_core::i18n::{Locale, t};
use qalaa_core::secchecks::store::{self as security_store, Stored};
use qalaa_core::secchecks::{IDS, Status};
use qalaa_core::store;
use uuid::Uuid;

use crate::web::actions;
use crate::web::common::{audit, authorize, internal, nav, not_found, who};
use crate::web::ctx::Ctx;
use crate::web::deploys::deploy::refused;
use crate::web::html::{alert, esc, form, page, redirect, submit, time};
use crate::web::monitoring::monitoring_pages::utc_text;
use crate::web::servers::ops_worker::check_security;
use crate::web::state::AppState;

fn status_text(l: Locale, s: Status) -> Markup {
    esc(&t(l, &format!("security.status.{}", s.as_str())))
}

/// One row per check, in the fixed order. A check with no stored result shows as unknown.
fn rows(l: Locale, stored: &[Stored]) -> Markup {
    IDS.iter()
        .map(|id| {
            let found = stored.iter().find(|s| s.id == *id);
            let status = found.map_or(Status::Unknown, |s| s.status);
            let detail = found.map_or("", |s| s.detail.as_str());
            let fix = match status {
                Status::Pass => Markup::default(),
                Status::Warn => esc(&t(l, &format!("security.fix.{id}"))),
                Status::Unknown => esc(&t(l, &format!("security.unknown.{id}"))),
            };
            html!(
                "<tr><td>{}</td><td>{}</td><td class=\"mono\">{}</td><td>{fix}</td></tr>",
                esc(&t(l, &format!("security.check.{id}"))),
                status_text(l, status),
                esc(detail),
                fix = fix,
            )
        })
        .collect()
}

pub async fn get(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path(id): Path<Uuid>,
) -> Response {
    let a = match authorize(&st, &cx, Action::ViewServers, "security").await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let l = cx.locale;
    let server = match store::get_server(&st.pool, id).await {
        Ok(Some(s)) => s,
        Ok(None) => return not_found(l),
        Err(e) => {
            return internal(l, format_args!("security server lookup failed: {e}"));
        }
    };
    let stored = match security_store::load(&st.pool, id).await {
        Ok(v) => v,
        Err(e) => {
            return internal(l, format_args!("security results unavailable: {e}"));
        }
    };
    let last = stored.iter().map(|s| s.checked_at).max();
    let when = last.map_or_else(|| esc(&t(l, "security.never")), |at| time(&utc_text(at)));
    let run = if policy::allowed(a.info.role, Action::ManageServers) {
        form(
            &format!("/servers/{id}/security/run"),
            &cx.csrf,
            &submit(l, "security.run"),
        )
    } else {
        Markup::default()
    };
    let body = html!(
        "<h2>{}: {}</h2><p>{}</p><p>{}: {when}</p>{run}\
         <table><thead><tr><th scope=\"col\">{}</th><th scope=\"col\">{}</th><th scope=\"col\">{}</th><th scope=\"col\">{}</th></tr></thead><tbody>{}</tbody></table>\
         <p>{}</p>",
        esc(&t(l, "security.title")),
        esc(&server.name),
        esc(&t(l, "security.intro")),
        esc(&t(l, "security.last")),
        esc(&t(l, "security.col.check")),
        esc(&t(l, "apps.col.status")),
        esc(&t(l, "security.col.detail")),
        esc(&t(l, "security.col.fix")),
        rows(l, &stored),
        esc(&t(l, "security.note")),
        when = when,
        run = run,
    );
    page(l, StatusCode::OK, "security.title", &nav(&cx), &body)
}

pub async fn run_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path(id): Path<Uuid>,
) -> Response {
    let resource = format!("server:{id}");
    let a = match authorize(&st, &cx, Action::ManageServers, &resource).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let server = match store::get_server(&st.pool, id).await {
        Ok(Some(s)) => s,
        Ok(None) => return not_found(cx.locale),
        Err(e) => {
            return internal(
                cx.locale,
                format_args!("security server lookup failed: {e}"),
            );
        }
    };
    audit(
        &st,
        who(a),
        actions::SECURITY_RUN,
        &resource,
        Outcome::Success,
        serde_json::json!({}),
    )
    .await;
    match check_security(&st, &server, who(a)).await {
        Ok(_) => redirect(&format!("/servers/{id}/security")),
        Err("security.error.busy") => refused(&cx, StatusCode::CONFLICT, "security.error.busy"),
        Err(key) => page(
            cx.locale,
            StatusCode::BAD_GATEWAY,
            "security.title",
            &nav(&cx),
            &alert(cx.locale, key),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stored(id: &str, status: Status, detail: &str) -> Stored {
        Stored {
            id: id.into(),
            status,
            detail: detail.into(),
            checked_at: 1_767_225_600,
        }
    }

    #[test]
    fn every_check_has_a_row_and_a_warn_shows_its_fix() {
        let h = rows(
            Locale::En,
            &[
                stored("updates", Status::Warn, "3 / 12"),
                stored("firewall", Status::Pass, "ufw"),
            ],
        );
        assert_eq!(h.matches("<tr>").count(), IDS.len());
        assert!(h.contains("3 / 12"));
        assert!(h.contains(&*esc(&t(Locale::En, "security.fix.updates"))));
        assert!(
            !h.contains(&*esc(&t(Locale::En, "security.fix.firewall"))),
            "a passing check shows no fix"
        );
        // never run: unknown, with the reason it could not be read, not a pass
        assert!(h.contains(&*esc(&t(Locale::En, "security.unknown.docker"))));
        for prefix in ["fix", "unknown"] {
            assert!(
                !h.contains(&format!("{}.{prefix}.", "security")),
                "{prefix} key shown"
            );
        }
    }

    #[test]
    fn the_detail_is_escaped() {
        let h = rows(Locale::En, &[stored("ports", Status::Warn, "<script>")]);
        assert!(h.contains("&lt;script&gt;") && !h.contains("<script>"));
    }
}
