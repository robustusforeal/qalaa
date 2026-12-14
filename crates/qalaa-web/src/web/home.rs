//! The home page: counts, what needs a look, and the setup guide.

use std::time::{SystemTime, UNIX_EPOCH};

use axum::extract::{Extension, State};
use axum::http::StatusCode;
use axum::response::Response;
use qalaa_core::auth::policy::Action;
use qalaa_core::backups;
use qalaa_core::home::{HomeSummary, attention, setup_steps, steps_left};
use qalaa_core::i18n::{Locale, t};
use qalaa_core::{apps, store};

use super::common::{authorize, nav};
use super::ctx::Ctx;
use super::html::{alert, esc, page};
use super::state::AppState;

/// A backup target is stale when it is switched on and its next run is in the
/// past, so the scheduler has missed it. A disabled target never counts: nothing
/// was due.
fn is_stale(enabled: bool, next_run_at: i64, now: i64) -> bool {
    enabled && next_run_at < now
}

fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

async fn summary(st: &AppState) -> Result<HomeSummary, sqlx::Error> {
    let targets = backups::list_targets(&st.pool).await?;
    let now = now_secs();
    Ok(HomeSummary {
        servers: store::list_server_records(&st.pool).await?.len(),
        apps: apps::list_apps(&st.pool).await?.len(),
        backup_targets: targets.len(),
        users: store::list_users(&st.pool).await?.len(),
        // firing_targets() is the query the monitors page already uses, so the
        // count and the page cannot disagree about what is firing.
        monitors_firing: qalaa_core::monitor::store::firing_targets(&st.pool)
            .await?
            .len(),
        stale_backup_targets: targets
            .iter()
            .filter(|t| is_stale(t.enabled, t.next_run_at, now))
            .count(),
    })
}

/// Setup steps still open, from four plain counts. The sidebar asks on every page, so
/// this reads counts and never lists rows. Same rule as the home page: `steps_left`.
pub async fn setup_left(pool: &sqlx::PgPool) -> Result<usize, sqlx::Error> {
    let (servers, apps, targets, users): (i64, i64, i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM servers), (SELECT count(*) FROM apps), \
         (SELECT count(*) FROM backup_targets t JOIN apps a ON a.id = t.app_id), \
         (SELECT count(*) FROM users)",
    )
    .fetch_one(pool)
    .await?;
    Ok(steps_left(&HomeSummary {
        servers: servers as usize,
        apps: apps as usize,
        backup_targets: targets as usize,
        users: users as usize,
        ..HomeSummary::default()
    }))
}

pub async fn get(State(st): State<AppState>, Extension(cx): Extension<Ctx>) -> Response {
    if let Err(r) = authorize(&st, &cx, Action::ViewServers, "home").await {
        return r;
    }
    let l = cx.locale;
    match summary(&st).await {
        Ok(s) => page(l, StatusCode::OK, "home.title", &nav(&cx), &render(l, &s)),
        Err(e) => {
            tracing::error!("home summary failed: {e}");
            page(
                l,
                StatusCode::INTERNAL_SERVER_ERROR,
                "home.title",
                &nav(&cx),
                &alert(l, "home.error"),
            )
        }
    }
}

fn render(l: Locale, s: &HomeSummary) -> String {
    let counts = [
        ("home.servers", s.servers),
        ("home.apps", s.apps),
        ("home.backups", s.backup_targets),
        ("home.users", s.users),
    ]
    .iter()
    .map(|(k, n)| format!("<li>{}: <strong>{n}</strong></li>", esc(&t(l, k))))
    .collect::<String>();

    let items = attention(s);
    let attn = if items.is_empty() {
        format!("<p>{}</p>", esc(&t(l, "home.nothing")))
    } else {
        let li: String = items
            .iter()
            .map(|a| {
                format!(
                    "<li><a href=\"{}\">{}</a></li>",
                    a.href(),
                    esc(&t(l, a.key()))
                )
            })
            .collect();
        format!("<ul>{li}</ul>")
    };

    let steps = setup_steps(s);
    let done = steps.iter().filter(|x| x.done).count();
    let guide: String = steps
        .iter()
        .map(|x| {
            let mark = if x.done {
                "home.setup_done"
            } else {
                "home.setup_todo"
            };
            format!(
                "<li><a href=\"{}\">{}</a> - {}</li>",
                x.href,
                esc(&t(l, x.key)),
                esc(&t(l, mark))
            )
        })
        .collect();

    format!(
        "<section><h3>{}</h3><ul>{counts}</ul></section>\
         <section><h3>{}</h3>{attn}</section>\
         <section id=\"setup\"><h3>{} ({done}/{})</h3><ol>{guide}</ol></section>",
        esc(&t(l, "home.counts")),
        esc(&t(l, "home.attention")),
        esc(&t(l, "home.setup")),
        steps.len(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_empty_panel_links_to_adding_a_server() {
        let html = render(
            Locale::En,
            &HomeSummary {
                users: 1,
                ..HomeSummary::default()
            },
        );
        assert!(html.contains("href=\"/servers/new\""));
        assert!(html.contains("(0/4)"));
    }

    #[test]
    fn a_complete_panel_says_nothing_needs_a_look() {
        let s = HomeSummary {
            servers: 1,
            apps: 1,
            backup_targets: 1,
            users: 2,
            ..HomeSummary::default()
        };
        let html = render(Locale::En, &s);
        assert!(html.contains("Nothing needs a look."));
        assert!(html.contains("(4/4)"));
    }

    #[test]
    fn arabic_renders_without_missing_keys() {
        let html = render(Locale::Ar, &HomeSummary::default());
        let key_prefix = ["home", "."].concat();
        assert!(!html.contains(&key_prefix));
    }
}

#[cfg(test)]
mod stale_tests {
    use super::is_stale;

    #[test]
    fn an_enabled_target_past_its_next_run_is_stale() {
        assert!(is_stale(true, 100, 101));
        assert!(is_stale(true, 100, 1000));
    }

    #[test]
    fn a_target_that_is_not_due_yet_is_not_stale() {
        assert!(!is_stale(true, 101, 100));
        assert!(!is_stale(true, 100, 100));
    }

    #[test]
    fn a_disabled_target_never_counts_as_stale() {
        assert!(!is_stale(false, 1, 1000));
    }
}
