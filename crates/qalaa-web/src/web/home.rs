//! The home page: a greeting, four stat cards, what needs attention, and the setup guide.
//! Every number comes from rows the panel already stores. Nothing here talks to a server.

use std::time::{SystemTime, UNIX_EPOCH};

use axum::Form;
use axum::extract::{Extension, Query, State};
use axum::http::StatusCode;
use axum::response::Response;
use qalaa_core::auth::policy::Action;
use qalaa_core::home::{HomeSummary, setup_steps, steps_left};
use qalaa_core::home_cards::{self, Cards, Facts, Problem};
use qalaa_core::home_store;
use qalaa_core::i18n::{Locale, t};
use serde::Deserialize;

use super::common::{authorize, nav};
use super::ctx::Ctx;
use super::home_table::{self, TableQuery};
use super::html::{alert, esc, form, hidden, page, redirect};
use super::state::AppState;

fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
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
    }))
}

pub async fn get(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Query(q): Query<TableQuery>,
) -> Response {
    let a = match authorize(&st, &cx, Action::ViewServers, "home").await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let l = cx.locale;
    let loaded = async {
        let now = now_secs();
        let facts = home_store::load_facts(&st.pool, now).await?;
        let dismissed = home_store::dismissals(&st.pool, a.info.user_id).await?;
        let rows = home_store::load_server_rows(&st.pool, now).await?;
        Ok::<_, sqlx::Error>((facts, dismissed, rows))
    }
    .await;
    match loaded {
        Ok((facts, dismissed, rows)) => {
            let items = home_cards::visible(home_cards::problems(&facts), &dismissed);
            let table = home_table::render(l, rows, q.view(), facts.now);
            let body = render(l, &a.info.username, &cx.csrf, &facts, &items, &table);
            page(l, StatusCode::OK, "home.title", &nav(&cx), &body)
        }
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

#[derive(Deserialize)]
pub struct DismissForm {
    pub key: String,
}

/// Hides one item for the signed-in user, in the state it has now. The state is read again
/// here, never taken from the form, so a request cannot dismiss a state that did not exist.
pub async fn dismiss_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Form(f): Form<DismissForm>,
) -> Response {
    let a = match authorize(&st, &cx, Action::ViewServers, "home").await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let facts = match home_store::load_facts(&st.pool, now_secs()).await {
        Ok(x) => x,
        Err(e) => {
            tracing::error!("home dismiss failed to read: {e}");
            return super::common::internal(cx.locale);
        }
    };
    if let Some(p) = home_cards::problems(&facts)
        .iter()
        .find(|p| p.key() == f.key)
        && let Err(e) =
            home_store::dismiss(&st.pool, a.info.user_id, &p.key(), &p.fingerprint).await
    {
        tracing::error!("home dismiss failed: {e}");
        return super::common::internal(cx.locale);
    }
    redirect("/home")
}

fn card(l: Locale, label: &str, value: &str, sub: &str) -> String {
    format!(
        "<div class=\"card\"><h2>{}</h2><p class=\"big\">{}</p><p class=\"sub\">{}</p></div>",
        esc(&t(l, label)),
        value,
        sub
    )
}

fn no_data(l: Locale) -> String {
    esc(&t(l, "home.card.no_data"))
}

/// Value and line under it for a "n of total" card. `bad` is how many are known down.
fn ratio(
    l: Locale,
    on: Option<usize>,
    total: usize,
    bad: usize,
    all_ok: &str,
    bad_key: &str,
) -> (String, String) {
    let Some(n) = on else {
        return (no_data(l), String::new());
    };
    let line = if bad > 0 {
        format!("{bad} {}", esc(&t(l, bad_key)))
    } else if total == 0 {
        esc(&t(l, "home.card.none_yet"))
    } else if n == total {
        esc(&t(l, all_ok))
    } else {
        no_data(l)
    };
    (format!("{n}/{total}"), line)
}

fn cards_html(l: Locale, c: &Cards) -> String {
    let (sv, sl) = ratio(
        l,
        c.servers_online,
        c.servers_total,
        c.servers_down,
        "home.card.all_online",
        "home.card.down",
    );
    let (av, al) = ratio(
        l,
        c.apps_running,
        c.apps_total,
        c.apps_down,
        "home.card.all_running",
        "home.card.not_running",
    );
    let uptime = c
        .uptime_pct
        .map_or_else(|| no_data(l), |p| format!("{p:.2}%"));
    let monitors = if c.monitors == 0 {
        esc(&t(l, "home.card.no_monitors"))
    } else {
        format!(
            "{} {}, {} {}",
            c.monitors,
            esc(&t(l, "home.card.monitors")),
            c.monitors_up,
            esc(&t(l, "home.card.monitors_up"))
        )
    };
    let cpu = c.cpu_pct.map_or_else(|| no_data(l), |p| format!("{p:.0}%"));
    format!(
        "<div class=\"cards\">{}{}{}{}</div>",
        card(l, "home.card.servers", &sv, &sl),
        card(l, "home.card.apps", &av, &al),
        card(l, "home.card.uptime", &uptime, &monitors),
        card(l, "home.card.cpu", &cpu, ""),
    )
}

fn item_html(l: Locale, csrf: &str, p: &Problem) -> String {
    let who = if p.subject.is_empty() {
        String::new()
    } else {
        format!("<strong>{}</strong> ", esc(&p.subject))
    };
    let metric = if p.metric.is_empty() {
        String::new()
    } else {
        format!(" ({})", esc(&t(l, &home_cards::metric_key(&p.metric))))
    };
    let dismiss = form(
        "/home/dismiss",
        csrf,
        &format!(
            "{}<button type=\"submit\">{}</button>",
            hidden("key", &p.key()),
            esc(&t(l, "home.dismiss"))
        ),
    );
    format!(
        "<li class=\"attn-item\"><span>{who}{}{metric}</span>\
         <span class=\"attn-act\"><a href=\"{}\">{}</a>{dismiss}</span></li>",
        esc(&t(l, p.kind.key())),
        p.kind.href(),
        esc(&t(l, "home.review"))
    )
}

fn render(l: Locale, name: &str, csrf: &str, f: &Facts, items: &[Problem], table: &str) -> String {
    let (key, with_number) = home_cards::summary_key(items.len());
    let line = if with_number {
        format!("{} {}", items.len(), esc(&t(l, key)))
    } else {
        esc(&t(l, key))
    };
    let attn = if items.is_empty() {
        format!("<p>{}</p>", esc(&t(l, "home.nothing")))
    } else {
        let li: String = items.iter().map(|p| item_html(l, csrf, p)).collect();
        format!("<ul class=\"attn\">{li}</ul>")
    };

    let setup = HomeSummary {
        servers: f.servers.len(),
        apps: f.apps.len(),
        backup_targets: f.targets.len(),
        users: f.users,
    };
    let steps = setup_steps(&setup);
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
        "<section><h2>{}, {}</h2><p class=\"sum\">{line}</p></section>\
         {}\
         <section><h2>{}</h2>{attn}</section>{table}\
         <section id=\"setup\"><h2>{} ({done}/{})</h2><ol>{guide}</ol></section>",
        esc(&t(l, "home.hello")),
        esc(name),
        cards_html(l, &home_cards::cards(f)),
        esc(&t(l, "home.attention")),
        esc(&t(l, "home.setup")),
        steps.len(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use qalaa_core::home_cards::{ServerFact, problems};
    use uuid::Uuid;

    fn down_server() -> Facts {
        Facts {
            now: 100,
            servers: vec![ServerFact {
                id: Uuid::from_u128(1),
                name: "edge".into(),
                up: Some(false),
                last_up: 0,
                cpu: None,
            }],
            users: 2,
            ..Facts::default()
        }
    }

    #[test]
    fn an_empty_panel_links_to_adding_a_server() {
        let f = Facts {
            users: 1,
            ..Facts::default()
        };
        let html = render(Locale::En, "owner", "tok", &f, &problems(&f), "");
        assert!(html.contains("href=\"/servers/new\""));
        assert!(html.contains("(0/4)"));
    }

    #[test]
    fn an_item_has_a_review_link_and_a_dismiss_form_with_csrf() {
        let f = down_server();
        let items = problems(&f);
        let html = render(Locale::En, "owner", "tok123", &f, &items, "");
        assert!(html.contains("<strong>edge</strong>"));
        assert!(html.contains("action=\"/home/dismiss\""));
        assert!(html.contains("name=\"csrf\" value=\"tok123\""));
        assert!(html.contains("name=\"key\""));
        assert!(html.contains(">Review<") && html.contains(">Dismiss<"));
        assert!(html.contains("Two things need a look"));
    }

    #[test]
    fn the_attention_section_comes_before_the_servers_table() {
        let f = down_server();
        let table = "<section class=\"srv-table\">T</section>";
        let html = render(Locale::En, "owner", "tok", &f, &problems(&f), table);
        let cards = html.find("class=\"cards\"").unwrap_or(usize::MAX);
        let attn = html.find("Needs attention").unwrap_or(usize::MAX);
        let tbl = html.find(table).unwrap_or(usize::MAX);
        let setup = html.find("id=\"setup\"").unwrap_or(usize::MAX);
        assert!(
            cards < attn && attn < tbl && tbl < setup,
            "{cards} {attn} {tbl} {setup}"
        );
    }

    #[test]
    fn a_complete_healthy_panel_says_nothing_needs_attention() {
        let f = Facts {
            users: 2,
            ..Facts::default()
        };
        let html = render(Locale::En, "owner", "tok", &f, &[], "");
        assert!(html.contains("All good"));
        assert!(html.contains("Nothing needs your attention"));
    }

    #[test]
    fn missing_data_shows_no_data_never_a_zero() {
        let html = cards_html(Locale::En, &home_cards::cards(&Facts::default()));
        assert!(html.contains("No data"));
        assert!(!html.contains("0%"));
    }

    #[test]
    fn the_name_is_escaped() {
        let html = render(Locale::En, "<b>x</b>", "t", &Facts::default(), &[], "");
        assert!(!html.contains("<b>x</b>"));
    }

    #[test]
    fn arabic_renders_without_missing_keys() {
        let f = down_server();
        let html = render(Locale::Ar, "owner", "t", &f, &problems(&f), "");
        let key_prefix = ["home", "."].concat();
        assert!(!html.contains(&key_prefix));
    }
}
