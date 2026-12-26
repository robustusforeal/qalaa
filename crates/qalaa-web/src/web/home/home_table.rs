//! The servers table under the home cards. It only draws rows `home_store` read from
//! stored samples and backups. Sorting and paging are plain links, so it works without
//! scripts. Every word comes from a fixed list, a translation or a number; names are escaped.

use qalaa_core::home::servers::{
    Level, Page, ServerRow, Sort, bar_width, level, paginate, since, sort_rows,
};
use qalaa_core::i18n::{Locale, t};
use serde::Deserialize;

use crate::web::html::esc;

#[derive(Debug, Default, Deserialize)]
pub struct TableQuery {
    pub sort: Option<String>,
    pub dir: Option<String>,
    pub page: Option<String>,
}

/// What the query string asked for, with anything odd turned into the default.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct View {
    pub sort: Sort,
    pub desc: bool,
    pub page: Option<usize>,
}

impl TableQuery {
    pub fn view(&self) -> View {
        View {
            sort: Sort::parse(self.sort.as_deref()),
            desc: self.dir.as_deref() == Some("desc"),
            page: self.page.as_deref().and_then(|p| p.parse().ok()),
        }
    }
}

/// A link to the home page in this order. Only fixed words and numbers go in.
fn href(sort: Sort, desc: bool, page: usize) -> String {
    if sort == Sort::Problems {
        return if page > 1 {
            format!("/home?page={page}")
        } else {
            "/home".to_owned()
        };
    }
    let dir = if desc { "&amp;dir=desc" } else { "" };
    let pg = if page > 1 {
        format!("&amp;page={page}")
    } else {
        String::new()
    };
    format!("/home?sort={}{dir}{pg}", sort.code())
}

fn text(l: Locale, key: &str) -> String {
    esc(&t(l, key))
}

fn status(l: Locale, up: Option<bool>) -> String {
    let (class, key) = match up {
        Some(true) => ("up", "home.srv.online"),
        Some(false) => ("down", "home.srv.offline"),
        None => ("unk", "home.srv.unknown"),
    };
    format!(
        "<span class=\"dot dot-{class}\" aria-hidden=\"true\"></span> {}",
        text(l, key)
    )
}

fn bar(l: Locale, label_key: &str, v: Option<f64>) -> String {
    let label = text(l, label_key);
    let Some(p) = v else {
        return format!(
            "<span class=\"ld\"><span class=\"ld-l\">{label}</span>\
             <span class=\"ld-n\">{}</span></span>",
            text(l, "home.card.no_data")
        );
    };
    let (class, mark) = match level(p) {
        Level::Ok => ("", String::new()),
        Level::Warn => (
            " lv-warn",
            format!(
                "<span aria-hidden=\"true\">!</span><span class=\"sr\"> {}</span>",
                text(l, "home.srv.level.warn")
            ),
        ),
        Level::Crit => (
            " lv-crit",
            format!(
                "<span aria-hidden=\"true\">!!</span><span class=\"sr\"> {}</span>",
                text(l, "home.srv.level.crit")
            ),
        ),
    };
    format!(
        "<span class=\"ld\"><span class=\"ld-l\">{label}</span>\
         <span class=\"bar\" aria-hidden=\"true\"><i class=\"{} w{}\"></i></span>\
         <span class=\"ld-n{class}\">{p:.0}%{mark}</span></span>",
        class.trim(),
        bar_width(p)
    )
}

fn services(l: Locale, r: &ServerRow) -> String {
    if r.apps_total == 0 {
        return text(l, "home.srv.no_apps");
    }
    if r.apps_probed == 0 {
        return format!(
            "<span class=\"muted\">{}</span>",
            text(l, "home.srv.unknown")
        );
    }
    let line = t(l, "home.srv.services")
        .replace("{r}", &r.apps_running.to_string())
        .replace("{t}", &r.apps_total.to_string());
    let class = if r.apps_running < r.apps_probed {
        " class=\"err\""
    } else {
        ""
    };
    format!("<span{class}>{}</span>", esc(&line))
}

fn backup(l: Locale, r: &ServerRow, now: i64) -> String {
    let Some(at) = r.last_backup else {
        return format!("<span class=\"err\">{}</span>", text(l, "home.srv.never"));
    };
    let (key, n) = since(l, now, at);
    let when = match n {
        Some(n) => t(l, &key).replace("{n}", &n.to_string()),
        None => t(l, &key),
    };
    if r.backup_overdue {
        format!(
            "<span class=\"err\">{} ({})</span>",
            esc(&when),
            text(l, "home.srv.overdue")
        )
    } else {
        esc(&when)
    }
}

fn row_html(l: Locale, r: &ServerRow, now: i64) -> String {
    let unknown = format!(
        "<span class=\"muted\">{}</span>",
        text(l, "home.srv.unknown")
    );
    format!(
        "<tr><td><a href=\"/servers/{}/containers\">{}</a><br>{}</td><td>{unknown}</td>\
         <td class=\"loads\">{}{}{}</td><td>{}</td><td>{unknown}</td><td>{}</td></tr>",
        r.id,
        esc(&r.name),
        status(l, r.up),
        bar(l, "home.srv.cpu", r.cpu),
        bar(l, "home.srv.mem", r.mem),
        bar(l, "home.srv.disk", r.disk),
        services(l, r),
        backup(l, r, now),
    )
}

fn head(l: Locale, v: View) -> String {
    let cols = [
        (Sort::Server, "home.srv.col.server"),
        (Sort::Where, "home.srv.col.where"),
        (Sort::Load, "home.srv.col.load"),
        (Sort::Services, "home.srv.col.services"),
        (Sort::Updates, "home.srv.col.updates"),
        (Sort::Backup, "home.srv.col.backup"),
    ];
    let th: String = cols
        .iter()
        .map(|(s, key)| {
            let on = v.sort == *s;
            let (aria, mark) = match (on, v.desc) {
                (true, true) => (" aria-sort=\"descending\"", " \u{2193}"),
                (true, false) => (" aria-sort=\"ascending\"", " \u{2191}"),
                _ => ("", ""),
            };
            // A second click on the active column flips it.
            let link = href(*s, on && !v.desc, 1);
            format!(
                "<th scope=\"col\"{aria}><a href=\"{link}\">{}{mark}</a></th>",
                text(l, key)
            )
        })
        .collect();
    format!("<thead><tr>{th}</tr></thead>")
}

fn pager(l: Locale, v: View, p: Page) -> String {
    let all = format!("<a href=\"/\">{}</a>", text(l, "home.srv.all"));
    if p.pages < 2 {
        return format!("<p class=\"pager\">{all}</p>");
    }
    let nav = |to: usize, key: &str, on: bool| {
        if on {
            format!(
                "<a href=\"{}\">{}</a>",
                href(v.sort, v.desc, to),
                text(l, key)
            )
        } else {
            String::new()
        }
    };
    let label = t(l, "home.srv.page")
        .replace("{p}", &p.number.to_string())
        .replace("{n}", &p.pages.to_string());
    format!(
        "<p class=\"pager\">{} <span>{}</span> {} {all}</p>",
        nav(p.number.saturating_sub(1), "home.srv.prev", p.number > 1),
        esc(&label),
        nav(p.number + 1, "home.srv.next", p.number < p.pages),
    )
}

/// The whole section. Empty when the panel has no server, the setup guide covers that.
pub fn render(l: Locale, mut rows: Vec<ServerRow>, v: View, now: i64) -> String {
    if rows.is_empty() {
        return String::new();
    }
    sort_rows(&mut rows, v.sort, v.desc, now);
    let p = paginate(rows.len(), v.page);
    let body: String = rows[p.start..p.end]
        .iter()
        .map(|r| row_html(l, r, now))
        .collect();
    format!(
        "<section class=\"srv-table\"><h2>{}</h2><table>{}<tbody>{body}</tbody></table>{}</section>",
        text(l, "home.srv.title"),
        head(l, v),
        pager(l, v, p)
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    fn row(name: &str) -> ServerRow {
        ServerRow {
            id: Uuid::from_u128(7),
            name: name.into(),
            up: Some(true),
            cpu: Some(12.0),
            mem: Some(75.0),
            disk: Some(95.0),
            apps_total: 2,
            apps_running: 2,
            apps_probed: 2,
            last_backup: Some(1_000_000 - 5 * 3600),
            backup_overdue: false,
        }
    }

    fn view() -> View {
        TableQuery::default().view()
    }

    #[test]
    fn a_row_shows_status_word_numbers_and_both_unknown_cells() {
        let html = render(Locale::En, vec![row("edge")], view(), 1_000_000);
        assert!(html.contains("Online"));
        assert!(html.contains("12%") && html.contains("75%") && html.contains("95%"));
        assert!(html.contains("2 of 2 running"));
        assert!(html.contains("5 hours ago"));
        assert_eq!(html.matches(">Unknown<").count(), 2, "where and updates");
        assert!(html.contains("href=\"/servers/00000000-0000-0000-0000-000000000007/containers\""));
        assert!(
            html.contains("class=\" w95\"") || html.contains("lv-crit w95"),
            "{html}"
        );
    }

    #[test]
    fn colour_is_never_the_only_signal() {
        let html = render(Locale::En, vec![row("edge")], view(), 1_000_000);
        assert!(html.contains("lv-warn") && html.contains("lv-crit"));
        assert!(html.contains("> High<") && html.contains("> Critical<"));
        let mut r = row("x");
        r.up = Some(false);
        let html = render(Locale::En, vec![r], view(), 1_000_000);
        assert!(html.contains("Offline"));
    }

    #[test]
    fn never_and_overdue_backups_are_red_and_say_so() {
        let mut never = row("a");
        never.last_backup = None;
        let html = render(Locale::En, vec![never], view(), 1_000_000);
        assert!(html.contains("<span class=\"err\">Never</span>"));
        let mut late = row("b");
        late.backup_overdue = true;
        let html = render(Locale::En, vec![late], view(), 1_000_000);
        assert!(html.contains("class=\"err\">5 hours ago (overdue)"));
    }

    #[test]
    fn missing_samples_say_no_data_not_zero() {
        let mut r = row("a");
        (r.cpu, r.mem, r.disk) = (None, None, None);
        r.apps_total = 0;
        let html = render(Locale::En, vec![r], view(), 1_000_000);
        assert_eq!(html.matches("No data").count(), 3);
        assert!(!html.contains("0%"));
        assert!(html.contains("No apps"));
    }

    #[test]
    fn names_are_escaped() {
        let html = render(Locale::En, vec![row("<script>x</script>")], view(), 1);
        assert!(!html.contains("<script>"));
        assert!(html.contains("&lt;script&gt;"));
    }

    #[test]
    fn no_servers_draw_nothing() {
        assert!(render(Locale::En, vec![], view(), 1).is_empty());
    }

    #[test]
    fn eleven_rows_make_two_pages_and_links_keep_the_sort() {
        let rows: Vec<ServerRow> = (0..11).map(|i| row(&format!("s{i:02}"))).collect();
        let q = TableQuery {
            sort: Some("load".into()),
            dir: Some("desc".into()),
            page: Some("1".into()),
        };
        let html = render(Locale::En, rows, q.view(), 1_000_000);
        assert_eq!(html.matches("<tr><td>").count(), 10);
        assert!(html.contains("href=\"/home?sort=load&amp;dir=desc&amp;page=2\">Next"));
        assert!(html.contains("Page 1 of 2"));
        assert!(html.contains("<a href=\"/\">All servers</a>"));
        assert!(html.contains("aria-sort=\"descending\""));
    }

    #[test]
    fn header_links_flip_the_active_column_and_reset_the_page() {
        let q = TableQuery {
            sort: Some("backup".into()),
            dir: None,
            page: Some("3".into()),
        };
        let html = render(Locale::En, vec![row("a")], q.view(), 1);
        assert!(html.contains("href=\"/home?sort=backup&amp;dir=desc\""));
        assert!(html.contains("href=\"/home?sort=load\""));
    }

    #[test]
    fn every_header_cell_is_a_column_header_and_sorting_keeps_aria_sort() {
        let q = TableQuery {
            sort: Some("load".into()),
            dir: Some("desc".into()),
            page: None,
        };
        let html = render(Locale::En, vec![row("a")], q.view(), 1);
        assert_eq!(html.matches("<th ").count(), 6);
        assert_eq!(html.matches("<th scope=\"col\"").count(), 6);
        assert!(!html.contains("<th>"));
        assert!(html.contains("<th scope=\"col\" aria-sort=\"descending\"><a href="));
    }

    #[test]
    fn hostile_query_values_are_ignored() {
        let q = TableQuery {
            sort: Some("\"><script>".into()),
            dir: Some("sideways".into()),
            page: Some("-4".into()),
        };
        let v = q.view();
        assert_eq!(
            v,
            View {
                sort: Sort::Problems,
                desc: false,
                page: None
            }
        );
        let html = render(Locale::En, vec![row("a")], v, 1);
        assert!(!html.contains("<script>"));
    }

    #[test]
    fn arabic_renders_without_missing_keys() {
        let mut never = row("a");
        never.last_backup = None;
        let rows = vec![row("b"), never];
        let html = render(Locale::Ar, rows, view(), 1_000_000);
        assert!(!html.contains(&["home", ".srv"].concat()));
    }
}
