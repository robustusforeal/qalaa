//! The app store: the built-in one-click apps with a search box, a category filter and one
//! info page per app. Picking one opens the normal new-app form pre-filled (see
//! `apps::new_get`); nothing is created here, so an install is exactly the manual path.

use crate::html;
use crate::web::markup::Markup;
use axum::extract::{Extension, Path, Query, State};
use axum::http::StatusCode;
use axum::response::Response;
use qalaa_core::auth::policy::Action;
use qalaa_core::database::Engine;
use qalaa_core::i18n::{Locale, t};
use qalaa_core::templates::{self, Category, EnvKind, TEMPLATES, Template};
use serde::Deserialize;

use crate::web::apps::app_pages::desc;
use crate::web::common::{authorize, nav, not_found};
use crate::web::ctx::Ctx;
use crate::web::html::{esc, page, submit};
use crate::web::state::AppState;

/// A search text longer than this is cut: it only has to match names and descriptions.
const MAX_QUERY_CHARS: usize = 100;

#[derive(Deserialize)]
pub struct StoreQuery {
    #[serde(default)]
    q: String,
    #[serde(default)]
    category: String,
}

fn db_desc_key(e: Engine) -> &'static str {
    match e {
        Engine::Postgres => "templates.db.postgres",
        Engine::Mysql => "templates.db.mysql",
        Engine::Redis => "templates.db.redis",
    }
}

/// True when `needle` (already lower-case, may be empty) is in any of the given texts.
fn found_in(needle: &str, texts: &[&str]) -> bool {
    needle.is_empty() || texts.iter().any(|x| x.to_lowercase().contains(needle))
}

/// Whether an app shows for the search text and the category. The text matches the name, the
/// id, the description, the image and the category name, in the language of the page.
pub(in crate::web) fn matches(
    l: Locale,
    tpl: &Template,
    needle: &str,
    cat: Option<Category>,
) -> bool {
    cat.is_none_or(|c| c == tpl.category)
        && found_in(
            needle,
            &[
                tpl.name,
                tpl.id,
                &desc(l, tpl),
                tpl.repo,
                &t(l, tpl.category.key()),
            ],
        )
}

fn filter_form(l: Locale, q: &str, cat: Option<Category>) -> Markup {
    let options: Markup = Category::ALL
        .iter()
        .map(|c| {
            html!(
                "<option value=\"{}\"{}>{}</option>",
                c.as_str(),
                if Some(*c) == cat { " selected" } else { "" },
                esc(&t(l, c.key()))
            )
        })
        .collect::<Markup>();
    html!(
        "<form method=\"get\" action=\"/apps/templates\" role=\"search\">\
         <p><label>{}<br><input type=\"search\" name=\"q\" value=\"{}\" maxlength=\"{MAX_QUERY_CHARS}\" \
         autocomplete=\"off\"></label></p>\
         <p><label>{}<br><select name=\"category\"><option value=\"\">{}</option>{options}</select></label></p>{}</form>",
        esc(&t(l, "store.search")),
        esc(q),
        esc(&t(l, "store.category")),
        esc(&t(l, "store.all")),
        submit(l, "store.filter"),
        MAX_QUERY_CHARS = MAX_QUERY_CHARS,
        options = options,
    )
}

pub async fn list_get(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Query(query): Query<StoreQuery>,
) -> Response {
    if let Err(r) = authorize(&st, &cx, Action::ManageApps, "apps").await {
        return r;
    }
    let l = cx.locale;
    let q: String = query.q.trim().chars().take(MAX_QUERY_CHARS).collect();
    let needle = q.to_lowercase();
    let cat = Category::parse(&query.category);
    let rows: Markup = TEMPLATES
        .iter()
        .filter(|x| matches(l, x, &needle, cat))
        .map(|x| {
            html!(
                "<tr><td><a href=\"/apps/templates/{id}\">{name}</a></td><td>{cat}</td><td>{desc}</td>\
                 <td class=\"mono\" dir=\"ltr\">{repo}:{tag}</td>\
                 <td><a href=\"/apps/new?template={id}\">{use_}</a></td></tr>",
                name = esc(x.name),
                cat = esc(&t(l, x.category.key())),
                desc = esc(&desc(l, x)),
                repo = esc(x.repo),
                tag = esc(x.tag),
                id = esc(x.id),
                use_ = esc(&t(l, "templates.use")),
            )
        })
        .collect::<Markup>();
    // The databases are created by the managed database path, which gives each a
    // persistent volume and a generated password; the form there is pre-selected. They have
    // no category, so a category filter hides them.
    let db_rows: Markup = Engine::ALL
        .iter()
        .filter(|e| {
            cat.is_none()
                && found_in(
                    &needle,
                    &[
                        &t(l, &format!("databases.engine.{}", e.as_str())),
                        &t(l, db_desc_key(**e)),
                        e.repo(),
                    ],
                )
        })
        .map(|e| {
            html!(
                "<tr><td>{name}</td><td></td><td>{desc}</td><td class=\"mono\" dir=\"ltr\">{repo}:{tag}</td>\
                 <td><a href=\"/databases/new?engine={id}\">{use_}</a></td></tr>",
                name = esc(&t(l, &format!("databases.engine.{}", e.as_str()))),
                desc = esc(&t(l, db_desc_key(*e))),
                repo = esc(e.repo()),
                tag = esc(e.tag()),
                id = e.as_str(),
                use_ = esc(&t(l, "templates.use")),
            )
        })
        .collect::<Markup>();
    let head = html!(
        "<tr><th scope=\"col\">{}</th><th scope=\"col\">{}</th><th scope=\"col\"></th>\
         <th scope=\"col\">{}</th><th scope=\"col\"></th></tr>",
        esc(&t(l, "apps.col.name")),
        esc(&t(l, "store.category")),
        esc(&t(l, "templates.image")),
    );
    let apps = if rows.is_empty() {
        Markup::default()
    } else {
        html!(
            "<table><thead>{head}</thead><tbody>{rows}</tbody></table>",
            head = head,
            rows = rows
        )
    };
    let dbs = if db_rows.is_empty() {
        Markup::default()
    } else {
        html!(
            "<h2>{}</h2><p>{}</p><table><thead>{head}</thead><tbody>{db_rows}</tbody></table>",
            esc(&t(l, "templates.databases")),
            esc(&t(l, "templates.databases_note")),
            head = head,
            db_rows = db_rows,
        )
    };
    let none = if rows.is_empty() && db_rows.is_empty() {
        html!("<p>{}</p>", esc(&t(l, "store.none")))
    } else {
        Markup::default()
    };
    let body = html!(
        "<p>{}</p>{}{apps}{dbs}{none}",
        esc(&t(l, "templates.intro")),
        filter_form(l, &q, cat),
        apps = apps,
        dbs = dbs,
        none = none,
    );
    page(l, StatusCode::OK, "templates.title", &nav(&cx), &body)
}

fn info_row(l: Locale, key: &str, value: &Markup) -> Markup {
    html!(
        "<tr><th scope=\"row\">{}</th><td>{value}</td></tr>",
        esc(&t(l, key)),
        value = value
    )
}

/// One line per environment variable: its name and what fills it.
fn env_list(l: Locale, tpl: &Template) -> Markup {
    if tpl.env.is_empty() {
        return html!("-");
    }
    let items: Markup = tpl
        .env
        .iter()
        .map(|v| {
            let how = match v.kind {
                EnvKind::Plain(d) => html!("= {}", esc(d)),
                EnvKind::Secret => esc(&t(l, "store.env.secret")),
                EnvKind::Generated => esc(&t(l, "store.env.generated")),
            };
            html!(
                "<li><span class=\"mono\" dir=\"ltr\">{}</span> {how}</li>",
                esc(v.key),
                how = how
            )
        })
        .collect::<Markup>();
    html!("<ul>{items}</ul>", items = items)
}

fn volume_list(tpl: &Template) -> Markup {
    if tpl.volumes.is_empty() {
        return html!("-");
    }
    let items: Markup = tpl
        .volumes
        .iter()
        .map(|(name, path)| {
            html!(
                "<li><span class=\"mono\" dir=\"ltr\">{} : {}</span></li>",
                esc(name),
                esc(path)
            )
        })
        .collect::<Markup>();
    html!("<ul>{items}</ul>", items = items)
}

/// The info page of one app: image and version, resources, port, volumes, variables,
/// license and the upstream project, with the link that starts the normal install form.
pub async fn detail_get(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path(id): Path<String>,
) -> Response {
    if let Err(r) = authorize(&st, &cx, Action::ManageApps, "apps").await {
        return r;
    }
    let l = cx.locale;
    let Some(tpl) = templates::find(&id) else {
        return not_found(l);
    };
    let mono = |s: &str| html!("<span class=\"mono\" dir=\"ltr\">{}</span>", esc(s));
    let rows = [
        info_row(l, "store.category", &esc(&t(l, tpl.category.key()))),
        info_row(
            l,
            "templates.image",
            &mono(&format!("{}:{}", tpl.repo, tpl.tag)),
        ),
        info_row(l, "store.port", &mono(&tpl.port.to_string())),
        info_row(l, "store.health", &mono(tpl.health)),
        info_row(
            l,
            "store.resources",
            &html!(
                "{} {} MB, {} {} MB",
                esc(&t(l, "store.ram")),
                tpl.min_ram_mb,
                esc(&t(l, "store.disk")),
                tpl.min_disk_mb
            ),
        ),
        info_row(l, "store.volumes", &volume_list(tpl)),
        info_row(l, "store.env", &env_list(l, tpl)),
        info_row(l, "store.license", &esc(tpl.license)),
        info_row(
            l,
            "store.upstream",
            &html!(
                "<a href=\"{u}\" rel=\"noopener noreferrer\" dir=\"ltr\">{u}</a>",
                u = esc(tpl.url)
            ),
        ),
    ]
    .into_iter()
    .collect::<Markup>();
    let body = html!(
        "<h2>{}</h2><p>{}</p><table><tbody>{rows}</tbody></table>\
         <p><a href=\"/apps/new?template={}\">{}</a> <a href=\"/apps/templates\">{}</a></p>",
        esc(tpl.name),
        esc(&desc(l, tpl)),
        esc(tpl.id),
        esc(&t(l, "store.install")),
        esc(&t(l, "store.back")),
        rows = rows,
    );
    page(l, StatusCode::OK, "store.detail", &nav(&cx), &body)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tpl(id: &str) -> &'static Template {
        let Some(t) = templates::find(id) else {
            panic!("no template {id}");
        };
        t
    }

    #[test]
    fn the_search_text_matches_name_description_image_and_category() {
        let g = tpl("grafana");
        for needle in ["grafana", "dashboards", "grafana/grafana", "monitor"] {
            assert!(matches(Locale::En, g, needle, None), "{needle}");
        }
        assert!(matches(Locale::En, g, "", None), "no text shows everything");
        assert!(!matches(Locale::En, g, "wordpress", None));
    }

    #[test]
    fn the_category_filter_keeps_only_that_category() {
        let g = tpl("grafana");
        assert!(matches(Locale::En, g, "", Some(Category::Monitoring)));
        assert!(!matches(Locale::En, g, "", Some(Category::Cms)));
        // Every app is reachable through exactly its own category.
        for t in TEMPLATES {
            let hits = Category::ALL
                .iter()
                .filter(|c| matches(Locale::En, t, "", Some(**c)))
                .count();
            assert_eq!(hits, 1, "{}", t.id);
        }
    }

    #[test]
    fn the_filter_form_escapes_the_text_and_marks_the_category() {
        let h = filter_form(Locale::En, "a\"<b", Some(Category::Cms));
        assert!(h.contains("value=\"a&quot;&lt;b\""), "{h}");
        assert!(h.contains("<option value=\"cms\" selected>"), "{h}");
        assert!(h.contains("method=\"get\"") && !h.contains("csrf"));
    }

    #[test]
    fn the_info_rows_show_secrets_by_name_only() {
        let l = Locale::En;
        let umami = env_list(l, tpl("umami"));
        assert!(umami.contains("DATABASE_URL") && umami.contains("APP_SECRET"));
        let grafana = env_list(l, tpl("grafana"));
        assert!(grafana.contains("GF_USERS_ALLOW_SIGN_UP") && grafana.contains("= false"));
        assert_eq!(env_list(l, tpl("whoami")), Markup::trusted("-"));
        assert!(volume_list(tpl("gitea")).contains("data : /var/lib/gitea"));
    }
}
