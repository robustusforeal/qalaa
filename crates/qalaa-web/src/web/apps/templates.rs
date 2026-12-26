//! The app store: the built-in one-click apps with a search box, a category filter and one
//! info page per app. Picking one opens the normal new-app form pre-filled (see
//! `apps::new_get`); nothing is created here, so an install is exactly the manual path.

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

fn filter_form(l: Locale, q: &str, cat: Option<Category>) -> String {
    let options: String = Category::ALL
        .iter()
        .map(|c| {
            format!(
                "<option value=\"{}\"{}>{}</option>",
                c.as_str(),
                if Some(*c) == cat { " selected" } else { "" },
                esc(&t(l, c.key()))
            )
        })
        .collect();
    format!(
        "<form method=\"get\" action=\"/apps/templates\" role=\"search\">\
         <p><label>{}<br><input type=\"search\" name=\"q\" value=\"{}\" maxlength=\"{MAX_QUERY_CHARS}\" \
         autocomplete=\"off\"></label></p>\
         <p><label>{}<br><select name=\"category\"><option value=\"\">{}</option>{options}</select></label></p>{}</form>",
        esc(&t(l, "store.search")),
        esc(q),
        esc(&t(l, "store.category")),
        esc(&t(l, "store.all")),
        submit(l, "store.filter"),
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
    let rows: String = TEMPLATES
        .iter()
        .filter(|x| matches(l, x, &needle, cat))
        .map(|x| {
            format!(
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
        .collect();
    // The databases are created by the managed database path, which gives each a
    // persistent volume and a generated password; the form there is pre-selected. They have
    // no category, so a category filter hides them.
    let db_rows: String = Engine::ALL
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
            format!(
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
        .collect();
    let head = format!(
        "<tr><th scope=\"col\">{}</th><th scope=\"col\">{}</th><th scope=\"col\"></th>\
         <th scope=\"col\">{}</th><th scope=\"col\"></th></tr>",
        esc(&t(l, "apps.col.name")),
        esc(&t(l, "store.category")),
        esc(&t(l, "templates.image")),
    );
    let apps = if rows.is_empty() {
        String::new()
    } else {
        format!("<table><thead>{head}</thead><tbody>{rows}</tbody></table>")
    };
    let dbs = if db_rows.is_empty() {
        String::new()
    } else {
        format!(
            "<h2>{}</h2><p>{}</p><table><thead>{head}</thead><tbody>{db_rows}</tbody></table>",
            esc(&t(l, "templates.databases")),
            esc(&t(l, "templates.databases_note")),
        )
    };
    let none = if rows.is_empty() && db_rows.is_empty() {
        format!("<p>{}</p>", esc(&t(l, "store.none")))
    } else {
        String::new()
    };
    let body = format!(
        "<p>{}</p>{}{apps}{dbs}{none}",
        esc(&t(l, "templates.intro")),
        filter_form(l, &q, cat),
    );
    page(l, StatusCode::OK, "templates.title", &nav(&cx), &body)
}

fn info_row(l: Locale, key: &str, value: &str) -> String {
    format!(
        "<tr><th scope=\"row\">{}</th><td>{value}</td></tr>",
        esc(&t(l, key))
    )
}

/// One line per environment variable: its name and what fills it.
fn env_list(l: Locale, tpl: &Template) -> String {
    if tpl.env.is_empty() {
        return "-".to_owned();
    }
    let items: String = tpl
        .env
        .iter()
        .map(|v| {
            let how = match v.kind {
                EnvKind::Plain(d) => format!("= {}", esc(d)),
                EnvKind::Secret => esc(&t(l, "store.env.secret")),
                EnvKind::Generated => esc(&t(l, "store.env.generated")),
            };
            format!(
                "<li><span class=\"mono\" dir=\"ltr\">{}</span> {how}</li>",
                esc(v.key)
            )
        })
        .collect();
    format!("<ul>{items}</ul>")
}

fn volume_list(tpl: &Template) -> String {
    if tpl.volumes.is_empty() {
        return "-".to_owned();
    }
    let items: String = tpl
        .volumes
        .iter()
        .map(|(name, path)| {
            format!(
                "<li><span class=\"mono\" dir=\"ltr\">{} : {}</span></li>",
                esc(name),
                esc(path)
            )
        })
        .collect();
    format!("<ul>{items}</ul>")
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
    let mono = |s: &str| format!("<span class=\"mono\" dir=\"ltr\">{}</span>", esc(s));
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
            &format!(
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
            &format!(
                "<a href=\"{u}\" rel=\"noopener noreferrer\" dir=\"ltr\">{u}</a>",
                u = esc(tpl.url)
            ),
        ),
    ]
    .concat();
    let body = format!(
        "<h2>{}</h2><p>{}</p><table><tbody>{rows}</tbody></table>\
         <p><a href=\"/apps/new?template={}\">{}</a> <a href=\"/apps/templates\">{}</a></p>",
        esc(tpl.name),
        esc(&desc(l, tpl)),
        esc(tpl.id),
        esc(&t(l, "store.install")),
        esc(&t(l, "store.back")),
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
        assert_eq!(env_list(l, tpl("whoami")), "-");
        assert!(volume_list(tpl("gitea")).contains("data : /var/lib/gitea"));
    }
}
