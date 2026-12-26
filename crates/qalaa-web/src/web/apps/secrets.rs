//! An app's env vars and secrets. Owner and Admin can add, replace or delete them. After
//! saving, the page shows only the name, a "set" marker and the time of the last change:
//! no value is ever rendered, logged or written to the audit log. A change does not
//! redeploy by itself; it is read at the next deploy.

use crate::html;
use crate::web::markup::Markup;
use axum::Form;
use axum::extract::{Extension, Path, State};
use axum::http::StatusCode;
use axum::response::Response;
use qalaa_core::apps::env::{self as app_env, Change, Edited, Imported, PasteError};
use qalaa_core::apps::{self, AppRecord};
use qalaa_core::audit::Outcome;
use qalaa_core::auth::policy::Action;
use qalaa_core::i18n::{Locale, t};
use serde::Deserialize;
use uuid::Uuid;

use crate::web::actions;
use crate::web::common::{audit, authorize, internal, nav, not_found, who};
use crate::web::confirm;
use crate::web::ctx::Ctx;
use crate::web::deploys::deploy::refused;
use crate::web::html::{
    alert, anchored, app_done, empty_section, esc, field, form, form_l, hidden, named, page,
    submit, submit_danger, textarea, time,
};
use crate::web::state::AppState;

#[derive(Deserialize)]
pub struct SetForm {
    name: String,
    value: String,
}

#[derive(Deserialize)]
pub struct DeleteForm {
    name: String,
}

/// The form that adds one value, and the one that pastes many.
fn add_forms(l: Locale, csrf: &str, app: Uuid) -> Markup {
    let inner = html!(
        "{}{}{}",
        field(
            l,
            "secrets.field.name",
            "name",
            "text",
            "",
            "required maxlength=\"128\" dir=\"ltr\" autocomplete=\"off\" spellcheck=\"false\""
        ),
        field(
            l,
            "secrets.field.value",
            "value",
            "password",
            "",
            "maxlength=\"4096\" dir=\"ltr\" autocomplete=\"new-password\" spellcheck=\"false\""
        ),
        submit(l, "secrets.save"),
    );
    html!(
        "{}{}",
        anchored(
            "add-secret",
            &form_l(l, &format!("/apps/{}/secrets", app), csrf, &inner)
        ),
        paste_form(l, csrf, app),
    )
}

/// The names the app has, with when each was last changed. Values stay sealed.
pub async fn section(st: &AppState, cx: &Ctx, app: &AppRecord, can_manage: bool) -> Markup {
    let l = cx.locale;
    let title = esc(&t(l, "secrets.title"));
    let names: Vec<String> = match apps::open_env(&st.vault, app.id, &app.env_enc) {
        Ok(env) => env.into_iter().map(|(k, _)| k).collect(),
        Err(e) => {
            tracing::error!("cannot open the env of app {}: {e}", app.id);
            return html!(
                "<h2>{title}</h2>{}",
                alert(l, "secrets.error"),
                title = title
            );
        }
    };
    let changed = app_env::changed_at(&st.pool, app.id)
        .await
        .unwrap_or_else(|e| {
            tracing::error!("env change times of app {} unavailable: {e}", app.id);
            Default::default()
        });
    let rows: Markup = names
        .iter()
        .map(|n| {
            let del = if can_manage {
                form(
                    &format!("/apps/{}/secrets/delete", app.id),
                    &cx.csrf,
                    &html!(
                        "{}{}",
                        hidden("name", n),
                        named(submit_danger(l, "secrets.delete"), n)
                    ),
                )
            } else {
                Markup::default()
            };
            html!(
                "<tr><td class=\"mono\">{}</td><td>{}</td><td>{}</td><td>{del}</td></tr>",
                esc(n),
                esc(&t(l, "secrets.set")),
                time(changed.get(n).map_or("-", String::as_str)),
                del = del,
            )
        })
        .collect::<Markup>();
    let list = if names.is_empty() {
        empty_section(
            l,
            can_manage,
            "secrets.empty_title",
            "secrets.empty",
            "#add-secret",
            "secrets.add_action",
        )
    } else {
        html!(
            "<table><thead><tr><th scope=\"col\">{}</th><th scope=\"col\">{}</th><th scope=\"col\">{}</th><th scope=\"col\"></th></tr></thead>\
             <tbody>{rows}</tbody></table>",
            esc(&t(l, "secrets.col.name")),
            esc(&t(l, "secrets.col.state")),
            esc(&t(l, "secrets.col.changed")),
            rows = rows,
        )
    };
    let add = if can_manage {
        add_forms(l, &cx.csrf, app.id)
    } else {
        Markup::default()
    };
    html!(
        "<h2>{title}</h2><p>{} {}</p>{list}{add}",
        esc(&t(l, "secrets.intro")),
        esc(&t(l, "secrets.next_deploy")),
        title = title,
        list = list,
        add = add,
    )
}

pub async fn set_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path(id): Path<Uuid>,
    Form(f): Form<SetForm>,
) -> Response {
    let name = f.name.trim().to_owned();
    apply(
        st,
        cx,
        id,
        actions::SECRET_SET,
        Change::Set {
            name,
            value: f.value,
        },
    )
    .await
}

pub async fn delete_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path(id): Path<Uuid>,
    Form(f): Form<DeleteForm>,
) -> Response {
    let name = f.name.trim().to_owned();
    if let Err(r) = authorize(&st, &cx, Action::ManageApps, &format!("app:{id}")).await {
        return r;
    }
    let back = format!("/apps/{id}");
    let fields = [("name", name.as_str())];
    if let Some(r) = confirm::ask(
        &cx,
        "secrets.delete",
        &name,
        "confirm.secret",
        &back,
        &fields,
    ) {
        return r;
    }
    apply(st, cx, id, actions::SECRET_DELETE, Change::Delete { name }).await
}

#[derive(Deserialize)]
pub struct PasteForm {
    #[serde(default)]
    text: String,
}

/// The paste form, shown to the roles that may change secrets.
fn paste_form(l: Locale, csrf: &str, app: Uuid) -> Markup {
    let inner = html!(
        "{}{}",
        textarea(
            l,
            "secrets.paste.label",
            "text",
            "",
            "required dir=\"ltr\" autocomplete=\"off\" spellcheck=\"false\" maxlength=\"65536\""
        ),
        submit(l, "secrets.paste.preview"),
    );
    html!(
        "<h3>{}</h3><p>{}</p>{}",
        esc(&t(l, "secrets.paste.title")),
        esc(&t(l, "secrets.paste.intro")),
        form_l(l, &format!("/apps/{app}/secrets/paste"), csrf, &inner),
    )
}

/// A refused paste: the reason, and the line number when a line is to blame. Never the line.
fn paste_refusal(cx: &Ctx, e: &PasteError) -> Response {
    let l = cx.locale;
    let (status, key) = match e {
        PasteError::Empty => (StatusCode::UNPROCESSABLE_ENTITY, "secrets.paste.empty"),
        PasteError::TooLarge => (StatusCode::PAYLOAD_TOO_LARGE, "secrets.paste.too_large"),
        PasteError::TooMany => (StatusCode::UNPROCESSABLE_ENTITY, "secrets.too_many"),
        PasteError::Line(_) => (StatusCode::UNPROCESSABLE_ENTITY, "secrets.paste.bad_line"),
    };
    let number = match e {
        PasteError::Line(n) => html!(" <span dir=\"ltr\">{n}</span>", n = n),
        _ => Markup::default(),
    };
    let body = html!(
        "<p role=\"alert\" class=\"err\">{}{number}</p>",
        esc(&t(l, key)),
        number = number
    );
    page(l, status, "error.title", &nav(cx), &body)
}

/// Step one: checks the paste and shows the names it would set. No value is shown, and
/// nothing is saved until the second form is sent.
pub async fn paste_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path(id): Path<Uuid>,
    Form(f): Form<PasteForm>,
) -> Response {
    let resource = format!("app:{id}");
    let a = match authorize(&st, &cx, Action::ManageApps, &resource).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let l = cx.locale;
    if !a.info.scope.allows(id) {
        return not_found(l);
    }
    let pasted = match app_env::parse_paste(&f.text) {
        Ok(p) => p,
        Err(e) => return paste_refusal(&cx, &e),
    };
    let app = match apps::get_app(&st.pool, id).await {
        Ok(Some(app)) => app,
        Ok(None) => return not_found(l),
        Err(e) => {
            return internal(l, format_args!("paste: get app failed: {e}"));
        }
    };
    let env = match apps::open_env(&st.vault, id, &app.env_enc) {
        Ok(env) => env,
        Err(e) => {
            return internal(l, format_args!("cannot open the env of app {id}: {e}"));
        }
    };
    if let Err(key) = app_env::merge_paste(&env, &pasted) {
        return refused(&cx, StatusCode::UNPROCESSABLE_ENTITY, key);
    }
    let body = preview_body(&cx, id, &env, &pasted, &f.text);
    page(l, StatusCode::OK, "secrets.paste.title", &nav(&cx), &body)
}

/// The names the paste would add or replace, and the form that confirms it.
fn preview_body(
    cx: &Ctx,
    id: Uuid,
    env: &[(String, String)],
    pasted: &[(String, String)],
    text: &str,
) -> Markup {
    let l = cx.locale;
    let rows: Markup = pasted
        .iter()
        .map(|(k, _)| {
            let key = if env.iter().any(|(e, _)| e == k) {
                "secrets.paste.replace"
            } else {
                "secrets.paste.new"
            };
            html!(
                "<tr><td class=\"mono\">{}</td><td>{}</td></tr>",
                esc(k),
                esc(&t(l, key))
            )
        })
        .collect::<Markup>();
    // The text rides in a hidden field of this form and nowhere else: not in a URL, not in a log.
    let inner = html!(
        "<textarea name=\"text\" hidden readonly>{}</textarea>{}",
        esc(text),
        submit(l, "secrets.paste.confirm"),
    );
    html!(
        "<h2>{}</h2><p>{}</p><table><thead><tr><th scope=\"col\">{}</th><th scope=\"col\">{}</th></tr></thead>\
         <tbody>{rows}</tbody></table>{}<p><a href=\"/apps/{id}\">{}</a></p>",
        esc(&t(l, "secrets.paste.title")),
        esc(&t(l, "secrets.paste.preview_note")),
        esc(&t(l, "secrets.col.name")),
        esc(&t(l, "secrets.col.state")),
        form(
            &format!("/apps/{id}/secrets/paste/confirm"),
            &cx.csrf,
            &inner
        ),
        esc(&t(l, "secrets.paste.cancel")),
        rows = rows,
        id = id,
    )
}

/// Step two: parses the same text again and saves every entry in one transaction.
pub async fn paste_confirm_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path(id): Path<Uuid>,
    Form(f): Form<PasteForm>,
) -> Response {
    let resource = format!("app:{id}");
    let a = match authorize(&st, &cx, Action::ManageApps, &resource).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    if !a.info.scope.allows(id) {
        return not_found(cx.locale);
    }
    let pasted = match app_env::parse_paste(&f.text) {
        Ok(p) => p,
        Err(e) => return paste_refusal(&cx, &e),
    };
    match app_env::import_env(&st.pool, &st.vault, id, &pasted).await {
        Ok(Imported::Done) => {
            let names: Vec<&str> = pasted.iter().map(|(k, _)| k.as_str()).collect();
            // Names only. No value is part of an audit row.
            audit(
                &st,
                who(a),
                actions::SECRETS_IMPORT,
                &resource,
                Outcome::Success,
                serde_json::json!({ "count": names.len(), "names": names }),
            )
            .await;
            app_done(id, "secrets_saved")
        }
        Ok(Imported::Refused(key)) => refused(&cx, StatusCode::UNPROCESSABLE_ENTITY, key),
        Ok(Imported::NoApp) => not_found(cx.locale),
        Err(e) => internal(
            cx.locale,
            format_args!("importing the env of app {id} failed: {e}"),
        ),
    }
}

async fn apply(st: AppState, cx: Ctx, id: Uuid, action: &str, change: Change) -> Response {
    let resource = format!("app:{id}");
    let a = match authorize(&st, &cx, Action::ManageApps, &resource).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let name = match &change {
        Change::Set { name, .. } | Change::Delete { name } => name.clone(),
    };
    match app_env::change_env(&st.pool, &st.vault, id, &change).await {
        Ok(Edited::Done) => {
            // The name only. The value is never part of an audit row.
            audit(
                &st,
                who(a),
                action,
                &resource,
                Outcome::Success,
                serde_json::json!({ "name": name }),
            )
            .await;
            app_done(id, "secrets_saved")
        }
        Ok(Edited::Refused(key)) => refused(&cx, StatusCode::UNPROCESSABLE_ENTITY, key),
        Ok(Edited::NoVar) => refused(&cx, StatusCode::NOT_FOUND, "secrets.no_var"),
        Ok(Edited::NoApp) => not_found(cx.locale),
        Err(e) => {
            // The error type holds no value, so it is safe to log.
            internal(
                cx.locale,
                format_args!("changing the env of app {id} failed: {e}"),
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use qalaa_core::auth::crypto::SecretBox;
    use qalaa_core::i18n::Locale;
    use qalaa_core::role::Role;
    use qalaa_core::store::{SessionInfo, Stage};
    use tracing_subscriber::fmt::MakeWriter;

    use super::*;
    use crate::web::config::Config;
    use crate::web::ctx::Authed;

    const VALUE: &str = "Sup3r-secret-value-8431";

    fn random_key() -> Vec<u8> {
        [Uuid::new_v4(), Uuid::new_v4()]
            .iter()
            .flat_map(|u| u.as_bytes().to_vec())
            .collect()
    }

    /// The pool points nowhere: any query fails, which is what the log test needs.
    fn state() -> AppState {
        let pool = sqlx::postgres::PgPoolOptions::new()
            .acquire_timeout(Duration::from_millis(200))
            .connect_lazy("postgres://nobody:none@127.0.0.1:1/none")
            .unwrap();
        AppState::new(
            pool,
            SecretBox::from_key_bytes(&random_key()).unwrap(),
            Config::default(),
        )
    }

    fn owner() -> Ctx {
        Ctx {
            locale: Locale::En,
            csrf: "t".into(),
            ip: "203.0.113.9".into(),
            side: Default::default(),
            session: Some(Authed {
                id_hash: [0; 32],
                info: SessionInfo {
                    user_id: Uuid::new_v4(),
                    username: "someone".into(),
                    role: Role::Owner,
                    stage: Stage::Full,
                    csrf_token: "t".into(),
                    totp_enrolled: true,
                    scope: Default::default(),
                },
            }),
        }
    }

    #[derive(Clone, Default)]
    struct Logs(Arc<Mutex<Vec<u8>>>);

    impl Write for Logs {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl MakeWriter<'_> for Logs {
        type Writer = Logs;
        fn make_writer(&self) -> Logs {
            self.clone()
        }
    }

    async fn text(r: Response) -> (StatusCode, String) {
        let status = r.status();
        let bytes = axum::body::to_bytes(r.into_body(), usize::MAX)
            .await
            .unwrap();
        (status, String::from_utf8_lossy(&bytes).into_owned())
    }

    #[tokio::test]
    async fn the_page_shows_the_name_and_a_set_marker_but_never_the_value() {
        let st = state();
        let id = Uuid::new_v4();
        let env = vec![("DB_PASSWORD".to_owned(), VALUE.to_owned())];
        let app = AppRecord {
            id,
            name: "web".into(),
            server_id: Uuid::new_v4(),
            server_name: "srv".into(),
            image_repo: "ghcr.io/acme/web".into(),
            pinned_digest: "sha256:x".into(),
            internal_port: 80,
            health_path: "/".into(),
            env_enc: apps::seal_env(&st.vault, id, &env).unwrap(),
            current_container: None,
        };
        for can_manage in [true, false] {
            let html = section(&st, &owner(), &app, can_manage).await;
            assert!(html.contains("DB_PASSWORD") && html.contains(">Set<"));
            assert!(html.contains("takes effect on the next deploy"));
            assert!(!html.contains(VALUE), "no value in the HTML");
            assert_eq!(html.contains("name=\"value\""), can_manage);
            // The only value attribute on the add form is empty.
            assert!(!html.contains("value=\"Sup3r"));
        }
    }

    #[tokio::test]
    async fn a_failed_save_leaks_the_value_neither_to_the_log_nor_to_the_page() {
        let logs = Logs::default();
        let sub = tracing_subscriber::fmt()
            .with_writer(logs.clone())
            .with_ansi(false)
            .finish();
        let _g = tracing::subscriber::set_default(sub);
        let r = set_post(
            State(state()),
            Extension(owner()),
            Path(Uuid::new_v4()),
            Form(SetForm {
                name: "DB_PASSWORD".into(),
                value: VALUE.into(),
            }),
        )
        .await;
        let (status, page) = text(r).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        let logged = String::from_utf8_lossy(&logs.0.lock().unwrap()).into_owned();
        assert!(logged.contains("changing the env"), "the failure is logged");
        assert!(!logged.contains(VALUE) && !page.contains(VALUE));
    }
}
