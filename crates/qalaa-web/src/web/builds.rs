//! The build page of an app: settings (repository, branch, deploy key, webhook secret,
//! check steps, migration command, auto-deploy), the manual "build now" button and the
//! list of builds with their logs. Owner and Admin write, Viewer reads. The webhook secret
//! and the deploy key are write-only: they are sealed on save and never shown again.

use axum::Form;
use axum::extract::{Extension, Path, State};
use axum::http::StatusCode;
use axum::response::Response;
use qalaa_core::apps::{self, AppRecord};
use qalaa_core::audit::Outcome;
use qalaa_core::auth::policy::{self, Action};
use qalaa_core::auth::token::new_token;
use qalaa_core::build::{
    Branch, CommitSha, DEFAULT_DB_IMAGE, DEFAULT_TIMEOUT, RepoUrl, normalize_deploy_key,
    parse_checks, parse_db_image, parse_repo_path, parse_timeout, validate_command,
    validate_hook_secret,
};
use qalaa_core::build_source::{self, Inspected, Language, SourcePlan};
use qalaa_core::builds::{
    self, BuildConfig, BuildRow, BuildStatus, ConfigInput, Enqueued, KeyChange, PlanLook,
    PlanSource, Saved,
};
use qalaa_core::i18n::t;
use qalaa_core::store::{self, ServerRecord};
use serde::Deserialize;
use uuid::Uuid;

use super::actions;
use super::build_worker::{overrides_of, plan_of};
use super::common::{audit, authorize, internal, nav, not_found, who};
use super::ctx::Ctx;
use super::deploy::refused;
use super::html::{
    alert, anchored, empty_section, esc, field, form, form_l, hidden, latest_note, page, redirect,
    submit, submit_quiet, textarea, time,
};
use super::servers::docker_of;
use super::state::AppState;

const LIST: i64 = 20;

#[derive(Deserialize)]
pub struct SettingsForm {
    repo: String,
    branch: String,
    builder: String,
    #[serde(default)]
    hook_secret: String,
    #[serde(default)]
    deploy_key: String,
    /// Present (any value) when the stored deploy key should be removed.
    clear_key: Option<String>,
    #[serde(default)]
    checks: String,
    timeout: String,
    #[serde(default)]
    migration: String,
    #[serde(default)]
    db_image: String,
    /// A checkbox: present only when ticked.
    auto_deploy: Option<String>,
    #[serde(default)]
    context_dir: String,
    #[serde(default)]
    dockerfile: String,
    /// A checkbox: present only when ticked.
    submodules: Option<String>,
    /// The commands of a build without a Dockerfile. Empty: the detected one.
    #[serde(default)]
    plan_install: String,
    #[serde(default)]
    plan_build: String,
    #[serde(default)]
    plan_start: String,
}

#[derive(Deserialize)]
pub struct RunForm {
    commit: String,
    key: String,
}

struct Valid {
    repo: RepoUrl,
    branch: Branch,
    builder: Uuid,
    hook_secret: Option<String>,
    key: Key,
    checks: Vec<String>,
    timeout: u32,
    migration: Option<String>,
    db_image: String,
    auto_deploy: bool,
    context_dir: String,
    dockerfile: String,
    submodules: bool,
    plan_install: String,
    plan_build: String,
    plan_start: String,
}

enum Key {
    Keep,
    Set(String),
    Clear,
}

/// One command of the build plan: empty keeps the detected one, otherwise one printable line.
fn plan_command(c: &str) -> Result<String, &'static str> {
    match c.trim() {
        "" => Ok(String::new()),
        c => validate_command(c, "builds.invalid.plan"),
    }
}

/// Validated settings. `has_config` says whether a first save, which needs a secret.
fn validate(f: &SettingsForm, has_config: bool, builders: &[Uuid]) -> Result<Valid, &'static str> {
    let builder = Uuid::parse_str(f.builder.trim())
        .ok()
        .filter(|b| builders.contains(b))
        .ok_or("builds.invalid.builder")?;
    let secret = f.hook_secret.trim();
    let hook_secret = if secret.is_empty() {
        if has_config {
            None
        } else {
            return Err("builds.invalid.secret");
        }
    } else {
        validate_hook_secret(secret)?;
        Some(secret.to_owned())
    };
    let key = if f.deploy_key.trim().is_empty() {
        if f.clear_key.is_some() {
            Key::Clear
        } else {
            Key::Keep
        }
    } else {
        Key::Set(normalize_deploy_key(&f.deploy_key)?)
    };
    let migration = match f.migration.trim() {
        "" => None,
        m => Some(validate_command(m, "builds.invalid.migration")?),
    };
    let db_image = match f.db_image.trim() {
        "" => DEFAULT_DB_IMAGE.to_owned(),
        i => parse_db_image(i)?,
    };
    Ok(Valid {
        repo: RepoUrl::parse(f.repo.trim())?,
        branch: Branch::parse(f.branch.trim())?,
        builder,
        hook_secret,
        key,
        checks: parse_checks(&f.checks)?,
        timeout: parse_timeout(&f.timeout)?,
        migration,
        db_image,
        auto_deploy: f.auto_deploy.is_some(),
        context_dir: parse_repo_path(&f.context_dir)?,
        dockerfile: parse_repo_path(&f.dockerfile)?,
        submodules: f.submodules.is_some(),
        plan_install: plan_command(&f.plan_install)?,
        plan_build: plan_command(&f.plan_build)?,
        plan_start: plan_command(&f.plan_start)?,
    })
}

fn status_label(l: qalaa_core::i18n::Locale, s: &str) -> String {
    esc(&t(l, &format!("builds.status.{s}")))
}

/// `next` is the form below the table that starts the first build, as an anchor and the
/// key of its link text. It is `None` for a reader who has no such form.
fn builds_table(
    cx: &Ctx,
    rows: &[BuildRow],
    can_manage: bool,
    next: Option<(&str, &str)>,
) -> String {
    let l = cx.locale;
    if rows.is_empty() {
        let (href, action) = next.unwrap_or(("", ""));
        return empty_section(
            l,
            next.is_some(),
            "builds.empty_title",
            "builds.none",
            href,
            action,
        );
    }
    let body: String = rows
        .iter()
        .map(|b| {
            let result = match &b.error_code {
                Some(code) => esc(&t(l, &format!("builds.code.{code}"))),
                None => "-".to_owned(),
            };
            let logs = match (&b.logs, can_manage) {
                (Some(text), true) => format!(
                    "<details><summary>{}</summary><pre class=\"mono\" dir=\"ltr\">{}</pre></details>",
                    esc(&t(l, "builds.logs")),
                    esc(text)
                ),
                _ => String::new(),
            };
            let mig = b.migration_result.as_deref().map_or_else(
                || "-".to_owned(),
                |m| esc(&t(l, &format!("builds.migration.{m}"))),
            );
            let dep = b.deploy_result.as_deref().map_or_else(
                || "-".to_owned(),
                |d| esc(&t(l, &format!("builds.deploy.{d}"))),
            );
            let digest = b
                .image_digest
                .as_deref()
                .map_or_else(|| "-".to_owned(), |d| esc(super::apps::short(d)));
            let cancel = if can_manage && b.status == BuildStatus::Queued {
                let action = format!("/apps/{}/builds/{}/cancel", b.app_id, b.id);
                form(&action, &cx.csrf, &submit_quiet(l, "builds.cancel"))
            } else {
                String::new()
            };
            format!(
                "<tr><td>{}</td><td class=\"mono\">{}</td><td>{}</td><td>{}</td><td>{}</td>\
                 <td class=\"mono\">{}</td><td>{result}{logs}{cancel}</td></tr>",
                time(&b.created_at),
                esc(b.commit_sha.get(..12).unwrap_or(&b.commit_sha)),
                // Cancelled and skipped builds are stored as failed with their own reason.
                status_label(
                    l,
                    match b.error_code.as_deref() {
                        Some(c @ (builds::CANCELLED | builds::SUPERSEDED)) => c,
                        _ => b.status.as_str(),
                    }
                ),
                mig,
                dep,
                digest,
            )
        })
        .collect();
    format!(
        "<table><thead><tr><th scope=\"col\">{}</th><th scope=\"col\">{}</th><th scope=\"col\">{}</th><th scope=\"col\">{}</th><th scope=\"col\">{}</th><th scope=\"col\">{}</th><th scope=\"col\">{}</th></tr></thead><tbody>{body}</tbody></table>",
        esc(&t(l, "apps.col.time")),
        esc(&t(l, "builds.col.commit")),
        esc(&t(l, "apps.col.status")),
        esc(&t(l, "builds.col.migration")),
        esc(&t(l, "builds.col.deploy")),
        esc(&t(l, "apps.col.digest")),
        esc(&t(l, "apps.col.result")),
    )
}

/// Form values to show again after a refusal, or the stored settings.
struct Shown {
    repo: String,
    branch: String,
    builder: String,
    checks: String,
    timeout: String,
    migration: String,
    db_image: String,
    auto_deploy: bool,
    context_dir: String,
    dockerfile: String,
    submodules: bool,
    plan_install: String,
    plan_build: String,
    plan_start: String,
}

impl Shown {
    fn stored(c: Option<&BuildConfig>) -> Self {
        match c {
            Some(c) => Self {
                repo: c.repo_url.clone(),
                branch: c.branch.clone(),
                builder: c
                    .builder_server_id
                    .map(|b| b.to_string())
                    .unwrap_or_default(),
                checks: c.checks.join("\n"),
                timeout: c.check_timeout_secs.to_string(),
                migration: c.migration_cmd.clone().unwrap_or_default(),
                db_image: c.migration_db_image.clone(),
                auto_deploy: c.auto_deploy,
                context_dir: c.context_dir.clone(),
                dockerfile: c.dockerfile_path.clone(),
                submodules: c.fetch_submodules,
                plan_install: c.plan_install.clone(),
                plan_build: c.plan_build.clone(),
                plan_start: c.plan_start.clone(),
            },
            None => Self {
                repo: String::new(),
                branch: "main".into(),
                builder: String::new(),
                checks: String::new(),
                timeout: DEFAULT_TIMEOUT.to_string(),
                migration: String::new(),
                db_image: DEFAULT_DB_IMAGE.into(),
                auto_deploy: false,
                context_dir: String::new(),
                dockerfile: String::new(),
                submodules: false,
                plan_install: String::new(),
                plan_build: String::new(),
                plan_start: String::new(),
            },
        }
    }

    fn from_form(f: &SettingsForm) -> Self {
        Self {
            repo: f.repo.clone(),
            branch: f.branch.clone(),
            builder: f.builder.clone(),
            checks: f.checks.clone(),
            timeout: f.timeout.clone(),
            migration: f.migration.clone(),
            db_image: f.db_image.clone(),
            auto_deploy: f.auto_deploy.is_some(),
            context_dir: f.context_dir.clone(),
            dockerfile: f.dockerfile.clone(),
            submodules: f.submodules.is_some(),
            plan_install: f.plan_install.clone(),
            plan_build: f.plan_build.clone(),
            plan_start: f.plan_start.clone(),
        }
    }
}

fn settings_form(
    cx: &Ctx,
    app: &AppRecord,
    cfg: Option<&BuildConfig>,
    builders: &[ServerRecord],
    v: &Shown,
) -> String {
    let l = cx.locale;
    let options: String = builders
        .iter()
        .map(|s| {
            let sel = if s.id.to_string() == v.builder {
                " selected"
            } else {
                ""
            };
            format!("<option value=\"{}\"{sel}>{}</option>", s.id, esc(&s.name))
        })
        .collect();
    let select = format!(
        "<p><label>{}<br><select name=\"builder\" required>{options}</select></label></p>",
        esc(&t(l, "builds.field.builder"))
    );
    let set = |has: bool| {
        esc(&t(
            l,
            if has {
                "builds.secret_set"
            } else {
                "builds.secret_unset"
            },
        ))
    };
    let hint_secret = format!(
        "<p>{}: {}</p>",
        esc(&t(l, "builds.field.hook_secret")),
        set(cfg.is_some())
    );
    let hint_key = format!(
        "<p>{}: {}</p>",
        esc(&t(l, "builds.field.deploy_key")),
        set(cfg.is_some_and(|c| c.deploy_key_enc.is_some()))
    );
    // The detected command is shown as the hint of its field, so an empty field reads as
    // "this one".
    let detected = cfg.and_then(source_plan_of);
    let hint = |pick: fn(&SourcePlan) -> String| {
        detected
            .as_ref()
            .map(|p| format!(" placeholder=\"{}\"", esc(&pick(p))))
            .unwrap_or_default()
    };
    let plan_fields = format!(
        "{}{}{}",
        field(
            l,
            "builds.field.plan_install",
            "plan_install",
            "text",
            &v.plan_install,
            &format!(
                "maxlength=\"500\" dir=\"ltr\"{}",
                hint(|p| p.install.clone())
            )
        ),
        field(
            l,
            "builds.field.plan_build",
            "plan_build",
            "text",
            &v.plan_build,
            &format!("maxlength=\"500\" dir=\"ltr\"{}", hint(|p| p.build.clone()))
        ),
        field(
            l,
            "builds.field.plan_start",
            "plan_start",
            "text",
            &v.plan_start,
            &format!("maxlength=\"500\" dir=\"ltr\"{}", hint(|p| p.start.clone()))
        ),
    );
    let extra = format!(
        "{}{}<p><label><input type=\"checkbox\" name=\"submodules\" value=\"1\"{}> {}</label></p>{plan_fields}",
        field(
            l,
            "builds.field.context_dir",
            "context_dir",
            "text",
            &v.context_dir,
            "maxlength=\"200\" dir=\"ltr\""
        ),
        field(
            l,
            "builds.field.dockerfile",
            "dockerfile",
            "text",
            &v.dockerfile,
            "maxlength=\"200\" dir=\"ltr\""
        ),
        if v.submodules { " checked" } else { "" },
        esc(&t(l, "builds.field.submodules")),
    );
    let inner = format!(
        "{}{}{}{hint_secret}{}{hint_key}{}<p><label><input type=\"checkbox\" name=\"clear_key\" value=\"1\"> {}</label></p>{}{}{}{}<p><label><input type=\"checkbox\" name=\"auto_deploy\" value=\"1\"{}> {}</label></p>{extra}{}",
        field(
            l,
            "builds.field.repo",
            "repo",
            "text",
            &v.repo,
            "required maxlength=\"300\" dir=\"ltr\""
        ),
        field(
            l,
            "builds.field.branch",
            "branch",
            "text",
            &v.branch,
            "required maxlength=\"200\" dir=\"ltr\""
        ),
        select,
        field(
            l,
            "builds.field.hook_secret_new",
            "hook_secret",
            "password",
            "",
            "maxlength=\"256\" dir=\"ltr\" autocomplete=\"new-password\""
        ),
        textarea(
            l,
            "builds.field.deploy_key_new",
            "deploy_key",
            "",
            "dir=\"ltr\" spellcheck=\"false\" autocomplete=\"off\""
        ),
        esc(&t(l, "builds.field.clear_key")),
        textarea(
            l,
            "builds.field.checks",
            "checks",
            &v.checks,
            "dir=\"ltr\" spellcheck=\"false\""
        ),
        field(
            l,
            "builds.field.timeout",
            "timeout",
            "number",
            &v.timeout,
            "required min=\"10\" max=\"3600\""
        ),
        field(
            l,
            "builds.field.migration",
            "migration",
            "text",
            &v.migration,
            "maxlength=\"500\" dir=\"ltr\""
        ),
        field(
            l,
            "builds.field.db_image",
            "db_image",
            "text",
            &v.db_image,
            "maxlength=\"200\" dir=\"ltr\""
        ),
        if v.auto_deploy { " checked" } else { "" },
        esc(&t(l, "builds.field.auto_deploy")),
        submit(l, "builds.save"),
    );
    anchored(
        "build-settings",
        &form_l(
            l,
            &format!("/apps/{}/builds/settings", app.id),
            &cx.csrf,
            &inner,
        ),
    )
}

/// The plan stored for the app, when the last look found one to build from source.
fn source_plan_of(c: &BuildConfig) -> Option<SourcePlan> {
    serde_json::from_value(c.detected_plan.clone()?).ok()
}

/// What the build plan of the app is: the detected one next to what the next build uses,
/// and the button that looks at the branch now, before any build.
fn plan_section(cx: &Ctx, app: &AppRecord, cfg: &BuildConfig, can_manage: bool) -> String {
    let l = cx.locale;
    let mut out = format!(
        "<h2>{}</h2><p>{}</p>",
        esc(&t(l, "builds.plan.title")),
        esc(&t(l, "builds.plan.intro"))
    );
    let none = esc(&t(l, "builds.plan.no_command"));
    let cmd = |c: &str| {
        if c.is_empty() {
            none.clone()
        } else {
            format!("<span class=\"mono\" dir=\"ltr\">{}</span>", esc(c))
        }
    };
    match (&cfg.detected_plan, source_plan_of(cfg)) {
        (_, Some(p)) => {
            let used = p.with_overrides(&overrides_of(cfg));
            let language = if p.framework.is_empty() {
                p.language.label().to_owned()
            } else {
                format!("{} ({})", p.language.label(), p.framework)
            };
            let row = |label: &str, a: String, b: String| {
                format!(
                    "<tr><th scope=\"row\">{}</th><td>{a}</td><td>{b}</td></tr>",
                    esc(&t(l, label))
                )
            };
            out.push_str(&format!(
                "<table><thead><tr><th scope=\"col\">{}</th><th scope=\"col\">{}</th><th scope=\"col\">{}</th></tr></thead><tbody>{}{}{}{}{}{}</tbody></table>",
                esc(&t(l, "builds.plan.item")),
                esc(&t(l, "builds.plan.detected")),
                esc(&t(l, "builds.plan.used")),
                row("builds.plan.language", esc(&language), esc(&language)),
                row("builds.plan.version", esc(&p.version), esc(&used.version)),
                row("builds.plan.install", cmd(&p.install), cmd(&used.install)),
                row("builds.plan.build", cmd(&p.build), cmd(&used.build)),
                row("builds.plan.start", cmd(&p.start), cmd(&used.start)),
                row(
                    "builds.plan.port",
                    p.port.to_string(),
                    used.port.to_string()
                ),
            ));
            if used.language != Language::Static && used.start.is_empty() {
                out.push_str(&format!(
                    "<p class=\"sub\">{}</p>",
                    esc(&t(l, "builds.plan.need_start"))
                ));
            }
        }
        (Some(v), None) if v["dockerfile"].as_bool() == Some(true) => {
            out.push_str(&format!("<p>{}</p>", esc(&t(l, "builds.plan.dockerfile"))));
        }
        _ => out.push_str(&format!("<p>{}</p>", esc(&t(l, "builds.plan.none")))),
    }
    if cfg.detected_plan.is_some()
        && let Some(source) = cfg.plan_source.as_deref()
    {
        let key = if source == "build" {
            "builds.plan.from_build"
        } else {
            "builds.plan.from_preview"
        };
        let commit = cfg.plan_commit.as_deref().unwrap_or("-");
        let short = commit.get(..12).unwrap_or(commit);
        out.push_str(&format!(
            "<p class=\"sub\">{}</p>",
            esc(&t(l, key)).replace(
                "{commit}",
                &format!("<span class=\"mono\" dir=\"ltr\">{}</span>", esc(short))
            )
        ));
    }
    if can_manage {
        out.push_str(&form_l(
            l,
            &format!("/apps/{}/builds/detect", app.id),
            &cx.csrf,
            &submit_quiet(l, "builds.plan.detect"),
        ));
    }
    out
}

fn run_form(cx: &Ctx, app: &AppRecord, last: Option<&BuildRow>) -> String {
    let l = cx.locale;
    // A fresh key per page view: a double click replays it and queues one build only.
    let key = new_token().unwrap_or_default();
    let inner = format!(
        "{}{}{}",
        field(
            l,
            "builds.field.commit",
            "commit",
            "text",
            last.map_or("", |b| b.commit_sha.as_str()),
            "required maxlength=\"64\" dir=\"ltr\""
        ),
        hidden("key", &key),
        submit(l, "builds.run"),
    );
    anchored(
        "build-run",
        &form_l(l, &format!("/apps/{}/builds/run", app.id), &cx.csrf, &inner),
    )
}

/// The whole page. `error_key` and `shown` redisplay a refused form.
async fn render(
    st: &AppState,
    cx: &Ctx,
    app: &AppRecord,
    can_manage: bool,
    status: StatusCode,
    error_key: Option<&str>,
    shown: Option<&SettingsForm>,
) -> Response {
    let l = cx.locale;
    let loaded = tokio::try_join!(
        builds::get_config(&st.pool, app.id),
        builds::list_builds(&st.pool, app.id, LIST),
        store::list_server_records(&st.pool),
        builds::builder_ids(&st.pool),
    );
    let (cfg, rows, servers, builder_ids) = match loaded {
        Ok(v) => v,
        Err(e) => {
            tracing::error!("build page of app {} failed: {e}", app.id);
            return internal(l);
        }
    };
    let builders: Vec<ServerRecord> = servers
        .into_iter()
        .filter(|s| builder_ids.contains(&s.id))
        .collect();
    let mut body = format!("<h2>{}</h2>", esc(&app.name));
    if let Some(k) = error_key {
        body.push_str(&alert(l, k));
    }
    body.push_str(&format!(
        "<p>{} <span class=\"mono\" dir=\"ltr\">/hooks/git/{}</span></p>",
        esc(&t(l, "builds.hook_path")),
        esc(&app.name)
    ));
    if can_manage {
        if builders.is_empty() {
            body.push_str(&format!("<p>{}</p>", esc(&t(l, "builds.no_builder"))));
        } else {
            let v = shown.map_or_else(|| Shown::stored(cfg.as_ref()), Shown::from_form);
            body.push_str(&settings_form(cx, app, cfg.as_ref(), &builders, &v));
        }
        if let Some(c) = &cfg {
            body.push_str(&plan_section(cx, app, c, true));
            body.push_str(&format!("<h2>{}</h2>", esc(&t(l, "builds.run_title"))));
            body.push_str(&run_form(cx, app, rows.first()));
        }
    } else if let Some(c) = &cfg {
        body.push_str(&format!(
            "<table><tr><th scope=\"row\">{}</th><td class=\"mono\">{}</td></tr><tr><th scope=\"row\">{}</th><td class=\"mono\">{}</td></tr></table>",
            esc(&t(l, "builds.field.repo")),
            esc(&c.repo_url),
            esc(&t(l, "builds.field.branch")),
            esc(&c.branch),
        ));
        body.push_str(&plan_section(cx, app, c, false));
    }
    body.push_str(&format!("<h2>{}</h2>", esc(&t(l, "builds.title"))));
    let next = if !can_manage {
        None
    } else if cfg.is_some() {
        Some(("#build-run", "builds.run"))
    } else if !builders.is_empty() {
        Some(("#build-settings", "builds.setup_action"))
    } else {
        None
    };
    if rows
        .first()
        .is_some_and(|b| super::progress::building(b.status))
    {
        body.push_str(&super::progress::follow_link(l, app.id));
    }
    body.push_str(&builds_table(cx, &rows, can_manage, next));
    body.push_str(&latest_note(l, rows.len(), LIST));
    page(l, status, "builds.title", &nav(cx), &body)
}

async fn load_app(st: &AppState, cx: &Ctx, id: Uuid) -> Result<AppRecord, Response> {
    match apps::get_app(&st.pool, id).await {
        Ok(Some(app)) => Ok(app),
        Ok(None) => Err(not_found(cx.locale)),
        Err(e) => {
            tracing::error!("get app failed: {e}");
            Err(internal(cx.locale))
        }
    }
}

pub async fn get(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path(id): Path<Uuid>,
) -> Response {
    let a = match authorize(&st, &cx, Action::ViewApps, &format!("app:{id}")).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let app = match load_app(&st, &cx, id).await {
        Ok(app) => app,
        Err(r) => return r,
    };
    let can_manage = policy::allowed(a.info.role, Action::ManageApps);
    render(&st, &cx, &app, can_manage, StatusCode::OK, None, None).await
}

pub async fn settings_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path(id): Path<Uuid>,
    Form(f): Form<SettingsForm>,
) -> Response {
    let resource = format!("app:{id}");
    let a = match authorize(&st, &cx, Action::ManageApps, &resource).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let app = match load_app(&st, &cx, id).await {
        Ok(app) => app,
        Err(r) => return r,
    };
    let (has_config, builders) = match tokio::try_join!(
        builds::get_config(&st.pool, id),
        builds::builder_ids(&st.pool)
    ) {
        Ok((c, b)) => (c.is_some(), b),
        Err(e) => {
            tracing::error!("load build settings failed: {e}");
            return internal(cx.locale);
        }
    };
    let v = match validate(&f, has_config, &builders) {
        Ok(v) => v,
        Err(k) => {
            return render(
                &st,
                &cx,
                &app,
                true,
                StatusCode::UNPROCESSABLE_ENTITY,
                Some(k),
                Some(&f),
            )
            .await;
        }
    };
    let sealed = match v
        .hook_secret
        .as_deref()
        .map(|s| builds::seal_hook_secret(&st.vault, id, s))
    {
        Some(Err(_)) => return internal(cx.locale),
        Some(Ok(b)) => Some(b),
        None => None,
    };
    let key_bytes = match &v.key {
        Key::Set(k) => match builds::seal_deploy_key(&st.vault, id, k) {
            Ok(b) => Some(b),
            Err(_) => return internal(cx.locale),
        },
        Key::Keep | Key::Clear => None,
    };
    let key_change = match (&v.key, &key_bytes) {
        (Key::Set(_), Some(b)) => KeyChange::Set(b),
        (Key::Clear, _) => KeyChange::Clear,
        _ => KeyChange::Keep,
    };
    let input = ConfigInput {
        app: id,
        repo_url: v.repo.as_str(),
        branch: v.branch.as_str(),
        builder: Some(v.builder),
        hook_secret: sealed.as_deref(),
        deploy_key: key_change,
        checks: &v.checks,
        check_timeout_secs: v.timeout,
        migration_cmd: v.migration.as_deref(),
        migration_db_image: &v.db_image,
        auto_deploy: v.auto_deploy,
        context_dir: &v.context_dir,
        dockerfile_path: &v.dockerfile,
        fetch_submodules: v.submodules,
        plan_install: &v.plan_install,
        plan_build: &v.plan_build,
        plan_start: &v.plan_start,
    };
    match builds::save_config(&st.pool, &input).await {
        Ok(Saved::Saved) => {
            audit(
                &st,
                who(a),
                actions::BUILD_CONFIG,
                &resource,
                Outcome::Success,
                serde_json::json!({
                    "repo": v.repo.as_str(), "branch": v.branch.as_str(), "builder": v.builder,
                    "checks": v.checks.len(), "migration": v.migration.is_some(),
                    "auto_deploy": v.auto_deploy,
                    "context_dir": v.context_dir, "dockerfile": v.dockerfile,
                    "submodules": v.submodules,
                    "plan_overrides": {
                        "install": !v.plan_install.is_empty(),
                        "build": !v.plan_build.is_empty(),
                        "start": !v.plan_start.is_empty(),
                    },
                    "secret_changed": v.hook_secret.is_some(),
                    "key": match v.key { Key::Keep => "kept", Key::Set(_) => "set", Key::Clear => "cleared" },
                }),
            )
            .await;
            redirect(&format!("/apps/{id}/builds"))
        }
        Ok(Saved::NoApp) => not_found(cx.locale),
        Err(e) => {
            tracing::error!("save build settings failed: {e}");
            internal(cx.locale)
        }
    }
}

/// Looks at the branch on the builder now (a shallow clone, no build), saves what was
/// detected, and shows it on the page. Nothing is built or pushed.
pub async fn detect_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path(id): Path<Uuid>,
) -> Response {
    let resource = format!("app:{id}");
    let a = match authorize(&st, &cx, Action::ManageApps, &resource).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let app = match load_app(&st, &cx, id).await {
        Ok(app) => app,
        Err(r) => return r,
    };
    let number = match builds::next_plan_look(&st.pool).await {
        Ok(n) => n,
        Err(e) => {
            tracing::error!("preview not numbered: {e}");
            return internal(cx.locale);
        }
    };
    let cfg = match builds::get_config(&st.pool, id).await {
        Ok(Some(c)) => c,
        Ok(None) => return not_found(cx.locale),
        Err(e) => {
            tracing::error!("load build settings failed: {e}");
            return internal(cx.locale);
        }
    };
    let no_builder = || {
        refused(
            &cx,
            StatusCode::UNPROCESSABLE_ENTITY,
            "builds.plan.no_builder",
        )
    };
    let Some(server_id) = cfg.builder_server_id else {
        return no_builder();
    };
    match builds::is_builder(&st.pool, server_id).await {
        Ok(true) => {}
        Ok(false) => return no_builder(),
        Err(e) => {
            tracing::error!("builder mark not read: {e}");
            return internal(cx.locale);
        }
    }
    let server = match store::get_server(&st.pool, server_id).await {
        Ok(Some(s)) => s,
        Ok(None) => return no_builder(),
        Err(e) => {
            tracing::error!("builder server not read: {e}");
            return internal(cx.locale);
        }
    };
    // No commit is built, so the plan carries a placeholder id that is never fetched.
    let plan = match plan_of(&st, Uuid::new_v4(), &"0".repeat(40), &app, &cfg).await {
        Ok(p) => p,
        Err(r) => {
            tracing::warn!("detect for app {id}: {}", r.1);
            return refused(&cx, StatusCode::UNPROCESSABLE_ENTITY, "builds.plan.failed");
        }
    };
    let Some(slot) = st.try_preview(server_id) else {
        return refused(&cx, StatusCode::CONFLICT, "builds.plan.busy");
    };
    // Its own task, so a closed browser tab does not free the slot while the builder works.
    let look = tokio::spawn(async move {
        let _slot = slot;
        docker_of(&server).detect_source(&plan).await
    });
    let out = match look.await {
        Ok(Ok(out)) => out,
        Err(e) => {
            tracing::error!("detect for app {id} stopped: {e}");
            return internal(cx.locale);
        }
        Ok(Err(e)) => {
            tracing::warn!("detect for app {id} failed: {}", e.output);
            return refused(&cx, StatusCode::BAD_GATEWAY, "builds.plan.failed");
        }
    };
    // A plan with no start command yet is still saved and shown: the page asks for one.
    let (kept, summary) = match build_source::parse_inspect(&out) {
        Inspected::Dockerfile => (
            Some(serde_json::json!({ "dockerfile": true })),
            "dockerfile",
        ),
        Inspected::Source(listing) => match build_source::detect(&listing) {
            Some(detected) => (
                serde_json::to_value(&detected).ok(),
                detected.language.label(),
            ),
            None => {
                return refused(
                    &cx,
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "builds.plan.undetected",
                );
            }
        },
    };
    if let Some(json) = kept {
        let commit = build_source::inspected_commit(&out);
        let look = PlanLook {
            number,
            source: PlanSource::Preview,
            commit: commit.as_ref().map(CommitSha::as_str),
            config: &cfg,
        };
        match builds::set_detected_plan(&st.pool, &look, &json).await {
            // Not saved means the settings changed or a later look won: the page shows that.
            Ok(_) => {}
            Err(e) => {
                tracing::error!("the detected plan was not saved: {e}");
                return internal(cx.locale);
            }
        }
    }
    audit(
        &st,
        who(a),
        actions::BUILD_DETECT,
        &resource,
        Outcome::Success,
        serde_json::json!({ "result": summary }),
    )
    .await;
    redirect(&format!("/apps/{id}/builds"))
}

pub async fn run_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path(id): Path<Uuid>,
    Form(f): Form<RunForm>,
) -> Response {
    let resource = format!("app:{id}");
    let a = match authorize(&st, &cx, Action::ManageApps, &resource).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let Some(sha) = CommitSha::parse(f.commit.trim()) else {
        return refused(
            &cx,
            StatusCode::UNPROCESSABLE_ENTITY,
            "builds.invalid.commit",
        );
    };
    let key = f.key.trim();
    if !(8..=128).contains(&key.len())
        || !key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return refused(&cx, StatusCode::UNPROCESSABLE_ENTITY, "deploy.bad_key");
    }
    match builds::get_config(&st.pool, id).await {
        Ok(Some(_)) => {}
        Ok(None) => return not_found(cx.locale),
        Err(e) => {
            tracing::error!("load build settings failed: {e}");
            return internal(cx.locale);
        }
    }
    let delivery = format!("manual-{key}");
    let user = a.info.user_id;
    match builds::enqueue(&st.pool, id, sha.as_str(), "manual", &delivery, Some(user)).await {
        Ok(Enqueued::Queued(build)) => {
            audit(
                &st,
                who(a),
                actions::BUILD_RUN,
                &resource,
                Outcome::Success,
                serde_json::json!({ "build": build, "commit": sha.as_str() }),
            )
            .await;
            st.build_wake.notify_one();
            redirect(&format!("/apps/{id}/builds"))
        }
        Ok(Enqueued::Replay(_)) => redirect(&format!("/apps/{id}/builds")),
        Ok(Enqueued::Full) => refused(&cx, StatusCode::TOO_MANY_REQUESTS, "builds.queue_full"),
        Err(e) => {
            tracing::error!("enqueue failed: {e}");
            internal(cx.locale)
        }
    }
}

pub async fn cancel_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path((id, build)): Path<(Uuid, Uuid)>,
) -> Response {
    let resource = format!("app:{id}");
    let a = match authorize(&st, &cx, Action::ManageApps, &resource).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    match builds::cancel_queued(&st.pool, id, build).await {
        Ok(true) => {
            audit(
                &st,
                who(a),
                actions::BUILD_CANCEL,
                &resource,
                Outcome::Success,
                serde_json::json!({ "build": build }),
            )
            .await;
        }
        // Started or ended meanwhile: the page shows which.
        Ok(false) => {}
        Err(e) => {
            tracing::error!("cancel build {build} failed: {e}");
            return internal(cx.locale);
        }
    }
    redirect(&format!("/apps/{id}/builds"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn input() -> SettingsForm {
        SettingsForm {
            repo: "git@github.com:acme/web.git".into(),
            branch: "main".into(),
            builder: Uuid::nil().to_string(),
            hook_secret: "a-long-enough-secret".into(),
            deploy_key: String::new(),
            clear_key: None,
            checks: "npm test\n\ncargo test".into(),
            timeout: "600".into(),
            migration: String::new(),
            db_image: String::new(),
            auto_deploy: None,
            context_dir: String::new(),
            dockerfile: String::new(),
            submodules: None,
            plan_install: String::new(),
            plan_build: String::new(),
            plan_start: String::new(),
        }
    }

    fn ok(f: &SettingsForm, has: bool) -> Result<Valid, &'static str> {
        validate(f, has, &[Uuid::nil()])
    }

    #[test]
    fn a_normal_form_is_accepted_and_defaults_fill_in() {
        let v = ok(&input(), false).ok().unwrap();
        assert_eq!(v.checks, ["npm test", "cargo test"]);
        assert_eq!(v.db_image, DEFAULT_DB_IMAGE);
        assert!(v.migration.is_none() && !v.auto_deploy);
        assert!(matches!(v.key, Key::Keep));
        assert!(v.context_dir.is_empty() && v.dockerfile.is_empty() && !v.submodules);
    }

    #[test]
    fn build_paths_and_submodules_are_read_from_the_form() {
        let mut f = input();
        f.context_dir = " services/web ".into();
        f.dockerfile = "docker/Dockerfile.prod".into();
        f.submodules = Some("1".into());
        let v = ok(&f, false).ok().unwrap();
        assert_eq!(v.context_dir, "services/web");
        assert_eq!(v.dockerfile, "docker/Dockerfile.prod");
        assert!(v.submodules);
    }

    #[test]
    fn plan_commands_are_trimmed_and_may_be_left_empty() {
        let mut f = input();
        f.plan_install = "  npm ci --ignore-scripts ".into();
        f.plan_start = "node dist/main.js".into();
        let v = ok(&f, false).ok().unwrap();
        assert_eq!(v.plan_install, "npm ci --ignore-scripts");
        assert_eq!(
            (v.plan_build.as_str(), v.plan_start.as_str()),
            ("", "node dist/main.js")
        );
    }

    #[test]
    fn the_first_save_needs_a_secret_later_ones_may_keep_it() {
        let mut f = input();
        f.hook_secret = String::new();
        assert_eq!(ok(&f, false).err(), Some("builds.invalid.secret"));
        assert!(ok(&f, true).ok().unwrap().hook_secret.is_none());
        f.hook_secret = "short".into();
        assert_eq!(ok(&f, true).err(), Some("builds.invalid.secret"));
    }

    #[test]
    fn the_builder_must_be_a_marked_server() {
        let mut f = input();
        f.builder = Uuid::new_v4().to_string();
        assert_eq!(ok(&f, false).err(), Some("builds.invalid.builder"));
        f.builder = "x".into();
        assert_eq!(ok(&f, false).err(), Some("builds.invalid.builder"));
    }

    #[test]
    fn bad_fields_name_their_error() {
        type Edit = fn(&mut SettingsForm);
        let cases: [(Edit, &str); 11] = [
            (
                |f| f.plan_start = "node a.js\nUSER root".into(),
                "builds.invalid.plan",
            ),
            (|f| f.plan_install = "x".repeat(501), "builds.invalid.plan"),
            (|f| f.context_dir = "../x".into(), "builds.invalid.path"),
            (
                |f| f.dockerfile = "/etc/passwd".into(),
                "builds.invalid.path",
            ),
            (|f| f.dockerfile = "a;id".into(), "builds.invalid.path"),
            (|f| f.repo = "http://x/y".into(), "builds.invalid.repo"),
            (|f| f.branch = "a b".into(), "builds.invalid.branch"),
            (|f| f.timeout = "5".into(), "builds.invalid.timeout"),
            (|f| f.checks = "a\u{0}b".into(), "builds.invalid.checks"),
            (|f| f.migration = "a\nb".into(), "builds.invalid.migration"),
            (|f| f.db_image = "a b".into(), "builds.invalid.dbimage"),
        ];
        for (edit, key) in cases {
            let mut f = input();
            edit(&mut f);
            assert_eq!(ok(&f, false).err(), Some(key));
        }
    }

    #[test]
    fn the_key_can_be_kept_replaced_or_cleared() {
        let mut f = input();
        f.clear_key = Some("1".into());
        assert!(matches!(ok(&f, true).ok().unwrap().key, Key::Clear));
        f.deploy_key = "not a key".into();
        assert_eq!(ok(&f, true).err(), Some("builds.invalid.key"));
        f.deploy_key = concat!(
            "-----BEGIN OPENSSH ",
            "PRIVATE KEY-----\nQUJD\n-----END OPENSSH ",
            "PRIVATE KEY-----"
        )
        .into();
        assert!(matches!(ok(&f, true).ok().unwrap().key, Key::Set(_)));
    }
}
