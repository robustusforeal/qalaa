//! The build page of an app: settings (repository, branch, deploy key, webhook secret,
//! check steps, migration command, auto-deploy), the manual "build now" button and the
//! list of builds with their logs. Owner and Admin write, Viewer reads. The webhook secret
//! and the deploy key are write-only: they are sealed on save and never shown again.

mod rules;
mod view;

use rules::*;
use view::*;

use axum::Form;
use axum::extract::{Extension, Path, State};
use axum::http::StatusCode;
use axum::response::Response;
use qalaa_core::apps::{self, AppRecord};
use qalaa_core::audit::Outcome;
use qalaa_core::auth::policy::{self, Action};
use qalaa_core::auth::token::new_token;
use qalaa_core::build::source::{self as build_source, Inspected, Language, SourcePlan};
use qalaa_core::build::store::{
    self as builds, BuildConfig, BuildRow, BuildStatus, ConfigInput, Enqueued, KeyChange, PlanLook,
    PlanSource, Saved,
};
use qalaa_core::build::{
    Branch, CommitSha, DEFAULT_DB_IMAGE, DEFAULT_TIMEOUT, RepoUrl, normalize_deploy_key,
    parse_checks, parse_db_image, parse_repo_path, parse_timeout, validate_command,
    validate_hook_secret,
};
use qalaa_core::i18n::t;
use qalaa_core::store::{self, ServerRecord};
use serde::Deserialize;
use uuid::Uuid;

use crate::web::actions;
use crate::web::common::{audit, authorize, internal, nav, not_found, who};
use crate::web::ctx::Ctx;
use crate::web::deploys::build_worker::{overrides_of, plan_of};
use crate::web::deploys::deploy::refused;
use crate::web::html::{
    alert, anchored, empty_section, esc, field, form, form_l, hidden, latest_note, page, redirect,
    submit, submit_quiet, textarea, time,
};
use crate::web::state::AppState;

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
            return internal(l, format_args!("build page of app {} failed: {e}", app.id));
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
        .is_some_and(|b| crate::web::deploys::progress::building(b.status))
    {
        body.push_str(&crate::web::deploys::progress::follow_link(l, app.id));
    }
    body.push_str(&builds_table(cx, &rows, can_manage, next));
    body.push_str(&latest_note(l, rows.len(), LIST));
    page(l, status, "builds.title", &nav(cx), &body)
}

async fn load_app(st: &AppState, cx: &Ctx, id: Uuid) -> Result<AppRecord, Response> {
    match apps::get_app(&st.pool, id).await {
        Ok(Some(app)) => Ok(app),
        Ok(None) => Err(not_found(cx.locale)),
        Err(e) => Err(internal(cx.locale, format_args!("get app failed: {e}"))),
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

#[expect(
    clippy::too_many_lines,
    reason = "the checks and refusals of one request, in order"
)]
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
            return internal(cx.locale, format_args!("load build settings failed: {e}"));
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
        Some(Err(e)) => return internal(cx.locale, format_args!("hook secret not sealed: {e}")),
        Some(Ok(b)) => Some(b),
        None => None,
    };
    let key_bytes = match &v.key {
        Key::Set(k) => match builds::seal_deploy_key(&st.vault, id, k) {
            Ok(b) => Some(b),
            Err(e) => return internal(cx.locale, format_args!("deploy key not sealed: {e}")),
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
        Err(e) => internal(cx.locale, format_args!("save build settings failed: {e}")),
    }
}

/// Looks at the branch on the builder now (a shallow clone, no build), saves what was
/// detected, and shows it on the page. Nothing is built or pushed.
#[expect(
    clippy::too_many_lines,
    reason = "the checks and refusals of one request, in order"
)]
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
            return internal(cx.locale, format_args!("preview not numbered: {e}"));
        }
    };
    let cfg = match builds::get_config(&st.pool, id).await {
        Ok(Some(c)) => c,
        Ok(None) => return not_found(cx.locale),
        Err(e) => {
            return internal(cx.locale, format_args!("load build settings failed: {e}"));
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
            return internal(cx.locale, format_args!("builder mark not read: {e}"));
        }
    }
    let server = match store::get_server(&st.pool, server_id).await {
        Ok(Some(s)) => s,
        Ok(None) => return no_builder(),
        Err(e) => {
            return internal(cx.locale, format_args!("builder server not read: {e}"));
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
    let Some(slot) = st.detecting.take(server_id) else {
        return refused(&cx, StatusCode::CONFLICT, "builds.plan.busy");
    };
    // Its own task, so a closed browser tab does not free the slot while the builder works.
    let docker = st.docker(&server);
    let look = tokio::spawn(async move {
        let _slot = slot;
        docker.detect_source(&plan).await
    });
    let out = match look.await {
        Ok(Ok(out)) => out,
        Err(e) => {
            return internal(cx.locale, format_args!("detect for app {id} stopped: {e}"));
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
                return internal(
                    cx.locale,
                    format_args!("the detected plan was not saved: {e}"),
                );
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
            return internal(cx.locale, format_args!("load build settings failed: {e}"));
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
            st.wake.build.notify_one();
            redirect(&format!("/apps/{id}/builds"))
        }
        Ok(Enqueued::Replay(_)) => redirect(&format!("/apps/{id}/builds")),
        Ok(Enqueued::Full) => refused(&cx, StatusCode::TOO_MANY_REQUESTS, "builds.queue_full"),
        Err(e) => internal(cx.locale, format_args!("enqueue failed: {e}")),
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
            return internal(cx.locale, format_args!("cancel build {build} failed: {e}"));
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
