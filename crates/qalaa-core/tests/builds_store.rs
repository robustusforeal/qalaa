//! Runs against a real Postgres. Set QALAA_TEST_DATABASE_URL and run
//! `cargo test -p qalaa-core -- --ignored`. CI does this with a service container.

#![allow(clippy::expect_used, clippy::unwrap_used)]

mod common;

use common::{new_app, pool, vault};
use qalaa_core::build::store::{
    self as builds, BuildConfig, BuildFinish, ConfigInput, Enqueued, KeyChange, NewRegistry,
    PlanLook, PlanSource, Saved,
};
use uuid::Uuid;

const SHA: &str = "0123456789abcdef0123456789abcdef01234567";

fn random_text() -> String {
    format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple())
}

fn input<'a>(
    app: Uuid,
    server: Uuid,
    secret: Option<&'a [u8]>,
    key: KeyChange<'a>,
    checks: &'a [String],
) -> ConfigInput<'a> {
    ConfigInput {
        app,
        repo_url: "git@github.com:acme/web.git",
        branch: "main",
        builder: Some(server),
        hook_secret: secret,
        deploy_key: key,
        checks,
        check_timeout_secs: 300,
        migration_cmd: Some("migrate up"),
        migration_db_image: "postgres:16-alpine",
        auto_deploy: true,
        context_dir: "services/web",
        dockerfile_path: "docker/Dockerfile.prod",
        fetch_submodules: true,
        plan_install: "npm ci",
        plan_build: "",
        plan_start: "node server.js",
    }
}

async fn save_plan(
    pool: &sqlx::PgPool,
    config: &BuildConfig,
    source: PlanSource,
    plan: &serde_json::Value,
) -> bool {
    let look = PlanLook {
        number: builds::next_plan_look(pool).await.unwrap(),
        source,
        commit: Some(SHA),
        config,
    };
    builds::set_detected_plan(pool, &look, plan).await.unwrap()
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn an_older_look_or_one_of_other_settings_does_not_replace_the_plan() {
    let pool = pool().await;
    let (app, server) = new_app(&pool, &[]).await;
    let sealed = builds::seal_hook_secret(&vault(), app, &random_text()).unwrap();
    let checks = Vec::new();
    let a = input(app, server, Some(&sealed), KeyChange::Keep, &checks);
    builds::save_config(&pool, &a).await.unwrap();
    let cfg_a = builds::get_config(&pool, app).await.unwrap().unwrap();

    // A build takes its number, then a preview starts later and finishes first.
    let build = builds::next_plan_look(&pool).await.unwrap();
    let preview = serde_json::json!({ "from": "preview" });
    assert!(save_plan(&pool, &cfg_a, PlanSource::Preview, &preview).await);
    let late = PlanLook {
        number: build,
        source: PlanSource::Build,
        commit: None,
        config: &cfg_a,
    };
    let old = serde_json::json!({ "from": "build" });
    assert!(!builds::set_detected_plan(&pool, &late, &old).await.unwrap());
    let c = builds::get_config(&pool, app).await.unwrap().unwrap();
    assert_eq!(c.detected_plan, Some(preview));
    assert_eq!(c.plan_source.as_deref(), Some("preview"));
    assert_eq!(c.plan_commit.as_deref(), Some(SHA));

    // The settings move on: a look made with the old ones is refused, however late.
    let b = ConfigInput {
        branch: "release",
        ..input(app, server, None, KeyChange::Keep, &checks)
    };
    builds::save_config(&pool, &b).await.unwrap();
    assert!(!save_plan(&pool, &cfg_a, PlanSource::Build, &old).await);
    let c = builds::get_config(&pool, app).await.unwrap().unwrap();
    assert!(c.detected_plan.is_none());
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn settings_keep_clear_and_replace_the_sealed_secret_and_key() {
    let pool = pool().await;
    let (app, server) = new_app(&pool, &[]).await;
    let (secret, key) = (random_text(), random_text());
    let sealed_secret = builds::seal_hook_secret(&vault(), app, &secret).unwrap();
    let sealed_key = builds::seal_deploy_key(&vault(), app, &key).unwrap();
    let checks = vec!["npm test".to_owned()];

    let first = input(
        app,
        server,
        Some(&sealed_secret),
        KeyChange::Set(&sealed_key),
        &checks,
    );
    assert_eq!(
        builds::save_config(&pool, &first).await.unwrap(),
        Saved::Saved
    );
    let c = builds::get_config(&pool, app).await.unwrap().unwrap();
    assert_eq!(c.checks, checks);
    assert!(c.auto_deploy && c.migration_cmd.as_deref() == Some("migrate up"));
    assert_eq!(c.context_dir, "services/web");
    assert_eq!(c.dockerfile_path, "docker/Dockerfile.prod");
    assert!(c.fetch_submodules);
    assert_eq!(
        (
            c.plan_install.as_str(),
            c.plan_build.as_str(),
            c.plan_start.as_str()
        ),
        ("npm ci", "", "node server.js")
    );
    assert!(c.detected_plan.is_none());
    let detected = serde_json::json!({ "language": "node" });
    let cfg = builds::get_config(&pool, app).await.unwrap().unwrap();
    assert!(save_plan(&pool, &cfg, PlanSource::Preview, &detected).await);
    let mut gone = cfg.clone();
    gone.app_id = Uuid::new_v4();
    assert!(
        !save_plan(&pool, &gone, PlanSource::Preview, &detected).await,
        "no settings, nothing saved"
    );
    let c = builds::get_config(&pool, app).await.unwrap().unwrap();
    assert_eq!(c.detected_plan, Some(detected.clone()));

    // Only the command overrides changed: the detected plan stays. A source setting changed:
    // it goes, because it describes another checkout.
    let same = ConfigInput {
        plan_start: "node other.js",
        ..input(app, server, None, KeyChange::Keep, &checks)
    };
    builds::save_config(&pool, &same).await.unwrap();
    let c2 = builds::get_config(&pool, app).await.unwrap().unwrap();
    assert_eq!(c2.detected_plan, Some(detected));
    let moved = ConfigInput {
        context_dir: "services/api",
        ..input(app, server, None, KeyChange::Keep, &checks)
    };
    builds::save_config(&pool, &moved).await.unwrap();
    let c3 = builds::get_config(&pool, app).await.unwrap().unwrap();
    assert!(c3.detected_plan.is_none());
    assert_eq!(
        builds::open_hook_secret(&vault(), app, &c.hook_secret_enc)
            .unwrap()
            .expose(),
        secret
    );
    assert_eq!(
        builds::open_deploy_key(&vault(), app, c.deploy_key_enc.as_ref().unwrap())
            .unwrap()
            .expose(),
        key
    );

    // No new secret and Keep: both stay as they were, the rest changes.
    let again = ConfigInput {
        branch: "release",
        ..input(app, server, None, KeyChange::Keep, &checks)
    };
    assert_eq!(
        builds::save_config(&pool, &again).await.unwrap(),
        Saved::Saved
    );
    let k = builds::get_config(&pool, app).await.unwrap().unwrap();
    assert_eq!(k.branch, "release");
    assert_eq!(k.hook_secret_enc, c.hook_secret_enc);
    assert_eq!(k.deploy_key_enc, c.deploy_key_enc);

    // Clear removes the key and still keeps the secret.
    let clear = input(app, server, None, KeyChange::Clear, &checks);
    builds::save_config(&pool, &clear).await.unwrap();
    let cleared = builds::get_config(&pool, app).await.unwrap().unwrap();
    assert!(cleared.deploy_key_enc.is_none());
    assert_eq!(cleared.hook_secret_enc, c.hook_secret_enc);

    // An app that does not exist is reported, not an error.
    let ghost = input(
        Uuid::new_v4(),
        server,
        Some(&sealed_secret),
        KeyChange::Keep,
        &checks,
    );
    assert_eq!(
        builds::save_config(&pool, &ghost).await.unwrap(),
        Saved::NoApp
    );
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn registries_seal_the_password_and_reject_a_second_entry_for_a_host() {
    let pool = pool().await;
    let host = format!("r{}.example", &Uuid::new_v4().simple().to_string()[..12]);
    let pass = random_text();
    let id = Uuid::new_v4();
    let new = NewRegistry {
        id,
        host: &host,
        login: Some(("robot", &pass)),
    };
    assert!(builds::add_registry(&pool, &vault(), &new).await.unwrap());
    let again = NewRegistry {
        id: Uuid::new_v4(),
        host: &host,
        login: None,
    };
    assert!(!builds::add_registry(&pool, &vault(), &again).await.unwrap());

    let stored: Vec<u8> = sqlx::query_scalar("SELECT password_enc FROM registries WHERE id = $1")
        .bind(id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(!stored.windows(pass.len()).any(|w| w == pass.as_bytes()));
    let (user, opened) = builds::registry_login(&pool, &vault(), &host)
        .await
        .unwrap()
        .unwrap();
    assert_eq!((user.as_str(), opened.expose()), ("robot", pass.as_str()));
    assert!(
        builds::list_registries(&pool)
            .await
            .unwrap()
            .iter()
            .any(|r| r.host == host && r.username.as_deref() == Some("robot"))
    );

    assert!(builds::remove_registry(&pool, id).await.unwrap());
    assert!(
        builds::registry_login(&pool, &vault(), &host)
            .await
            .unwrap()
            .is_none()
    );
    assert!(!builds::remove_registry(&pool, id).await.unwrap());
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn a_registry_without_a_login_needs_none() {
    let pool = pool().await;
    let host = format!(
        "n{}.example:5000",
        &Uuid::new_v4().simple().to_string()[..12]
    );
    let new = NewRegistry {
        id: Uuid::new_v4(),
        host: &host,
        login: None,
    };
    assert!(builds::add_registry(&pool, &vault(), &new).await.unwrap());
    assert!(
        builds::registry_login(&pool, &vault(), &host)
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn the_builder_mark_is_idempotent_and_unknown_servers_are_refused() {
    let pool = pool().await;
    let (_, server) = new_app(&pool, &[]).await;
    assert!(builds::set_builder(&pool, server, true).await.unwrap());
    assert!(builds::set_builder(&pool, server, true).await.unwrap());
    assert!(builds::is_builder(&pool, server).await.unwrap());
    assert!(builds::builder_ids(&pool).await.unwrap().contains(&server));
    assert!(builds::set_builder(&pool, server, false).await.unwrap());
    assert!(!builds::is_builder(&pool, server).await.unwrap());
    assert!(
        !builds::set_builder(&pool, Uuid::new_v4(), true)
            .await
            .unwrap()
    );
    assert!(
        !builds::set_builder(&pool, Uuid::new_v4(), false)
            .await
            .unwrap()
    );
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn a_restart_fails_running_builds_and_keeps_queued_ones() {
    let pool = pool().await;
    let (app, _) = new_app(&pool, &[]).await;
    let Enqueued::Queued(first) =
        builds::enqueue(&pool, app, SHA, "manual", "manual-aaaaaaaa", None)
            .await
            .unwrap()
    else {
        panic!("expected Queued");
    };
    let Enqueued::Queued(second) =
        builds::enqueue(&pool, app, SHA, "manual", "manual-bbbbbbbb", None)
            .await
            .unwrap()
    else {
        panic!("expected Queued");
    };
    sqlx::query("UPDATE builds SET status = 'running', started_at = now() WHERE id = $1")
        .bind(first)
        .execute(&pool)
        .await
        .unwrap();

    assert!(builds::fail_interrupted(&pool).await.unwrap() >= 1);
    let rows = builds::list_builds(&pool, app, 10).await.unwrap();
    let get = |id| rows.iter().find(|r| r.id == id).unwrap();
    assert_eq!(get(first).status.as_str(), "failed");
    assert_eq!(get(first).error_code.as_deref(), Some("interrupted"));
    assert_eq!(get(second).status.as_str(), "queued");

    // The failed build is finished: finishing it again does nothing.
    let done = BuildFinish {
        id: first,
        succeeded: true,
        image_digest: None,
        migration_result: None,
        deploy_result: None,
        error_code: None,
        logs: None,
    };
    assert!(!builds::finish(&pool, &done).await.unwrap());
}
