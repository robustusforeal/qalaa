#![allow(clippy::expect_used, clippy::unwrap_used)]
//! The webhook and the build settings through the real routes against a real Postgres.
//! Set QALAA_TEST_DATABASE_URL and run `cargo test -p qalaa-web -- --ignored`. CI does
//! this with a service container.

use axum::body::Body;
use axum::extract::Extension;
use axum::http::{Request, StatusCode, header};
use http_body_util::BodyExt;
use qalaa_core::apps::{self, CreateOutcome, NewApp};
use qalaa_core::auth::crypto::SecretBox;
use qalaa_core::builds::{self, BuildFinish, Enqueued};
use qalaa_core::hook::signature_header;
use qalaa_core::i18n::Locale;
use qalaa_core::proxy_store;
use qalaa_core::role::Role;
use qalaa_core::store::{self, ServerRecord, SessionInfo, Stage};
use qalaa_core::{db, previews, secret::Secret, volumes_store};
use qalaa_web::web::{AppState, Authed, Config, Ctx, hook_routes, routes};
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

const DIGEST: &str = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const SHA: &str = "0123456789abcdef0123456789abcdef01234567";

/// Random per test, so no key or secret is written in the source.
fn random_text() -> String {
    format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple())
}

fn random_key() -> Vec<u8> {
    [Uuid::new_v4(), Uuid::new_v4()]
        .iter()
        .flat_map(|u| u.as_bytes().to_vec())
        .collect()
}

fn ctx(role: Role) -> Ctx {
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
                role,
                stage: Stage::Full,
                csrf_token: "t".into(),
                totp_enrolled: true,
                scope: Default::default(),
            },
        }),
    }
}

struct Fixture {
    st: AppState,
    pool: PgPool,
    app: Uuid,
    name: String,
    server: Uuid,
    secret: String,
}

async fn setup() -> Fixture {
    let url =
        std::env::var("QALAA_TEST_DATABASE_URL").expect("QALAA_TEST_DATABASE_URL must be set");
    let pool = db::connect(&Secret::new(url)).await.expect("connect");
    db::migrate(&pool).await.expect("migrate");
    let st = AppState::new(
        pool.clone(),
        SecretBox::from_key_bytes(&random_key()).unwrap(),
        Config::default(),
    );
    let tag = Uuid::new_v4().simple().to_string();
    let rec = ServerRecord {
        id: Uuid::nil(),
        name: format!("srv-{tag}"),
        host: "203.0.113.7".into(),
        port: 22,
        ssh_user: "deploy".into(),
        ssh_key_path: "/k".into(),
        host_key_fingerprint: "SHA256:test".into(),
    };
    assert!(store::add_server(&pool, &rec).await.unwrap());
    let server = store::list_server_records(&pool)
        .await
        .unwrap()
        .into_iter()
        .find(|s| s.name == rec.name)
        .unwrap()
        .id;
    assert!(builds::set_builder(&pool, server, true).await.unwrap());
    let app = Uuid::new_v4();
    let name = format!("app-{}", &tag[..12]);
    let sealed = apps::seal_env(&st.vault, app, &[]).unwrap();
    let out = apps::create_app(
        &pool,
        &NewApp {
            id: app,
            name: &name,
            server_id: server,
            image_repo: "registry.example/web",
            digest: DIGEST,
            port: 8080,
            health_path: "/",
            env_enc: &sealed,
        },
    )
    .await
    .unwrap();
    assert_eq!(out, CreateOutcome::Created);
    Fixture {
        st,
        pool,
        app,
        name,
        server,
        secret: random_text(),
    }
}

impl Fixture {
    /// Saves build settings straight through the store, as the form would.
    async fn configure(&self, branch: &str) {
        let sealed = builds::seal_hook_secret(&self.st.vault, self.app, &self.secret).unwrap();
        let input = builds::ConfigInput {
            app: self.app,
            repo_url: "git@github.com:acme/web.git",
            branch,
            builder: Some(self.server),
            hook_secret: Some(&sealed),
            deploy_key: builds::KeyChange::Keep,
            checks: &["npm test".to_owned()],
            check_timeout_secs: 600,
            migration_cmd: None,
            migration_db_image: "postgres:16-alpine",
            auto_deploy: false,
            context_dir: "",
            dockerfile_path: "",
            fetch_submodules: false,
            plan_install: "",
            plan_build: "",
            plan_start: "",
        };
        assert_eq!(
            builds::save_config(&self.pool, &input).await.unwrap(),
            builds::Saved::Saved
        );
    }

    async fn hook(
        &self,
        event: &str,
        delivery: &str,
        body: &str,
        sign_with: Option<&str>,
    ) -> StatusCode {
        let mut req = Request::post(format!("/hooks/git/{}", self.name))
            .header(header::CONTENT_TYPE, "application/json")
            .header("x-github-event", event)
            .header("x-github-delivery", delivery);
        if let Some(secret) = sign_with {
            req = req.header(
                "x-hub-signature-256",
                signature_header(secret.as_bytes(), body.as_bytes()),
            );
        }
        let router = hook_routes().with_state(self.st.clone());
        router
            .oneshot(req.body(Body::from(body.to_owned())).unwrap())
            .await
            .unwrap()
            .status()
    }

    /// Posts a delivery with exactly the given headers, whatever the host.
    async fn hook_with(&self, pairs: &[(&str, String)], body: &str) -> StatusCode {
        let mut req = Request::post(format!("/hooks/git/{}", self.name))
            .header(header::CONTENT_TYPE, "application/json");
        for (k, v) in pairs {
            req = req.header(*k, v.as_str());
        }
        let router = hook_routes().with_state(self.st.clone());
        router
            .oneshot(req.body(Body::from(body.to_owned())).unwrap())
            .await
            .unwrap()
            .status()
    }

    /// Gitea sends the bare hex of the HMAC, with no "sha256=" prefix.
    fn gitea_headers(
        &self,
        event: &str,
        delivery: &str,
        body: &str,
    ) -> Vec<(&'static str, String)> {
        let full = signature_header(self.secret.as_bytes(), body.as_bytes());
        let bare = full.strip_prefix("sha256=").unwrap().to_owned();
        vec![
            ("x-gitea-event", event.to_owned()),
            ("x-gitea-delivery", delivery.to_owned()),
            ("x-gitea-signature", bare),
        ]
    }

    fn gitlab_headers(&self, event: &str, uuid: &str, token: &str) -> Vec<(&'static str, String)> {
        vec![
            ("x-gitlab-event", event.to_owned()),
            ("x-gitlab-event-uuid", uuid.to_owned()),
            ("x-gitlab-token", token.to_owned()),
        ]
    }

    async fn build_count(&self) -> i64 {
        sqlx::query_scalar("SELECT count(*) FROM builds WHERE app_id = $1")
            .bind(self.app)
            .fetch_one(&self.pool)
            .await
            .unwrap()
    }
}

fn push(branch: &str, sha: &str) -> String {
    format!(r#"{{"ref":"refs/heads/{branch}","after":"{sha}"}}"#)
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn a_signed_push_to_the_branch_queues_one_build_and_a_replay_queues_none() {
    let f = setup().await;
    f.configure("main").await;
    let body = push("main", SHA);
    let id = Uuid::new_v4().to_string();

    let s = f.hook("push", &id, &body, Some(&f.secret)).await;
    assert_eq!(s, StatusCode::ACCEPTED);
    assert_eq!(f.build_count().await, 1);

    let again = f.hook("push", &id, &body, Some(&f.secret)).await;
    assert_eq!(again, StatusCode::OK, "a replay is acknowledged");
    assert_eq!(f.build_count().await, 1, "and queues nothing");

    let other = f
        .hook("push", &Uuid::new_v4().to_string(), &body, Some(&f.secret))
        .await;
    assert_eq!(
        other,
        StatusCode::ACCEPTED,
        "a new delivery id is a new build"
    );
    assert_eq!(f.build_count().await, 2);
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn a_gitea_push_queues_one_build_and_a_replay_queues_none() {
    let f = setup().await;
    f.configure("main").await;
    let body = push("main", SHA);
    let id = Uuid::new_v4().to_string();

    let h = f.gitea_headers("push", &id, &body);
    assert_eq!(f.hook_with(&h, &body).await, StatusCode::ACCEPTED);
    assert_eq!(f.build_count().await, 1);
    assert_eq!(f.hook_with(&h, &body).await, StatusCode::OK, "replay");
    assert_eq!(f.build_count().await, 1);

    // A signature for another body, or none at all, queues nothing.
    let other = f.gitea_headers(
        "push",
        &Uuid::new_v4().to_string(),
        &push("main", &"b".repeat(40)),
    );
    assert_eq!(f.hook_with(&other, &body).await, StatusCode::UNAUTHORIZED);
    let mut bare_prefix = f.gitea_headers("push", &Uuid::new_v4().to_string(), &body);
    bare_prefix[2].1 = signature_header(f.secret.as_bytes(), body.as_bytes());
    assert_eq!(
        f.hook_with(&bare_prefix, &body).await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(f.build_count().await, 1);
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn a_gitlab_push_queues_one_build_and_a_replay_queues_none() {
    let f = setup().await;
    f.configure("main").await;
    let body = push("main", SHA);
    let id = Uuid::new_v4().to_string();

    let h = f.gitlab_headers("Push Hook", &id, &f.secret);
    assert_eq!(f.hook_with(&h, &body).await, StatusCode::ACCEPTED);
    assert_eq!(f.build_count().await, 1);
    assert_eq!(f.hook_with(&h, &body).await, StatusCode::OK, "replay");
    assert_eq!(f.build_count().await, 1);

    // Other events are answered without a build.
    let tag = f.gitlab_headers("Tag Push Hook", &Uuid::new_v4().to_string(), &f.secret);
    assert_eq!(f.hook_with(&tag, &body).await, StatusCode::ACCEPTED);
    assert_eq!(f.build_count().await, 1);

    let wrong = f.gitlab_headers("Push Hook", &Uuid::new_v4().to_string(), &random_text());
    assert_eq!(f.hook_with(&wrong, &body).await, StatusCode::UNAUTHORIZED);
    let none = vec![("x-gitlab-event", "Push Hook".to_owned())];
    assert_eq!(f.hook_with(&none, &body).await, StatusCode::UNAUTHORIZED);
    assert_eq!(f.build_count().await, 1);
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn the_first_credential_header_decides_even_when_a_later_one_is_valid() {
    let f = setup().await;
    f.configure("main").await;
    let body = push("main", SHA);
    // A wrong GitHub signature beside a correct GitLab token is refused.
    let mut h = f.gitlab_headers("Push Hook", &Uuid::new_v4().to_string(), &f.secret);
    h.push((
        "x-hub-signature-256",
        signature_header(random_text().as_bytes(), body.as_bytes()),
    ));
    assert_eq!(f.hook_with(&h, &body).await, StatusCode::UNAUTHORIZED);
    // So is a GitHub signature that is not valid text.
    let req = Request::post(format!("/hooks/git/{}", f.name))
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-gitlab-event", "Push Hook")
        .header("x-gitlab-token", f.secret.as_str())
        .header(
            "x-hub-signature-256",
            axum::http::HeaderValue::from_bytes(&[0xff, 0xfe]).unwrap(),
        )
        .body(Body::from(body))
        .unwrap();
    let router = hook_routes().with_state(f.st.clone());
    assert_eq!(
        router.oneshot(req).await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(f.build_count().await, 0);
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn bad_signatures_never_queue_anything() {
    let f = setup().await;
    f.configure("main").await;
    let body = push("main", SHA);
    let id = Uuid::new_v4().to_string();

    assert_eq!(
        f.hook("push", &id, &body, None).await,
        StatusCode::UNAUTHORIZED
    );
    let wrong = random_text();
    assert_eq!(
        f.hook("push", &id, &body, Some(&wrong)).await,
        StatusCode::UNAUTHORIZED
    );
    // Signed for one body, sent with another.
    let signed_for_other = signature_header(
        f.secret.as_bytes(),
        push("main", &"b".repeat(40)).as_bytes(),
    );
    let req = Request::post(format!("/hooks/git/{}", f.name))
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-github-event", "push")
        .header("x-github-delivery", &id)
        .header("x-hub-signature-256", signed_for_other)
        .body(Body::from(body))
        .unwrap();
    let router = hook_routes().with_state(f.st.clone());
    assert_eq!(
        router.oneshot(req).await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(f.build_count().await, 0);
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn other_branches_pings_and_unknown_apps_are_answered_without_a_build() {
    let f = setup().await;
    f.configure("main").await;
    let id = || Uuid::new_v4().to_string();

    let dev = push("dev", SHA);
    assert_eq!(
        f.hook("push", &id(), &dev, Some(&f.secret)).await,
        StatusCode::ACCEPTED
    );
    assert_eq!(
        f.hook("ping", &id(), "{}", Some(&f.secret)).await,
        StatusCode::OK
    );
    assert_eq!(
        f.hook("issues", &id(), "{}", Some(&f.secret)).await,
        StatusCode::ACCEPTED
    );
    assert_eq!(f.build_count().await, 0);

    let router = hook_routes().with_state(f.st.clone());
    let unknown = Request::post("/hooks/git/no-such-app-here")
        .body(Body::empty())
        .unwrap();
    let resp = router.oneshot(unknown).await.unwrap();
    // Same reply as a bad signature, so app names cannot be enumerated.
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    let body = axum::body::to_bytes(resp.into_body(), 1024).await.unwrap();
    assert_eq!(&body[..], b"bad signature");
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn the_queue_runs_one_build_per_app_and_is_capped() {
    let f = setup().await;
    f.configure("main").await;
    let enqueue = |n: usize| {
        let pool = f.pool.clone();
        let app = f.app;
        async move {
            builds::enqueue(&pool, app, SHA, "manual", &format!("manual-{n:08}"), None)
                .await
                .unwrap()
        }
    };

    let first = match enqueue(1).await {
        Enqueued::Queued(id) => id,
        other => panic!("expected Queued, got {other:?}"),
    };
    assert_eq!(enqueue(1).await, Enqueued::Replay(first));
    for n in 2..=builds::MAX_QUEUED_PER_APP as usize {
        assert!(matches!(enqueue(n).await, Enqueued::Queued(_)));
    }
    assert_eq!(enqueue(99).await, Enqueued::Full, "the queue is capped");

    // Take builds until none of this app's is claimable: only one may run at a time.
    let mut claimed = Vec::new();
    while let Some(row) = builds::claim_next(&f.pool).await.unwrap() {
        if row.app_id == f.app {
            claimed.push(row.id);
        } else {
            // Another test's app: give it back by finishing it so it does not stay running.
            let done = BuildFinish {
                id: row.id,
                succeeded: false,
                image_digest: None,
                migration_result: None,
                deploy_result: None,
                error_code: Some("interrupted"),
                logs: None,
            };
            builds::finish(&f.pool, &done).await.unwrap();
        }
    }
    assert_eq!(claimed, [first], "the oldest runs, the others wait");

    let done = BuildFinish {
        id: first,
        succeeded: true,
        image_digest: Some(DIGEST),
        migration_result: Some("skipped"),
        deploy_result: Some("not_requested"),
        error_code: None,
        logs: Some("ok"),
    };
    assert!(builds::finish(&f.pool, &done).await.unwrap());
    assert!(
        !builds::finish(&f.pool, &done).await.unwrap(),
        "a build is finished once"
    );
    let next = builds::claim_next(&f.pool).await.unwrap().unwrap();
    assert_ne!(next.id, first);
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn saved_secrets_are_never_shown_and_a_viewer_cannot_change_settings() {
    let f = setup().await;
    let secret = random_text();
    let body = format!(
        "repo=git%40github.com%3Aacme%2Fweb.git&branch=main&builder={}&hook_secret={secret}&checks=npm+test&timeout=600&db_image=",
        f.server
    );
    let send = |role: Role, req: Request<Body>| {
        let router = routes()
            .layer(Extension(ctx(role)))
            .with_state(f.st.clone());
        async move {
            let resp = router.oneshot(req).await.unwrap();
            let status = resp.status();
            let text = resp.into_body().collect().await.unwrap().to_bytes();
            (status, String::from_utf8_lossy(&text).into_owned())
        }
    };
    let post = |path: &str, body: &str| {
        Request::post(path)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(body.to_owned()))
            .unwrap()
    };
    let path = format!("/apps/{}/builds/settings", f.app);

    let (s, _) = send(Role::Viewer, post(&path, &body)).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert!(builds::get_config(&f.pool, f.app).await.unwrap().is_none());

    let (s, _) = send(Role::Admin, post(&path, &body)).await;
    assert_eq!(s, StatusCode::SEE_OTHER);
    let cfg = builds::get_config(&f.pool, f.app).await.unwrap().unwrap();
    assert_eq!(cfg.branch, "main");
    assert!(
        !cfg.hook_secret_enc
            .windows(secret.len())
            .any(|w| w == secret.as_bytes())
    );

    let page = |role| {
        send(
            role,
            Request::get(format!("/apps/{}/builds", f.app))
                .body(Body::empty())
                .unwrap(),
        )
    };
    for role in [Role::Owner, Role::Admin, Role::Viewer] {
        let (s, html) = page(role).await;
        assert_eq!(s, StatusCode::OK);
        assert!(!html.contains(&secret), "the secret must never be rendered");
    }

    // A later save with no secret keeps the stored one.
    let keep = body.replace(&format!("hook_secret={secret}"), "hook_secret=");
    let (s, _) = send(Role::Admin, post(&path, &keep)).await;
    assert_eq!(s, StatusCode::SEE_OTHER);
    let after = builds::get_config(&f.pool, f.app).await.unwrap().unwrap();
    assert_eq!(after.hook_secret_enc, cfg.hook_secret_enc);

    // A build that is not marked as a builder is refused.
    let other = body.replace(&f.server.to_string(), &Uuid::new_v4().to_string());
    let (s, _) = send(Role::Admin, post(&path, &other)).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn a_second_preview_on_a_busy_builder_is_refused() {
    let f = setup().await;
    f.configure("main").await;
    let running = f.st.try_preview(f.server).expect("free builder");

    let router = routes()
        .layer(Extension(ctx(Role::Admin)))
        .with_state(f.st.clone());
    let req = Request::post(format!("/apps/{}/builds/detect", f.app))
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        router.oneshot(req).await.unwrap().status(),
        StatusCode::CONFLICT
    );

    drop(running);
    assert!(f.st.try_preview(f.server).is_some(), "freed when done");
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn an_unverified_domain_is_verified_once_its_dns_points_at_the_server() {
    let f = setup().await;
    // `localhost` resolves to the server's address; the other name never resolves.
    sqlx::query("UPDATE servers SET host = '127.0.0.1' WHERE id = $1")
        .bind(f.server)
        .execute(&f.pool)
        .await
        .unwrap();
    sqlx::query("DELETE FROM domains WHERE hostname = 'localhost'")
        .execute(&f.pool)
        .await
        .unwrap();
    let (good, bad) = (Uuid::new_v4(), Uuid::new_v4());
    let missing = format!("{}.invalid", bad.simple());
    for (id, host) in [(good, "localhost"), (bad, missing.as_str())] {
        let added = proxy_store::add_domain(&f.pool, id, f.app, host)
            .await
            .unwrap();
        assert_eq!(added, proxy_store::AddDomain::Added);
    }

    qalaa_web::web::DomainRecheck::default().pass(&f.st).await;

    let (pool, app) = (&f.pool, f.app);
    let verified = |id| async move {
        proxy_store::get_domain(pool, app, id)
            .await
            .unwrap()
            .unwrap()
            .verified
    };
    assert!(verified(good).await);
    assert!(!verified(bad).await);
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn an_app_with_a_preview_cannot_be_deleted() {
    let f = setup().await;
    f.configure("main").await;
    let cfg = previews::parse_settings(true, "example.com", "3", false, "").unwrap();
    assert!(previews::save_config(&f.pool, f.app, &cfg).await.unwrap());
    let preview = Uuid::new_v4();
    let env = apps::seal_env(&f.st.vault, preview, &[]).unwrap();
    let new = previews::NewPreview {
        app_id: preview,
        domain_id: Uuid::new_v4(),
        parent: f.app,
        name: &format!("{}-pr-1", f.name),
        number: 1,
        host: &format!("pr-1.{}.example.com", f.name),
        sha: SHA,
        branch: "feature",
        fetch_ref: "refs/pull/1/head",
        fork: false,
        env_enc: &env,
        deploy_key_enc: None,
    };
    // While the parent is being deleted no preview can appear.
    let lock = volumes_store::lock_for_delete(&f.pool, f.app)
        .await
        .unwrap();
    let refused = previews::create(&f.pool, &new).await.unwrap();
    assert_eq!(refused, previews::Created::Deleting);
    lock.rollback().await.unwrap();
    // The other order: a deletion waits for a creation already under way. The config
    // row is held so the creation stalls after taking its side of the lock.
    let mut holder = f.pool.begin().await.unwrap();
    sqlx::query("SELECT 1 FROM app_preview_config WHERE app_id = $1 FOR UPDATE")
        .bind(f.app)
        .execute(&mut *holder)
        .await
        .unwrap();
    let pause = std::time::Duration::from_millis(300);
    let (created, ()) = tokio::join!(previews::create(&f.pool, &new), async {
        tokio::time::sleep(pause).await;
        let mut lock = std::pin::pin!(volumes_store::lock_for_delete(&f.pool, f.app));
        assert!(tokio::time::timeout(pause, &mut lock).await.is_err());
        holder.rollback().await.unwrap();
        lock.await.unwrap().rollback().await.unwrap();
    });
    assert_eq!(created.unwrap(), previews::Created::Done);

    let router = routes()
        .layer(Extension(ctx(Role::Admin)))
        .with_state(f.st.clone());
    let resp = router
        .oneshot(
            Request::post(format!("/apps/{}/delete", f.app))
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!("confirm={}", f.name)))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CONFLICT);
    let page = resp.into_body().collect().await.unwrap().to_bytes();
    assert!(String::from_utf8_lossy(&page).contains("pull request previews"));
    // The store refuses too, for a preview that appears while the server is being cleaned.
    assert!(
        !volumes_store::delete_app(&f.pool, f.app, None)
            .await
            .unwrap()
    );

    assert!(
        volumes_store::delete_app(&f.pool, preview, None)
            .await
            .unwrap()
    );
    assert!(
        volumes_store::delete_app(&f.pool, f.app, None)
            .await
            .unwrap()
    );
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn a_close_during_a_running_deploy_is_retried_until_the_preview_is_gone() {
    let f = setup().await;
    f.configure("main").await;
    let config = previews::parse_settings(true, "app.example.com", "3", false, "").unwrap();
    assert!(
        previews::save_config(&f.pool, f.app, &config)
            .await
            .unwrap()
    );
    let preview = Uuid::new_v4();
    let env = apps::seal_env(&f.st.vault, preview, &[]).unwrap();
    let name = format!("{}-pr-7", f.name);
    let new = previews::NewPreview {
        app_id: preview,
        domain_id: Uuid::new_v4(),
        parent: f.app,
        name: &name,
        number: 7,
        host: &format!("pr-7.{}.example.com", preview.simple()),
        sha: SHA,
        branch: "feature",
        fetch_ref: "refs/pull/7/head",
        fork: false,
        env_enc: &env,
        deploy_key_enc: None,
    };
    let created = previews::create(&f.pool, &new).await.unwrap();
    assert!(matches!(created, previews::Created::Done));
    let dep = apps::begin_deployment(&f.pool, preview, DIGEST, "running-deploy", Uuid::nil())
        .await
        .unwrap();
    let apps::Begin::Started(dep) = dep else {
        panic!("the deploy starts");
    };

    let body = r#"{"action":"closed","number":7,"pull_request":{"head":{"repo":{"full_name":"acme/web"}},"base":{"repo":{"full_name":"acme/web"}}}}"#;
    let status = f
        .hook("pull_request", "close-7", body, Some(&f.secret))
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    let row = previews::get_by_pr(&f.pool, f.app, 7).await.unwrap();
    assert!(row.is_some_and(|p| p.closing), "kept and marked");

    sqlx::query("UPDATE deployments SET status = 'failed' WHERE id = $1")
        .bind(dep)
        .execute(&f.pool)
        .await
        .unwrap();
    qalaa_web::web::remove_closing_previews(&f.st).await;
    assert!(
        previews::get_by_pr(&f.pool, f.app, 7)
            .await
            .unwrap()
            .is_none()
    );
    assert!(apps::get_app(&f.pool, preview).await.unwrap().is_none());
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn a_newer_push_skips_older_queued_pushes_and_a_queued_build_can_be_cancelled() {
    let f = setup().await;
    f.configure("main").await;
    let manual = builds::enqueue(&f.pool, f.app, SHA, "manual", "manual-00000001", None)
        .await
        .unwrap();
    let Enqueued::Queued(manual) = manual else {
        panic!("queued");
    };
    for (delivery, sha) in [("push-1", "a".repeat(40)), ("push-2", "b".repeat(40))] {
        let body = format!(r#"{{"ref":"refs/heads/main","after":"{sha}"}}"#);
        let status = f.hook("push", delivery, &body, Some(&f.secret)).await;
        assert_eq!(status, StatusCode::ACCEPTED);
    }
    let rows = builds::list_builds(&f.pool, f.app, 10).await.unwrap();
    let code = |sha: &str| {
        let row = rows.iter().find(|r| r.commit_sha == sha).unwrap();
        row.error_code.clone()
    };
    assert_eq!(code(&"a".repeat(40)).as_deref(), Some(builds::SUPERSEDED));
    assert_eq!(code(&"b".repeat(40)), None, "the newest stays queued");
    assert_eq!(code(SHA), None, "a manual build stays queued");

    assert!(builds::cancel_queued(&f.pool, f.app, manual).await.unwrap());
    assert!(
        !builds::cancel_queued(&f.pool, f.app, manual).await.unwrap(),
        "only a queued build"
    );
}
