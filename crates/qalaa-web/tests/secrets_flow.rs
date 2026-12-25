#![allow(clippy::expect_used, clippy::unwrap_used)]
//! Secrets through the real routes against a real Postgres: the value must not reach the
//! audit log or the rendered page. Set QALAA_TEST_DATABASE_URL and run
//! `cargo test -p qalaa-web -- --ignored`. CI does this with a service container.

use axum::body::Body;
use axum::extract::Extension;
use axum::http::{Request, StatusCode, header};
use http_body_util::BodyExt;
use qalaa_core::apps::{self, CreateOutcome, NewApp};
use qalaa_core::auth::crypto::SecretBox;
use qalaa_core::i18n::Locale;
use qalaa_core::role::Role;
use qalaa_core::store::{self, ServerRecord, SessionInfo, Stage};
use qalaa_core::{db, secret::Secret};
use qalaa_web::web::{AppState, Authed, Config, Ctx, Side, routes};
use tower::ServiceExt;
use uuid::Uuid;

const VALUE: &str = "Sup3r-secret-value-8431";
const DIGEST: &str = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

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
        side: Side {
            confirmed: true,
            ..Default::default()
        },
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

async fn setup() -> (AppState, Uuid) {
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
    let server = ServerRecord {
        id: Uuid::nil(),
        name: format!("srv-{tag}"),
        host: "203.0.113.7".into(),
        port: 22,
        ssh_user: "deploy".into(),
        ssh_key_path: "/k".into(),
        host_key_fingerprint: "SHA256:test".into(),
    };
    assert!(store::add_server(&pool, &server).await.unwrap());
    let server_id = store::list_server_records(&pool)
        .await
        .unwrap()
        .into_iter()
        .find(|s| s.name == server.name)
        .unwrap()
        .id;
    let id = Uuid::new_v4();
    let sealed = apps::seal_env(&st.vault, id, &[]).unwrap();
    let out = apps::create_app(
        &pool,
        &NewApp {
            id,
            name: &format!("app-{}", &tag[..12]),
            server_id,
            image_repo: "ghcr.io/acme/web",
            digest: DIGEST,
            port: 8080,
            health_path: "/",
            env_enc: &sealed,
        },
    )
    .await
    .unwrap();
    assert_eq!(out, CreateOutcome::Created);
    (st, id)
}

async fn send(st: &AppState, role: Role, req: Request<Body>) -> (StatusCode, String) {
    let router = routes().layer(Extension(ctx(role))).with_state(st.clone());
    let resp = router.oneshot(req).await.unwrap();
    let status = resp.status();
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8_lossy(&body).into_owned())
}

fn post(path: &str, body: &str) -> Request<Body> {
    Request::post(path)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(body.to_owned()))
        .unwrap()
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn a_saved_secret_is_never_shown_and_only_its_name_is_audited() {
    let (st, app) = setup().await;
    let page = |st: AppState| async move {
        send(
            &st,
            Role::Viewer,
            Request::get(format!("/apps/{app}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
    };

    let (s, _) = send(
        &st,
        Role::Admin,
        post(
            &format!("/apps/{app}/secrets"),
            &format!("name=DB_PASSWORD&value={VALUE}"),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::SEE_OTHER);

    let (s, html) = page(st.clone()).await;
    assert_eq!(s, StatusCode::OK);
    assert!(html.contains("DB_PASSWORD") && html.contains("Set"));
    let admin = send(
        &st,
        Role::Admin,
        Request::get(format!("/apps/{app}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await
    .1;
    assert!(admin.contains("aria-label=\"Delete DB_PASSWORD\">"));
    assert!(
        !html.contains("secrets/paste"),
        "a viewer gets no paste form"
    );
    assert!(!html.contains(VALUE), "the value must never be rendered");
    assert!(html.contains("takes effect on the next deploy"));

    let rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT action, detail::text FROM audit_log WHERE resource = $1 AND action = 'app.secret_set'",
    )
    .bind(format!("app:{app}"))
    .fetch_all(&st.pool)
    .await
    .unwrap();
    assert_eq!(rows.len(), 1);
    assert!(rows[0].1.contains("DB_PASSWORD") && !rows[0].1.contains(VALUE));
    let leaked: i64 =
        sqlx::query_scalar("SELECT count(*) FROM audit_log WHERE detail::text LIKE $1")
            .bind(format!("%{VALUE}%"))
            .fetch_one(&st.pool)
            .await
            .unwrap();
    assert_eq!(leaked, 0, "no audit row anywhere holds the value");

    // A viewer sees the same page, still without the value, and no edit forms.
    let (_, viewer_html) = page(st.clone()).await;
    assert!(!viewer_html.contains("secrets/delete"));

    let (s, _) = send(
        &st,
        Role::Admin,
        post(&format!("/apps/{app}/secrets/delete"), "name=DB_PASSWORD"),
    )
    .await;
    assert_eq!(s, StatusCode::SEE_OTHER);
    let (_, html) = page(st.clone()).await;
    assert!(!html.contains("DB_PASSWORD"));
}

async fn names_of(st: &AppState, app: Uuid) -> Vec<String> {
    let row: Vec<u8> = sqlx::query_scalar("SELECT env_enc FROM apps WHERE id = $1")
        .bind(app)
        .fetch_one(&st.pool)
        .await
        .unwrap();
    let mut names: Vec<String> = apps::open_env(&st.vault, app, &row)
        .unwrap()
        .into_iter()
        .map(|(k, _)| k)
        .collect();
    names.sort();
    names
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn a_pasted_env_is_previewed_by_name_then_saved_at_once_and_a_refused_paste_changes_nothing()
{
    let (st, app) = setup().await;
    let enc = |s: &str| s.replace('=', "%3D").replace('\n', "%0A");
    let good = format!("A=1\nDB_PASSWORD={VALUE}\n");
    let paste = |path: &str, text: &str| {
        post(
            &format!("/apps/{app}/secrets/{path}"),
            &format!("text={}", enc(text)),
        )
    };

    // Preview: names only, nothing saved.
    let (s, html) = send(&st, Role::Admin, paste("paste", &good)).await;
    assert_eq!(s, StatusCode::OK);
    assert!(html.contains("DB_PASSWORD") && !html.contains("<td>Sup3r"));
    assert!(names_of(&st, app).await.is_empty());

    // A bad line refuses the whole paste, names the line, and leaves the env as it was.
    let bad = format!("A=1\nDB_PASSWORD={VALUE}\nbroken line\n");
    for path in ["paste", "paste/confirm"] {
        let (s, html) = send(&st, Role::Admin, paste(path, &bad)).await;
        assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{path}");
        assert!(html.contains(">3<") && !html.contains("broken line"));
    }
    assert!(names_of(&st, app).await.is_empty());

    // Confirm saves both, with one audit row that lists names and no value.
    let (s, _) = send(&st, Role::Admin, paste("paste/confirm", &good)).await;
    assert_eq!(s, StatusCode::SEE_OTHER);
    assert_eq!(names_of(&st, app).await, ["A", "DB_PASSWORD"]);
    let rows: Vec<String> = sqlx::query_scalar(
        "SELECT detail::text FROM audit_log WHERE resource = $1 AND action = 'app.secrets_import'",
    )
    .bind(format!("app:{app}"))
    .fetch_all(&st.pool)
    .await
    .unwrap();
    assert_eq!(rows.len(), 1);
    assert!(rows[0].contains("DB_PASSWORD") && !rows[0].contains(VALUE));
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn bad_names_are_refused_and_a_rollback_needs_a_saved_digest() {
    let (st, app) = setup().await;
    let (s, body) = send(
        &st,
        Role::Admin,
        post(
            &format!("/apps/{app}/secrets"),
            &format!("name=lower-case&value={VALUE}"),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(!body.contains(VALUE));

    let (s, _) = send(
        &st,
        Role::Admin,
        post(
            &format!("/apps/{app}/rollback"),
            &format!("deployment={}&key=abcdefgh", Uuid::new_v4()),
        ),
    )
    .await;
    assert_eq!(
        s,
        StatusCode::CONFLICT,
        "an unknown deployment is not a target"
    );
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn a_refused_app_page_form_comes_back_with_what_was_typed() {
    let (st, app) = setup().await;
    for (path, form, kept, field) in [
        (
            "jobs",
            "name=nightly&cron=not-a-cron&timezone=UTC&command=echo+hi",
            [
                "value=\"nightly\"",
                "value=\"not-a-cron\"",
                ">echo hi</textarea>",
            ],
            "cron-err",
        ),
        (
            "volumes",
            "name=data&path=relative",
            ["value=\"data\"", "value=\"relative\"", "name=\"path\""],
            "path-err",
        ),
        (
            "domains",
            "host=10.0.0.1",
            ["value=\"10.0.0.1\"", "name=\"host\"", "maxlength=\"253\""],
            "host-err",
        ),
    ] {
        let (s, html) = send(&st, Role::Admin, post(&format!("/apps/{app}/{path}"), form)).await;
        assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{path}: {html}");
        for text in kept {
            assert!(html.contains(text), "{path} lost {text}: {html}");
        }
        assert!(html.contains(field), "{path}: {html}");
    }
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn the_progress_page_refreshes_only_while_a_deploy_is_unfinished() {
    let (st, app) = setup().await;
    let digest = "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
    let key = Uuid::new_v4().simple().to_string();
    let apps::Begin::Started(dep) =
        apps::begin_deployment(&st.pool, app, digest, &key, Uuid::new_v4())
            .await
            .unwrap()
    else {
        panic!("deploy starts");
    };
    let refresh = async |path: String| {
        let router = routes()
            .layer(Extension(ctx(Role::Viewer)))
            .with_state(st.clone());
        let req = Request::get(path).body(Body::empty()).unwrap();
        let resp = router.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let header = resp.headers().contains_key("refresh");
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        (header, String::from_utf8_lossy(&body).into_owned())
    };
    let link = format!("/apps/{app}/progress");
    let (header, html) = refresh(format!("/apps/{app}")).await;
    assert!(
        !header && html.contains(&link),
        "the app page itself never reloads"
    );
    assert!(refresh(link.clone()).await.0);

    sqlx::query("UPDATE deployments SET status = 'succeeded' WHERE id = $1")
        .bind(dep)
        .execute(&st.pool)
        .await
        .unwrap();
    assert!(!refresh(link.clone()).await.0);
    assert!(!refresh(format!("/apps/{app}")).await.1.contains(&link));
}
