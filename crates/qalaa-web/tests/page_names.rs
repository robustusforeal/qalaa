#![allow(clippy::expect_used, clippy::unwrap_used)]
//! Hostile text in every stored name must reach no page as markup, in either language.
//! Set QALAA_TEST_DATABASE_URL and run `cargo test -p qalaa-web -- --ignored`.

use std::collections::{HashMap, HashSet, VecDeque};

use axum::body::Body;
use axum::extract::Extension;
use axum::http::{Request, header};
use http_body_util::BodyExt;
use qalaa_core::auth::crypto::SecretBox;
use qalaa_core::auth::token::{hash_token, random_bytes};
use qalaa_core::i18n::Locale;
use qalaa_core::role::Role;
use qalaa_core::store::{self, SessionInfo, Stage};
use qalaa_web::web::{AppState, Authed, Config, Ctx, Side, routes};
use sqlx::{AssertSqlSafe, Connection, PgConnection, PgPool};
use tower::ServiceExt;

const MARK: &str = "<x-evil a=\"'&>اسم ";

/// A database of this test's own, seeded with the demo data and then given hostile text.
async fn hostile_database(vault: &SecretBox) -> (PgPool, String, String) {
    let base = std::env::var("QALAA_TEST_DATABASE_URL").expect("QALAA_TEST_DATABASE_URL");
    let name = format!("qalaa_names_{}", std::process::id());
    let mut admin = PgConnection::connect(&base).await.unwrap();
    sqlx::query(AssertSqlSafe(format!("CREATE DATABASE {name}")))
        .execute(&mut admin)
        .await
        .unwrap();
    let url = format!("{}/{name}", base.rsplit_once('/').unwrap().0);
    let pool = PgPool::connect(&url).await.unwrap();
    qalaa_core::db::migrate(&pool).await.unwrap();
    qalaa_core::demo::seed::seed(&pool, vault, qalaa_core::clock::now_secs())
        .await
        .unwrap();

    // Every text column that its own constraints let us change.
    let columns: Vec<(String, String)> = sqlx::query_as(
        "SELECT table_name::text, column_name::text FROM information_schema.columns \
         WHERE table_schema = 'public' AND data_type = 'text' \
         AND table_name NOT IN ('sessions', '_sqlx_migrations')",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    for (table, column) in columns {
        let _ = sqlx::query(AssertSqlSafe(format!(
            "UPDATE {table} SET {column} = $1 || {column}"
        )))
        .bind(MARK)
        .execute(&pool)
        .await;
    }
    (pool, base, name)
}

async fn get(router: &axum::Router, path: &str) -> (bool, String) {
    let req = Request::builder().uri(path).body(Body::empty()).unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    let html = resp
        .headers()
        .get(header::CONTENT_TYPE)
        .is_some_and(|v| v.to_str().unwrap().starts_with("text/html"));
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    (html, String::from_utf8_lossy(&body).into_owned())
}

/// The local links and form targets of a page.
fn links(page: &str) -> impl Iterator<Item = String> + '_ {
    ["href=\"/", "action=\"/"]
        .into_iter()
        .flat_map(move |attr| page.split(attr).skip(1))
        .filter_map(|rest| {
            let end = rest.find(['"', '#'])?;
            Some(format!("/{}", rest[..end].replace("&amp;", "&")))
        })
}

/// A path with its ids and numbers blanked, so that each kind of page is read a few times.
fn shape(path: &str) -> String {
    path.split(['/', '=', '&'])
        .map(|part| {
            let id = part.len() == 36 || part.chars().all(|c| c.is_ascii_digit());
            if id { "N" } else { part }
        })
        .collect::<Vec<_>>()
        .join("/")
}

#[tokio::test]
#[ignore = "needs Postgres: set QALAA_TEST_DATABASE_URL"]
async fn no_stored_name_reaches_a_page_as_markup() {
    let key = random_bytes::<32>().unwrap();
    let vault = SecretBox::from_key_bytes(&key).unwrap();
    let (pool, base, name) = hostile_database(&vault).await;
    let user = sqlx::query_scalar(
        "INSERT INTO users (username, password_hash, role) VALUES ('owner', 'x', 'owner') \
         RETURNING id",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    let id_hash = hash_token(&name);
    store::create_session(&pool, &id_hash, user, Stage::Full, "t")
        .await
        .unwrap();

    let mut escaped = 0;
    for locale in [Locale::En, Locale::Ar] {
        let cx = Ctx {
            locale,
            csrf: "t".into(),
            ip: "203.0.113.9".into(),
            side: Side {
                confirmed: true,
                ..Default::default()
            },
            session: Some(Authed {
                id_hash,
                info: SessionInfo {
                    user_id: user,
                    username: format!("{MARK}owner"),
                    role: Role::Owner,
                    stage: Stage::Full,
                    csrf_token: "t".into(),
                    totp_enrolled: true,
                    scope: Default::default(),
                },
            }),
        };
        let st = AppState::new(
            pool.clone(),
            SecretBox::from_key_bytes(&key).unwrap(),
            Config::default(),
        );
        let router = routes().layer(Extension(cx)).with_state(st);

        let evil = "%3Cx-evil%3E";
        let mut queue: VecDeque<String> = [
            "/",
            "/servers/new",
            "/apps/new",
            "/apps/import",
            "/databases",
            "/stacks",
            "/projects",
            "/terminal",
            "/users",
            "/alerts",
            "/monitoring",
            "/activity",
            "/status",
            "/backups",
            "/cleanup",
            "/update",
            "/logs",
            "/nope",
        ]
        .into_iter()
        .map(str::to_owned)
        .chain([
            format!("/search?q={evil}"),
            format!("/activity?action={evil}&actor={evil}&from={evil}"),
        ])
        .collect();
        let mut seen: HashSet<String> = queue.iter().cloned().collect();
        let mut kinds: HashMap<String, usize> = HashMap::new();
        while let Some(path) = queue.pop_front() {
            let (html, page) = get(&router, &path).await;
            if !html {
                continue;
            }
            assert!(!page.contains("<x-evil"), "raw markup on {path}: {page}");
            escaped += usize::from(page.contains("&lt;x-evil"));
            for link in links(&page) {
                let count = kinds.entry(shape(&link)).or_default();
                if *count < 2 && !link.contains("logout") && seen.insert(link.clone()) {
                    *count += 1;
                    queue.push_back(link);
                }
            }
        }
    }
    // The hostile text did reach the pages, as text.
    assert!(escaped > 40, "only {escaped} pages showed a hostile name");

    pool.close().await;
    let mut admin = PgConnection::connect(&base).await.unwrap();
    sqlx::query(AssertSqlSafe(format!("DROP DATABASE {name} WITH (FORCE)")))
        .execute(&mut admin)
        .await
        .unwrap();
}
