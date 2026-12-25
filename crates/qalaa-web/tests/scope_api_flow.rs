#![allow(clippy::expect_used, clippy::unwrap_used)]
//! `/api/v1` with a token of a user limited to one app, against a real Postgres: the list
//! shows that app only, and reading, deploying and rolling back the other app is a 404.
//! Set QALAA_TEST_DATABASE_URL and run `cargo test -p qalaa-web -- --ignored`.

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use http_body_util::BodyExt;
use qalaa_core::api_token;
use qalaa_core::apps::{self, CreateOutcome, NewApp};
use qalaa_core::auth::crypto::SecretBox;
use qalaa_core::auth::scope::AppScope;
use qalaa_core::role::Role;
use qalaa_core::store::{self, ServerRecord};
use qalaa_core::{db, secret::Secret};
use qalaa_web::web::{AppState, Config, app};
use serde_json::Value;
use tower::ServiceExt;
use uuid::Uuid;

const DIGEST: &str = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

async fn new_app(st: &AppState, server: Uuid, tag: &str) -> Uuid {
    let id = Uuid::new_v4();
    let sealed = apps::seal_env(&st.vault, id, &[]).unwrap();
    let out = apps::create_app(
        &st.pool,
        &NewApp {
            id,
            name: &format!("app-{tag}"),
            server_id: server,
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
    id
}

async fn call(st: &AppState, token: &str, req: Request<Body>) -> (StatusCode, Value) {
    let (mut parts, body) = req.into_parts();
    parts.headers.insert(
        header::AUTHORIZATION,
        format!("Bearer {token}").parse().unwrap(),
    );
    let resp = app(st.clone())
        .oneshot(Request::from_parts(parts, body))
        .await
        .unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn a_limited_token_sees_and_acts_on_its_app_only() {
    let url =
        std::env::var("QALAA_TEST_DATABASE_URL").expect("QALAA_TEST_DATABASE_URL must be set");
    let pool = db::connect(&Secret::new(url)).await.expect("connect");
    db::migrate(&pool).await.expect("migrate");
    let key: Vec<u8> = [Uuid::new_v4(), Uuid::new_v4()]
        .iter()
        .flat_map(|u| u.as_bytes().to_vec())
        .collect();
    let st = AppState::new(
        pool.clone(),
        SecretBox::from_key_bytes(&key).unwrap(),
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
    let mine = new_app(&st, server_id, &format!("{}a", &tag[..10])).await;
    let other = new_app(&st, server_id, &format!("{}b", &tag[..10])).await;

    let user: Uuid = sqlx::query_scalar(
        "INSERT INTO users (username, password_hash, role) VALUES ($1, '!', 'admin') RETURNING id",
    )
    .bind(format!("u-{tag}"))
    .fetch_one(&pool)
    .await
    .unwrap();
    let g = api_token::generate().unwrap();
    api_token::create(&pool, user, "ci", Role::Admin, &g, None)
        .await
        .unwrap()
        .unwrap();

    // No limit yet: both apps are there.
    let (s, j) = call(
        &st,
        &g.secret,
        Request::get("/api/v1/apps").body(Body::empty()).unwrap(),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let ids = |j: &Value| -> Vec<String> {
        j["apps"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| a["id"].as_str().unwrap().to_owned())
            .collect()
    };
    assert!(ids(&j).contains(&other.to_string()));

    assert!(
        store::set_app_scope(&pool, user, &AppScope::Only(vec![mine]))
            .await
            .unwrap()
    );

    let (s, j) = call(
        &st,
        &g.secret,
        Request::get("/api/v1/apps").body(Body::empty()).unwrap(),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(ids(&j), vec![mine.to_string()]);

    let json_post = |path: String, body: &str| {
        Request::post(path)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_owned()))
            .unwrap()
    };
    let dep = Uuid::new_v4();
    for req in [
        Request::get(format!("/api/v1/apps/{other}"))
            .body(Body::empty())
            .unwrap(),
        Request::get(format!("/api/v1/apps/{other}/deployments/{dep}"))
            .body(Body::empty())
            .unwrap(),
        json_post(
            format!("/api/v1/apps/{other}/deploy"),
            &format!(r#"{{"digest":"{DIGEST}"}}"#),
        ),
        json_post(
            format!("/api/v1/apps/{other}/rollback"),
            &format!(r#"{{"deployment":"{dep}"}}"#),
        ),
    ] {
        let path = req.uri().path().to_owned();
        let (s, j) = call(&st, &g.secret, req).await;
        assert_eq!(s, StatusCode::NOT_FOUND, "{path}");
        assert_eq!(j["error"]["code"], "not_found", "{path}");
    }
    let refused: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE action = 'token.denied' AND resource = $1 \
         AND detail->>'reason' = 'app_limit'",
    )
    .bind(format!("app:{other}"))
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(refused, 4);
    let (s, _) = call(
        &st,
        &g.secret,
        Request::get(format!("/api/v1/apps/{mine}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(s, StatusCode::OK);

    // A database or a stack is refused by deploy and by rollback, before anything starts.
    for (insert, code) in [
        (
            "INSERT INTO managed_databases (app_id, engine, container) VALUES ($1, 'postgres', $1::text)",
            "managed_database",
        ),
        (
            "INSERT INTO app_stacks (app_id, compose) VALUES ($1, 'services: {}')",
            "stack_app",
        ),
    ] {
        sqlx::query(insert).bind(mine).execute(&pool).await.unwrap();
        for req in [
            json_post(
                format!("/api/v1/apps/{mine}/deploy"),
                &format!(r#"{{"digest":"{DIGEST}"}}"#),
            ),
            json_post(
                format!("/api/v1/apps/{mine}/rollback"),
                &format!(r#"{{"deployment":"{dep}"}}"#),
            ),
        ] {
            let mut req = req;
            req.headers_mut()
                .insert("idempotency-key", "guard-key-01".parse().unwrap());
            let (s, j) = call(&st, &g.secret, req).await;
            assert_eq!(
                (s, j["error"]["code"].as_str()),
                (StatusCode::CONFLICT, Some(code))
            );
        }
        sqlx::query("DELETE FROM managed_databases WHERE app_id = $1")
            .bind(mine)
            .execute(&pool)
            .await
            .unwrap();
    }
    sqlx::query("DELETE FROM app_stacks WHERE app_id = $1")
        .bind(mine)
        .execute(&pool)
        .await
        .unwrap();

    // The name filter: a match, no match, an odd name, and an app outside the limit
    // answers exactly like an unknown name.
    let by_name = |name: &str| {
        Request::get(format!("/api/v1/apps?name={name}"))
            .body(Body::empty())
            .unwrap()
    };
    let (s, j) = call(&st, &g.secret, by_name(&format!("app-{}a", &tag[..10]))).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(ids(&j), vec![mine.to_string()]);
    for name in [
        format!("app-{}b", &tag[..10]),
        "no-such-app".to_owned(),
        "a%20b%3Bc%27%22%2F..".to_owned(),
        String::new(),
    ] {
        let (s, j) = call(&st, &g.secret, by_name(&name)).await;
        assert_eq!(s, StatusCode::OK, "{name}");
        assert!(ids(&j).is_empty(), "{name}");
    }

    // Why a deployment failed: redacted, for Admin and Owner tokens, audited, app limit applied.
    let failed: Uuid = sqlx::query_scalar(
        "INSERT INTO deployments (id, app_id, digest, idempotency_key, status, error_code, error, logs)
         VALUES (gen_random_uuid(), $1, $2, $3, 'failed', 'pull_failed', 'denied password=hunter2', 'one\ntwo')
         RETURNING id",
    )
    .bind(mine)
    .bind(DIGEST)
    .bind(format!("log-{tag}"))
    .fetch_one(&pool)
    .await
    .unwrap();
    let log_of = |app: Uuid| {
        Request::get(format!("/api/v1/apps/{app}/deployments/{failed}/log"))
            .body(Body::empty())
            .unwrap()
    };
    let (s, j) = call(&st, &g.secret, log_of(mine)).await;
    assert_eq!(s, StatusCode::OK, "{j}");
    assert!(!j.to_string().contains("hunter2"), "{j}");
    assert_eq!(j["lines"], serde_json::json!(["one", "two"]));
    assert_eq!(
        call(&st, &g.secret, log_of(other)).await.0,
        StatusCode::NOT_FOUND
    );
    let audited: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE action = 'logs.download' AND resource = $1",
    )
    .bind(format!("app:{mine}"))
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(audited, 1);
    let v = api_token::generate().unwrap();
    api_token::create(&pool, user, "read", Role::Viewer, &v, None)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        call(&st, &v.secret, log_of(mine)).await.0,
        StatusCode::FORBIDDEN
    );

    // Logs: the other app is a 404, a bad tail is invalid_request, and an app with no
    // running container says so.
    let (s, j) = call(
        &st,
        &g.secret,
        Request::get(format!("/api/v1/apps/{other}/logs"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(
        (s, j["error"]["code"].as_str()),
        (StatusCode::NOT_FOUND, Some("not_found"))
    );
    let (s, j) = call(
        &st,
        &g.secret,
        Request::get(format!("/api/v1/apps/{mine}/logs?tail=99999"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(
        (s, j["error"]["code"].as_str()),
        (StatusCode::BAD_REQUEST, Some("invalid_request"))
    );
    let (s, j) = call(
        &st,
        &g.secret,
        Request::get(format!("/api/v1/apps/{mine}/logs?tail=5"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(
        (s, j["error"]["code"].as_str()),
        (StatusCode::NOT_FOUND, Some("no_container"))
    );
}
