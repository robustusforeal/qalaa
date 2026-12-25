#![allow(clippy::expect_used, clippy::unwrap_used)]
//! The monitoring, alerts and terminal pages against a real Postgres. They render, the
//! forms store what they should, and the terminal pages open only after a confirmation.
//! Set QALAA_TEST_DATABASE_URL and run `cargo test -p qalaa-web -- --ignored`.

use axum::body::Body;
use axum::extract::Extension;
use axum::http::{Request, StatusCode, header};
use http_body_util::BodyExt;
use qalaa_core::auth::crypto::SecretBox;
use qalaa_core::auth::token::hash_token;
use qalaa_core::i18n::Locale;
use qalaa_core::monitor::store as mstore;
use qalaa_core::role::Role;
use qalaa_core::store::{self, SessionInfo, Stage};
use qalaa_core::{db, secret::Secret};
use qalaa_web::web::{AppState, Authed, Config, Ctx, Side, routes};
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

/// The webhook is one row for the whole database, so those tests take turns.
static ONE_AT_A_TIME: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

struct Fixture {
    pool: PgPool,
    user: Uuid,
    id_hash: [u8; 32],
}

fn random_key() -> [u8; 32] {
    let mut k = [0u8; 32];
    getrandom::fill(&mut k).unwrap();
    k
}

async fn setup() -> Fixture {
    let url =
        std::env::var("QALAA_TEST_DATABASE_URL").expect("QALAA_TEST_DATABASE_URL must be set");
    let pool = db::connect(&Secret::new(url)).await.expect("connect");
    db::migrate(&pool).await.expect("migrate");
    let user: Uuid = sqlx::query_scalar(
        "INSERT INTO users (username, password_hash, role) VALUES ($1, 'x', 'admin') RETURNING id",
    )
    .bind(format!("u{}", Uuid::new_v4().simple()))
    .fetch_one(&pool)
    .await
    .unwrap();
    let token = Uuid::new_v4().to_string();
    let id_hash = hash_token(&token);
    store::create_session(&pool, &id_hash, user, Stage::Full, "t")
        .await
        .unwrap();
    Fixture {
        pool,
        user,
        id_hash,
    }
}

impl Fixture {
    fn router(&self, role: Role) -> axum::Router {
        let cx = Ctx {
            locale: Locale::En,
            csrf: "t".into(),
            ip: "203.0.113.9".into(),
            side: Side {
                confirmed: true,
                ..Default::default()
            },
            session: Some(Authed {
                id_hash: self.id_hash,
                info: SessionInfo {
                    user_id: self.user,
                    username: "someone".into(),
                    role,
                    stage: Stage::Full,
                    csrf_token: "t".into(),
                    totp_enrolled: true,
                    scope: Default::default(),
                },
            }),
        };
        let st = AppState::new(
            self.pool.clone(),
            SecretBox::from_key_bytes(&random_key()).unwrap(),
            Config::default(),
        );
        routes().layer(Extension(cx)).with_state(st)
    }

    async fn get(&self, role: Role, path: &str) -> (StatusCode, String) {
        let resp = self
            .router(role)
            .oneshot(Request::get(path).body(Body::empty()).unwrap())
            .await
            .unwrap();
        let status = resp.status();
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        (status, String::from_utf8_lossy(&bytes).into_owned())
    }

    async fn post(
        &self,
        role: Role,
        path: &str,
        body: &str,
    ) -> (StatusCode, String, Option<String>) {
        let resp = self
            .router(role)
            .oneshot(
                Request::post(path)
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(body.to_owned()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = resp.status();
        let location = resp
            .headers()
            .get(header::LOCATION)
            .map(|v| v.to_str().unwrap().to_owned());
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        (
            status,
            String::from_utf8_lossy(&bytes).into_owned(),
            location,
        )
    }

    async fn cleanup(self) {
        sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(self.user)
            .execute(&self.pool)
            .await
            .unwrap();
    }
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn the_monitoring_pages_render_for_a_viewer_and_show_the_default_rules() {
    let f = setup().await;
    for path in ["/monitoring", "/monitoring/rules", "/monitoring/history"] {
        let (s, html) = f.get(Role::Viewer, path).await;
        assert_eq!(s, StatusCode::OK, "{path}");
        assert!(html.contains("<nav"), "{path}");
    }
    let (_, rules) = f.get(Role::Viewer, "/monitoring/rules").await;
    assert!(rules.contains("Disk use") && rules.contains("Days left on the TLS certificate"));
    assert!(!rules.contains("name=\"metric\""), "a viewer sees no form");
    let (_, admin) = f.get(Role::Admin, "/monitoring/rules").await;
    assert!(admin.contains("name=\"metric\"") && admin.contains("name=\"csrf\""));
    f.cleanup().await;
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn an_admin_adds_toggles_and_deletes_a_rule_and_a_bad_form_is_refused() {
    let f = setup().await;
    let form = "metric=mem_pct&op=gt&threshold=77.5&for_minutes=7&severity=critical&cooldown_minutes=45&scope=all";
    let (s, _, loc) = f.post(Role::Admin, "/monitoring/rules", form).await;
    assert_eq!(
        (s, loc.as_deref()),
        (StatusCode::SEE_OTHER, Some("/monitoring/rules"))
    );
    let rules = mstore::list_rules(&f.pool).await.unwrap();
    let mine = rules
        .iter()
        .find(|r| r.metric == "mem_pct" && (r.threshold - 77.5).abs() < 1e-9)
        .expect("the rule was stored");
    assert_eq!((mine.for_secs, mine.cooldown_secs), (420, 2700));

    let (s, _, _) = f
        .post(
            Role::Admin,
            &format!("/monitoring/rules/{}/toggle", mine.id),
            "on=0",
        )
        .await;
    assert_eq!(s, StatusCode::SEE_OTHER);
    assert!(
        !mstore::list_rules(&f.pool)
            .await
            .unwrap()
            .iter()
            .find(|r| r.id == mine.id)
            .unwrap()
            .enabled
    );

    let (s, html, _) = f
        .post(Role::Admin, "/monitoring/rules", "metric=nope&op=gt&threshold=1&for_minutes=1&severity=warning&cooldown_minutes=1&scope=all")
        .await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(html.contains("Choose a metric from the list"));
    let (s, html, _) = f
        .post(
            Role::Admin,
            "/monitoring/rules",
            &format!("metric=cpu_pct&op=gt&threshold=1&for_minutes=1&severity=warning&cooldown_minutes=1&scope=server:{}", Uuid::new_v4()),
        )
        .await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(html.contains("The server or app is not valid"));

    let (s, _, _) = f
        .post(
            Role::Admin,
            &format!("/monitoring/rules/{}/delete", mine.id),
            "",
        )
        .await;
    assert_eq!(s, StatusCode::SEE_OTHER);
    assert!(
        !mstore::list_rules(&f.pool)
            .await
            .unwrap()
            .iter()
            .any(|r| r.id == mine.id)
    );
    let (s, _, _) = f
        .post(
            Role::Admin,
            &format!("/monitoring/rules/{}/delete", mine.id),
            "",
        )
        .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    f.cleanup().await;
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn the_owner_sets_the_webhook_sees_the_secret_once_and_bad_addresses_are_refused() {
    let _one = ONE_AT_A_TIME.lock().await;
    let f = setup().await;
    mstore::delete_webhook(&f.pool).await.unwrap();

    for (bad, why) in [
        ("http://8.8.8.8/hook", "Only https addresses are allowed"),
        ("https://127.0.0.1/hook", "private or reserved network"),
        (
            "https://169.254.169.254/latest",
            "private or reserved network",
        ),
        ("https://[::1]/hook", "private or reserved network"),
        ("https://localhost/hook", "This host name is not allowed"),
    ] {
        let (s, html, _) = f
            .post(
                Role::Owner,
                "/alerts/webhook",
                &format!("url={bad}&enabled=1"),
            )
            .await;
        assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{bad}");
        assert!(html.contains(why), "{bad}: {why}");
        assert!(
            mstore::webhook_view(&f.pool).await.unwrap().is_none(),
            "{bad} was stored"
        );
    }

    // A public address literal needs no lookup, so this runs without a network.
    let (s, html, _) = f
        .post(
            Role::Owner,
            "/alerts/webhook",
            "url=https://8.8.8.8/services/token123&enabled=1",
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    let secret: String = html
        .split("<code dir=\"ltr\">")
        .nth(1)
        .and_then(|r| r.split("</code>").next())
        .unwrap()
        .to_owned();
    assert_eq!(secret.len(), 64);
    assert!(secret.chars().all(|c| c.is_ascii_hexdigit()));

    // The page that follows shows the host but neither the path nor the secret.
    let (s, html) = f.get(Role::Owner, "/alerts").await;
    assert_eq!(s, StatusCode::OK);
    assert!(html.contains("https://8.8.8.8:443/..."));
    assert!(!html.contains("token123") && !html.contains(&secret));

    // Saving again keeps the secret and shows no new one.
    let (s, _, loc) = f
        .post(
            Role::Owner,
            "/alerts/webhook",
            "url=https://1.1.1.1/other&enabled=1",
        )
        .await;
    assert_eq!(
        (s, loc.as_deref()),
        (StatusCode::SEE_OTHER, Some("/alerts"))
    );
    let vault_free_view = mstore::webhook_view(&f.pool).await.unwrap().unwrap();
    assert_eq!(vault_free_view.url, "https://1.1.1.1/other");

    // Rotating shows a new one.
    let (s, html, _) = f
        .post(
            Role::Owner,
            "/alerts/webhook",
            "url=https://1.1.1.1/other&enabled=1&rotate=1",
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    assert!(html.contains("Signing secret"));

    let (s, _, _) = f.post(Role::Owner, "/alerts/webhook/delete", "").await;
    assert_eq!(s, StatusCode::SEE_OTHER);
    assert!(mstore::webhook_view(&f.pool).await.unwrap().is_none());
    // With no webhook the test button says so, and nothing is sent.
    let (s, _, loc) = f.post(Role::Owner, "/alerts/webhook/test", "").await;
    assert_eq!(
        (s, loc.as_deref()),
        (StatusCode::SEE_OTHER, Some("/alerts?hook=off"))
    );
    f.cleanup().await;
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn chat_channels_are_saved_sealed_never_shown_back_and_off_service_addresses_are_refused() {
    let _one = ONE_AT_A_TIME.lock().await;
    let f = setup().await;
    for k in ["slack", "discord", "telegram"] {
        qalaa_core::monitor::channels::delete(
            &f.pool,
            qalaa_core::monitor::channels::Kind::parse(k).unwrap(),
        )
        .await
        .unwrap();
    }
    for (path, bad) in [
        ("slack", "secret=https://127.0.0.1/services/T/B/X&enabled=1"),
        (
            "slack",
            "secret=https://evil.example/services/T/B/X&enabled=1",
        ),
        (
            "discord",
            "secret=http://discord.com/api/webhooks/1/a&enabled=1",
        ),
        ("telegram", "secret=nope&chat_id=1&enabled=1"),
        ("slack", "secret=&enabled=1"),
    ] {
        let (s, _, _) = f
            .post(Role::Owner, &format!("/alerts/channels/{path}"), bad)
            .await;
        assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{bad}");
    }
    assert!(
        qalaa_core::monitor::channels::list_views(&f.pool)
            .await
            .unwrap()
            .is_empty()
    );
    // An unknown kind is not a channel.
    let (s, _, _) = f
        .post(Role::Owner, "/alerts/channels/sms", "secret=x")
        .await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    // Telegram needs no lookup (its host is fixed), so this runs without a network.
    let token = "123456789:AAH-abcdefghijklmnopqrstuvwxyz012345";
    let (s, _, loc) = f
        .post(
            Role::Owner,
            "/alerts/channels/telegram",
            &format!("secret={token}&chat_id=-100123&enabled=1"),
        )
        .await;
    assert_eq!(
        (s, loc.as_deref()),
        (StatusCode::SEE_OTHER, Some("/alerts"))
    );
    let (s, html) = f.get(Role::Owner, "/alerts").await;
    assert_eq!(s, StatusCode::OK);
    assert!(html.contains("-100123") && !html.contains(token) && !html.contains("AAH-"));
    // Saving again without a token keeps the stored one.
    let (s, _, _) = f
        .post(Role::Owner, "/alerts/channels/telegram", "chat_id=-100999")
        .await;
    assert_eq!(s, StatusCode::SEE_OTHER);
    let views = qalaa_core::monitor::channels::list_views(&f.pool)
        .await
        .unwrap();
    assert_eq!(
        (views[0].chat_id.as_str(), views[0].enabled),
        ("-100999", false)
    );
    let sealed: Vec<u8> = sqlx::query_scalar("SELECT secret_enc FROM alert_channels")
        .fetch_one(&f.pool)
        .await
        .unwrap();
    assert!(!sealed.windows(token.len()).any(|w| w == token.as_bytes()));
    // A Viewer cannot change channels.
    let (s, _, _) = f
        .post(Role::Viewer, "/alerts/channels/telegram/delete", "")
        .await;
    assert_ne!(s, StatusCode::SEE_OTHER);
    assert_eq!(
        qalaa_core::monitor::channels::list_views(&f.pool)
            .await
            .unwrap()
            .len(),
        1
    );
    // A channel that is off says so on test and sends nothing.
    let (s, _, loc) = f
        .post(Role::Owner, "/alerts/channels/telegram/test", "")
        .await;
    assert_eq!(
        (s, loc.as_deref()),
        (StatusCode::SEE_OTHER, Some("/alerts?chan=off"))
    );
    let (s, _, _) = f
        .post(Role::Owner, "/alerts/channels/telegram/delete", "")
        .await;
    assert_eq!(s, StatusCode::SEE_OTHER);
    assert!(
        qalaa_core::monitor::channels::list_views(&f.pool)
            .await
            .unwrap()
            .is_empty()
    );
    f.cleanup().await;
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn the_terminal_pages_wait_for_a_confirmation_and_then_open() {
    let f = setup().await;
    // Not confirmed yet: the page is the confirmation form, never the terminal.
    let (s, html) = f.get(Role::Owner, "/terminal").await;
    assert_eq!(s, StatusCode::OK);
    assert!(html.contains("action=\"/terminal/reauth\"") && !html.contains("id=\"term\""));
    let (s, html) = f.get(Role::Owner, "/terminal-sessions").await;
    assert_eq!(s, StatusCode::OK);
    assert!(html.contains("action=\"/terminal/reauth\""));
    // The form returns to the page that asked for it, and only inside the terminal area.
    let (_, html) = f
        .get(Role::Owner, &format!("/terminal/{}", Uuid::new_v4()))
        .await;
    assert!(html.contains("name=\"next\" value=\"/terminal/"));

    // Confirmed: the list opens.
    assert!(store::mark_reauth(&f.pool, &f.id_hash).await.unwrap());
    let (s, html) = f.get(Role::Owner, "/terminal").await;
    assert_eq!(s, StatusCode::OK);
    assert!(
        html.contains("This session is recorded") && !html.contains("action=\"/terminal/reauth\"")
    );
    let (s, html) = f.get(Role::Owner, "/terminal-sessions").await;
    assert_eq!(s, StatusCode::OK);
    assert!(
        html.contains("Recorded sessions")
            || html.contains("No sessions yet")
            || html.contains("<table>")
    );
    // A name outside the allow-list or an unknown server is a 404, never a shell.
    let (s, _) = f
        .get(Role::Owner, &format!("/terminal/{}/a;id", Uuid::new_v4()))
        .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, _) = f
        .get(Role::Owner, &format!("/terminal/{}/web-1", Uuid::new_v4()))
        .await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    // The page says how to leave the terminal by keyboard, and ties the text to it.
    let tag = Uuid::new_v4().simple().to_string();
    let server: Uuid = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "INSERT INTO servers (name, host, ssh_user, host_key_fingerprint, ssh_key_path) \
         VALUES ('term-{tag}', '203.0.113.9', 'deploy', 'SHA256:x', '/k') RETURNING id"
    )))
    .fetch_one(&f.pool)
    .await
    .unwrap();
    let (s, html) = f
        .get(Role::Owner, &format!("/terminal/{server}/web-1"))
        .await;
    assert_eq!(s, StatusCode::OK);
    assert!(html.contains("aria-describedby=\"term-help\"") && html.contains("id=\"term-help\""));
    // Touch devices type into a line under the terminal; it has no name, so it never reaches a URL.
    assert!(html.contains("id=\"term-input\"") && !html.contains("name=\"term-input\""));
    assert!(html.contains("<noscript><p>This page needs JavaScript."));
    assert!(html.contains("Press Ctrl+M to leave the terminal"));
    sqlx::query("DELETE FROM servers WHERE id = $1")
        .bind(server)
        .execute(&f.pool)
        .await
        .unwrap();

    // Five minutes later (made so by moving the stored time back) it asks again.
    sqlx::query(
        "UPDATE sessions SET reauth_at = now() - interval '301 seconds' WHERE id_hash = $1",
    )
    .bind(f.id_hash.as_slice())
    .execute(&f.pool)
    .await
    .unwrap();
    let (_, html) = f.get(Role::Owner, "/terminal").await;
    assert!(html.contains("action=\"/terminal/reauth\""));
    f.cleanup().await;
}

impl Fixture {
    /// The Owner's router with the mailer on, pointing at a port nobody listens on.
    fn mail_router(&self) -> axum::Router {
        let cx = Ctx {
            locale: Locale::En,
            csrf: "t".into(),
            ip: "203.0.113.9".into(),
            side: Side {
                confirmed: true,
                ..Default::default()
            },
            session: Some(Authed {
                id_hash: self.id_hash,
                info: SessionInfo {
                    user_id: self.user,
                    username: "someone".into(),
                    role: Role::Owner,
                    stage: Stage::Full,
                    csrf_token: "t".into(),
                    totp_enrolled: true,
                    scope: Default::default(),
                },
            }),
        };
        let alerts = qalaa_web::web::Alerts::configure(
            Some("smtp://127.0.0.1:1"),
            Some("ops@example.com"),
            None,
            None,
        )
        .unwrap();
        let st = AppState::new(
            self.pool.clone(),
            SecretBox::from_key_bytes(&random_key()).unwrap(),
            Config::default(),
        )
        .with_alerts(alerts);
        routes().layer(Extension(cx)).with_state(st)
    }
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn the_invite_email_field_shows_only_with_smtp_and_a_failed_send_keeps_the_invite() {
    let f = setup().await;
    // No SMTP settings: no email field.
    let (_, html) = f.get(Role::Owner, "/users").await;
    assert!(!html.contains("id=\"invite-email\""));

    let get = |r: axum::Router, req: Request<Body>| async move {
        let resp = r.oneshot(req).await.unwrap();
        let status = resp.status();
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        (status, String::from_utf8_lossy(&bytes).into_owned())
    };
    let (_, html) = get(
        f.mail_router(),
        Request::get("/users").body(Body::empty()).unwrap(),
    )
    .await;
    assert!(html.contains("id=\"invite-email\""));

    let post = |body: &'static str| {
        Request::post("/users/invite")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(header::HOST, "panel.example")
            .body(Body::from(body))
            .unwrap()
    };
    // A header-injection attempt is refused and no invite is made.
    let (s, _) = get(
        f.mail_router(),
        post("role=viewer&email=a%40b.com%0D%0ABcc%3A%20x%40y.com"),
    )
    .await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
    // A send that fails still shows the link and a reference, and audits the failure.
    let (s, html) = get(f.mail_router(), post("role=viewer&email=new%40example.com")).await;
    assert_eq!(s, StatusCode::OK);
    assert!(html.contains("/invite/") && html.contains("Reference:"));
    let n: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE action = 'invite.mail_failed' AND actor_id = $1
           AND detail::text NOT LIKE '%/invite/%'",
    )
    .bind(f.user.to_string())
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert_eq!(n, 1);
    f.cleanup().await;
}

async fn has_recording(pool: &PgPool, id: Uuid) -> bool {
    qalaa_core::terminal::get(pool, id)
        .await
        .unwrap()
        .unwrap()
        .has_recording
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn deleting_a_recording_needs_a_confirmation_and_keeps_the_session_row() {
    // The long-list test below empties terminal_sessions.
    let _one = ONE_AT_A_TIME.lock().await;
    let f = setup().await;
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO terminal_sessions (id, user_id, username, server_name, container, ip,
                                        ended_at, end_reason, recording_enc)
         VALUES ($1, $2, 'zed', 'srv', 'c1', 'x', now(), 'client_closed', $3)",
    )
    .bind(id)
    .bind(f.user)
    .bind(vec![1u8, 2, 3])
    .execute(&f.pool)
    .await
    .unwrap();
    let path = format!("/terminal-sessions/{id}/delete");

    // Not the Owner: refused. Not confirmed: the confirmation form, nothing deleted.
    let (s, _, _) = f.post(Role::Admin, &path, "csrf=t").await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, html, _) = f.post(Role::Owner, &path, "csrf=t").await;
    assert_eq!(s, StatusCode::OK);
    assert!(html.contains("action=\"/terminal/reauth\""));
    assert!(has_recording(&f.pool, id).await);

    assert!(store::mark_reauth(&f.pool, &f.id_hash).await.unwrap());
    let (s, _, loc) = f.post(Role::Owner, &path, "csrf=t").await;
    assert_eq!(
        (s, loc.as_deref()),
        (StatusCode::SEE_OTHER, Some("/terminal-sessions"))
    );
    assert!(!has_recording(&f.pool, id).await);
    let row = qalaa_core::terminal::get(&f.pool, id)
        .await
        .unwrap()
        .unwrap();
    assert!(row.recording_deleted && row.username == "zed");
    let (_, html) = f.get(Role::Owner, "/terminal-sessions").await;
    assert!(html.contains("recording deleted"));

    let n: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE action = 'terminal.recording_delete'
           AND outcome = 'success' AND resource = $1",
    )
    .bind(format!("terminal-session:{id}"))
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert_eq!(n, 1, "the delete is audited");
    // A second delete finds nothing.
    let (s, _, _) = f.post(Role::Owner, &path, "csrf=t").await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    sqlx::query("DELETE FROM terminal_sessions WHERE id = $1")
        .bind(id)
        .execute(&f.pool)
        .await
        .unwrap();
    f.cleanup().await;
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn a_wrong_password_does_not_confirm_and_a_return_address_outside_the_area_is_ignored() {
    let f = setup().await;
    // The fixture user has a placeholder hash, so no password can match.
    let (s, html, loc) = f
        .post(
            Role::Owner,
            "/terminal/reauth",
            "password=whatever&next=https://evil.example/",
        )
        .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert!(loc.is_none() && !html.contains("evil.example"));
    assert_eq!(
        store::reauth_age_secs(&f.pool, &f.id_hash).await.unwrap(),
        None
    );
    let n: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE action = 'terminal.reauth' AND outcome = 'failure' AND actor_id = $1",
    )
    .bind(f.user.to_string())
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert_eq!(n, 1, "the failed attempt is audited");
    f.cleanup().await;
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn a_long_list_of_terminal_sessions_links_to_older_ones() {
    let _one = ONE_AT_A_TIME.lock().await;
    let f = setup().await;
    assert!(store::mark_reauth(&f.pool, &f.id_hash).await.unwrap());
    // 201 sessions, the oldest of which only the second page shows.
    sqlx::query("DELETE FROM terminal_sessions")
        .execute(&f.pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO terminal_sessions (id, user_id, username, server_name, container, ip, started_at)
         SELECT gen_random_uuid(), NULL, 'u', 's', 'box-' || n, '203.0.113.9',
                now() - make_interval(mins => n)
           FROM generate_series(1, 201) n",
    )
    .execute(&f.pool)
    .await
    .unwrap();
    let (s, html) = f.get(Role::Owner, "/terminal-sessions").await;
    assert_eq!(s, StatusCode::OK, "{html}");
    assert!(html.contains("box-200<") && !html.contains("box-201<"));
    let at = html.find("/terminal-sessions?before=").expect("older link");
    let older: String = html[at..].chars().take_while(|c| *c != '"').collect();
    let (s, html) = f.get(Role::Owner, &older).await;
    assert_eq!(s, StatusCode::OK);
    assert!(html.contains("box-201<") && !html.contains("box-200<"));
    assert!(!html.contains("?before="));
    f.cleanup().await;
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn only_managers_mute_and_a_mute_covers_the_server_and_ends() {
    use qalaa_core::monitor::mutes;
    let f = setup().await;
    let server: Uuid = sqlx::query_scalar(
        "INSERT INTO servers (name, host, port, ssh_user, ssh_key_path, host_key_fingerprint)
         VALUES ($1, '203.0.113.7', 22, 'deploy', '/k', 'SHA256:test') RETURNING id",
    )
    .bind(format!("srv-{}", Uuid::new_v4().simple()))
    .fetch_one(&f.pool)
    .await
    .unwrap();
    let form = format!("target=server:{server}&minutes=60");
    let (s, _, _) = f.post(Role::Viewer, "/monitoring/mutes", &form).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _, _) = f
        .post(
            Role::Admin,
            "/monitoring/mutes",
            &format!("target=server:{server}&minutes=100000"),
        )
        .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, _, _) = f.post(Role::Admin, "/monitoring/mutes", &form).await;
    assert_eq!(s, StatusCode::SEE_OTHER);

    let disk = format!("server:{server}/disk:/");
    assert!(mutes::covers(&f.pool, &disk, "disk_pct").await.unwrap());
    assert!(!mutes::covers(&f.pool, &disk, "job_ok").await.unwrap());
    let other = format!("server:{}", Uuid::new_v4());
    assert!(!mutes::covers(&f.pool, &other, "server_up").await.unwrap());

    let mine = mutes::list(&f.pool)
        .await
        .unwrap()
        .into_iter()
        .find(|m| m.server_id == Some(server))
        .unwrap();
    let (s, html) = f.get(Role::Admin, "/monitoring").await;
    assert_eq!(s, StatusCode::OK);
    assert!(html.contains(&format!("/monitoring/mutes/{}/delete", mine.id)));
    let (s, _, _) = f
        .post(
            Role::Admin,
            &format!("/monitoring/mutes/{}/delete", mine.id),
            "",
        )
        .await;
    assert_eq!(s, StatusCode::SEE_OTHER);
    assert!(!mutes::covers(&f.pool, &disk, "disk_pct").await.unwrap());
    f.cleanup().await;
}
