#![allow(clippy::expect_used, clippy::unwrap_used)]
//! End to end through the real router against a real Postgres. Set
//! QALAA_TEST_DATABASE_URL and run `cargo test -p qalaa-web -- --ignored`. CI does this
//! with a service container. The tests share one database, so they run one at a time.

use std::collections::HashMap;

use axum::Router;
use axum::body::Body;
use axum::http::{HeaderMap, Method, Request, StatusCode, header};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use http_body_util::BodyExt;
use qalaa_core::auth::crypto::SecretBox;
use qalaa_core::auth::password;
use qalaa_core::auth::token::hash_token;
use qalaa_core::auth::totp;
use qalaa_core::i18n::{Locale, t};
use qalaa_core::oidc::{SettingsInput, store as oidc_store};
use qalaa_core::role::Role;
use qalaa_core::store;
use qalaa_web::web::{AppState, Config, app};
use ring::rand::SystemRandom;
use ring::signature::{self, EcdsaKeyPair, KeyPair};
use serde_json::json;
use tower::ServiceExt;
use uuid::Uuid;

/// Random per run, so no password literal flows into a hash call.
fn pw() -> &'static str {
    static PW: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    PW.get_or_init(|| qalaa_core::auth::token::new_token().unwrap())
}

static LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

struct Env {
    pool: sqlx::PgPool,
    state: AppState,
    _guard: tokio::sync::MutexGuard<'static, ()>,
}

async fn env() -> Env {
    let guard = LOCK.lock().await;
    let pool = qalaa_core::db::test_pool().await;
    sqlx::query("TRUNCATE users, setup_state, oidc_settings CASCADE")
        .execute(&pool)
        .await
        .expect("wipe");
    let vault = SecretBox::from_key_bytes(&qalaa_core::auth::token::random_bytes::<32>().unwrap())
        .expect("key");
    let state = AppState::new(pool.clone(), vault, Config::default());
    Env {
        pool,
        state,
        _guard: guard,
    }
}

struct Resp {
    status: StatusCode,
    headers: HeaderMap,
    body: String,
}

impl Resp {
    fn location(&self) -> &str {
        self.headers
            .get(header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
    }

    fn set_cookies(&self) -> Vec<String> {
        self.headers
            .get_all(header::SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .map(str::to_owned)
            .collect()
    }
}

/// A tiny browser: keeps cookies and the CSRF token from the last page.
struct Client {
    router: Router,
    jar: HashMap<String, String>,
    csrf: String,
    /// Sent as `X-Forwarded-For`; counts only with `trust_proxy`.
    from: Option<&'static str>,
}

impl Client {
    fn new(state: &AppState) -> Self {
        Self {
            router: app(state.clone()),
            jar: HashMap::new(),
            csrf: String::new(),
            from: None,
        }
    }

    async fn send(&mut self, method: Method, path: &str, form: &[(&str, &str)]) -> Resp {
        let cookie = self
            .jar
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join("; ");
        let mut b = Request::builder()
            .method(method.clone())
            .uri(path)
            .header(header::HOST, "panel.test");
        if let Some(ip) = self.from {
            b = b.header("x-forwarded-for", ip);
        }
        if !cookie.is_empty() {
            b = b.header(header::COOKIE, cookie);
        }
        if method == Method::GET {
            b = b.header(header::ACCEPT, "text/html");
        }
        let req = if method == Method::POST {
            let mut pairs: Vec<(&str, &str)> = form.to_vec();
            if !form.iter().any(|(k, _)| *k == "csrf") {
                pairs.push(("csrf", self.csrf.as_str()));
            }
            let body = serde_urlencoded::to_string(&pairs).unwrap();
            b.header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(body))
                .unwrap()
        } else {
            b.body(Body::empty()).unwrap()
        };
        let resp = self.router.clone().oneshot(req).await.unwrap();
        let (parts, body) = resp.into_parts();
        let body = String::from_utf8_lossy(&body.collect().await.unwrap().to_bytes()).into_owned();
        let r = Resp {
            status: parts.status,
            headers: parts.headers,
            body,
        };
        for c in r.set_cookies() {
            let (kv, rest) = c.split_once(';').unwrap_or((c.as_str(), ""));
            let (k, v) = kv.split_once('=').unwrap();
            if v.is_empty() || rest.contains("Max-Age=0") {
                self.jar.remove(k);
            } else {
                self.jar.insert(k.to_owned(), v.to_owned());
            }
        }
        if let Some(i) = r.body.find("name=\"csrf\" value=\"") {
            let rest = &r.body[i + 19..];
            self.csrf = rest[..rest.find('"').unwrap()].to_owned();
        }
        r
    }

    async fn get(&mut self, path: &str) -> Resp {
        self.send(Method::GET, path, &[]).await
    }

    async fn post(&mut self, path: &str, form: &[(&str, &str)]) -> Resp {
        self.send(Method::POST, path, form).await
    }

    async fn login(&mut self, user: &str, pw: &str) -> Resp {
        self.get("/login").await;
        self.post("/login", &[("username", user), ("password", pw)])
            .await
    }
}

/// Inserts a user with TOTP already enrolled. Returns the id and the plain TOTP secret.
async fn make_user(e: &Env, name: &str, role: Role) -> (Uuid, Vec<u8>) {
    let id: Uuid = sqlx::query_scalar(
        "INSERT INTO users (username, password_hash, role) VALUES ($1, $2, $3) RETURNING id",
    )
    .bind(name)
    .bind(password::hash(pw()).unwrap())
    .bind(role.as_str())
    .fetch_one(&e.pool)
    .await
    .unwrap();
    let secret = totp::new_secret().unwrap();
    let sealed = e.state.vault.seal(&secret, id.as_bytes()).unwrap();
    assert!(store::put_pending_totp(&e.pool, id, &sealed).await.unwrap());
    assert!(store::confirm_totp(&e.pool, id, 1, &[]).await.unwrap());
    (id, secret)
}

async fn full_login(e: &Env, name: &str, secret: &[u8]) -> Client {
    let mut c = Client::new(&e.state);
    assert_eq!(c.login(name, pw()).await.location(), "/2fa/verify");
    c.get("/2fa/verify").await;
    let code = totp::code_now(secret).unwrap();
    assert_eq!(
        c.post("/2fa/verify", &[("code", &code)]).await.location(),
        "/"
    );
    c
}

async fn add_api_token(e: &Env, user: Uuid) {
    sqlx::query(
        "INSERT INTO api_tokens (user_id, name, role, token_hash, hint) \
         VALUES ($1, 't', 'viewer', $2, 'hint')",
    )
    .bind(user)
    .bind(hash_token(&user.to_string()).to_vec())
    .execute(&e.pool)
    .await
    .unwrap();
}

async fn live_api_tokens(e: &Env, user: Uuid) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM api_tokens WHERE user_id = $1 AND revoked_at IS NULL")
        .bind(user)
        .fetch_one(&e.pool)
        .await
        .unwrap()
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn setup_creates_the_owner_once_then_is_404() {
    let e = env().await;
    store::put_setup_token(&e.pool, &hash_token("the-setup-token"))
        .await
        .unwrap();
    let mut c = Client::new(&e.state);
    assert_eq!(c.get("/setup").await.status, StatusCode::OK);

    let bad = c
        .post(
            "/setup",
            &[
                ("token", "nope"),
                ("username", "boss"),
                ("password", pw()),
                ("confirm", pw()),
            ],
        )
        .await;
    assert_eq!(bad.status, StatusCode::UNAUTHORIZED);
    assert_eq!(store::user_count(&e.pool).await.unwrap(), 0);

    let ok = c
        .post(
            "/setup",
            &[
                ("token", "the-setup-token"),
                ("username", "boss"),
                ("password", pw()),
                ("confirm", pw()),
            ],
        )
        .await;
    assert_eq!(ok.location(), "/2fa/enrol");

    // The session cookie flags.
    let session = ok
        .set_cookies()
        .into_iter()
        .find(|c| c.starts_with("__Host-qalaa_session="))
        .unwrap();
    for flag in ["HttpOnly", "Secure", "SameSite=Strict"] {
        assert!(session.contains(flag), "{flag} missing in {session}");
    }

    // Setup is now closed, for both methods, and the token is gone.
    let mut other = Client::new(&e.state);
    assert_eq!(other.get("/setup").await.status, StatusCode::NOT_FOUND);
    assert_eq!(
        other.post("/setup", &[("csrf", "x")]).await.status,
        StatusCode::FORBIDDEN
    );
    let mut again = Client::new(&e.state);
    again.get("/login").await;
    let r = again
        .post(
            "/setup",
            &[
                ("token", "the-setup-token"),
                ("username", "x1x"),
                ("password", pw()),
                ("confirm", pw()),
            ],
        )
        .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn a_session_cookie_without_the_host_prefix_is_ignored() {
    let e = env().await;
    let (_, secret) = make_user(&e, "boss", Role::Owner).await;
    let mut c = full_login(&e, "boss", &secret).await;
    assert_eq!(c.get("/").await.status, StatusCode::OK);
    // The same valid session id under the name a sibling subdomain could set.
    let id = c.jar.remove("__Host-qalaa_session").unwrap();
    c.jar.insert("qalaa_session".into(), id);
    assert_eq!(c.get("/").await.location(), "/login");
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn wrong_password_and_wrong_totp_get_the_same_message() {
    let e = env().await;
    let (_, secret) = make_user(&e, "alice", Role::Admin).await;
    let msg = t(Locale::Ar, "login.error");

    let mut c = Client::new(&e.state);
    let wrong_pw = c.login("alice", "totally-wrong-password").await;
    assert_eq!(wrong_pw.status, StatusCode::UNAUTHORIZED);
    assert!(wrong_pw.body.contains(&msg));
    let unknown = Client::new(&e.state)
        .login("ghost", "totally-wrong-password")
        .await;
    assert!(
        unknown.body.contains(&msg),
        "unknown user looks the same as a wrong password"
    );

    let mut c = Client::new(&e.state);
    assert_eq!(c.login("alice", pw()).await.location(), "/2fa/verify");
    c.get("/2fa/verify").await;
    let good = totp::code_now(&secret).unwrap();
    let bad = if good == "000000" { "000001" } else { "000000" };
    let wrong_totp = c.post("/2fa/verify", &[("code", bad)]).await;
    assert_eq!(wrong_totp.status, StatusCode::UNAUTHORIZED);
    assert!(wrong_totp.body.contains(&msg));
    assert!(!wrong_totp.body.contains("verify.error"));
    // Half-authenticated: the servers page is still out of reach.
    assert_eq!(c.get("/").await.location(), "/2fa/verify");
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn failed_logins_trigger_the_rate_limit() {
    let e = env().await;
    make_user(&e, "bob", Role::Viewer).await;
    let mut c = Client::new(&e.state);
    c.get("/login").await;
    for _ in 0..5 {
        let r = c
            .post(
                "/login",
                &[("username", "bob"), ("password", "wrong-password-here")],
            )
            .await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    }
    let blocked = c
        .post("/login", &[("username", "bob"), ("password", pw())])
        .await;
    assert_eq!(
        blocked.status,
        StatusCode::TOO_MANY_REQUESTS,
        "even the right password is refused while blocked"
    );
    let n: i64 =
        sqlx::query_scalar("SELECT count(*) FROM audit_log WHERE action = 'login.rate_limited'")
            .fetch_one(&e.pool)
            .await
            .unwrap();
    assert!(n >= 1);
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn failures_from_one_network_do_not_lock_the_account_for_another() {
    let e = env().await;
    make_user(&e, "boss", Role::Owner).await;
    let cfg = Config {
        trust_proxy: true,
        ..Config::default()
    };
    // Only the password step runs here, so any vault key will do.
    let vault =
        SecretBox::from_key_bytes(&qalaa_core::auth::token::random_bytes::<32>().unwrap()).unwrap();
    let state = AppState::new(e.pool.clone(), vault, cfg);
    let at = |ip| {
        let mut c = Client::new(&state);
        c.from = Some(ip);
        c
    };
    let mut attacker = at("203.0.113.9");
    attacker.get("/login").await;
    for _ in 0..5 {
        assert_eq!(
            attacker.login("boss", "wrong-password-1").await.status,
            StatusCode::UNAUTHORIZED
        );
    }
    assert_eq!(
        attacker.login("boss", pw()).await.status,
        StatusCode::TOO_MANY_REQUESTS
    );
    let mut owner = at("198.51.100.4");
    owner.get("/login").await;
    assert_eq!(owner.login("boss", pw()).await.location(), "/2fa/verify");
    // Guessing from many networks still hits the account ceiling.
    for i in 0..9 {
        let ip = [
            "10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4", "10.0.0.5", "10.0.0.6", "10.0.0.7",
            "10.0.0.8", "10.0.0.9",
        ][i];
        let mut c = at(ip);
        c.get("/login").await;
        for _ in 0..5 {
            c.login("boss", "wrong-password-1").await;
        }
    }
    let mut late = at("192.0.2.77");
    late.get("/login").await;
    assert_eq!(
        late.login("boss", pw()).await.status,
        StatusCode::TOO_MANY_REQUESTS
    );
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn viewer_can_read_but_gets_403_on_a_write() {
    let e = env().await;
    let (_, secret) = make_user(&e, "vera", Role::Viewer).await;
    let mut c = full_login(&e, "vera", &secret).await;
    assert_eq!(c.get("/").await.status, StatusCode::OK);
    let w = c
        .post(
            "/servers/confirm",
            &[
                ("name", "a"),
                ("host", "h"),
                ("port", "22"),
                ("user", "u"),
                ("key_path", "/k"),
                ("fingerprint", "SHA256:x"),
            ],
        )
        .await;
    assert_eq!(w.status, StatusCode::FORBIDDEN);
    assert_eq!(c.get("/users").await.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn invites_are_single_use_and_expire() {
    let e = env().await;
    let (owner, _) = make_user(&e, "owner1", Role::Owner).await;
    store::create_invite(
        &e.pool,
        owner,
        Role::Viewer,
        &hash_token("good-invite"),
        3600.0,
    )
    .await
    .unwrap();
    store::create_invite(
        &e.pool,
        owner,
        Role::Admin,
        &hash_token("old-invite"),
        -60.0,
    )
    .await
    .unwrap();

    let mut c = Client::new(&e.state);
    assert_eq!(c.get("/invite/good-invite").await.status, StatusCode::OK);
    let ok = c
        .post(
            "/invite/good-invite",
            &[
                ("username", "newbie"),
                ("password", pw()),
                ("confirm", pw()),
            ],
        )
        .await;
    assert_eq!(ok.location(), "/2fa/enrol");
    let u = store::find_user_by_name(&e.pool, "newbie")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(u.role, Role::Viewer);

    let mut again = Client::new(&e.state);
    assert_eq!(
        again.get("/invite/good-invite").await.status,
        StatusCode::NOT_FOUND,
        "reused"
    );
    let r = Client::new(&e.state).get("/invite/old-invite").await;
    assert_eq!(r.status, StatusCode::NOT_FOUND, "expired");
    again.get("/login").await;
    let r = again
        .post(
            "/invite/old-invite",
            &[("username", "late"), ("password", pw()), ("confirm", pw())],
        )
        .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    assert!(
        store::find_user_by_name(&e.pool, "late")
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn the_owner_lists_and_revokes_pending_invites() {
    let e = env().await;
    let (owner, secret) = make_user(&e, "owner1", Role::Owner).await;
    for (token, ttl) in [("live-invite", 3600.0), ("stale-invite", -60.0)] {
        store::create_invite(&e.pool, owner, Role::Admin, &hash_token(token), ttl)
            .await
            .unwrap();
    }
    let pending = store::list_pending_invites(&e.pool).await.unwrap();
    assert_eq!(pending.len(), 1, "expired invites are not listed");
    let id = pending[0].id;

    let mut c = full_login(&e, "owner1", &secret).await;
    let page = c.get("/users").await;
    let action = format!("/users/invites/{id}/revoke");
    assert!(page.body.contains(&action));
    assert!(!page.body.contains("live-invite"));
    assert_eq!(c.post(&action, &[]).await.location(), "/users");
    assert_eq!(
        c.post(&action, &[]).await.status,
        StatusCode::NOT_FOUND,
        "already revoked"
    );

    let gone = Client::new(&e.state).get("/invite/live-invite").await;
    let unknown = Client::new(&e.state).get("/invite/no-such-invite").await;
    assert_eq!(gone.status, StatusCode::NOT_FOUND);
    assert_eq!(unknown.status, gone.status);
    let audited: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE action = 'user.invite_revoke' AND resource = $1",
    )
    .bind(format!("invite:{id}"))
    .fetch_one(&e.pool)
    .await
    .unwrap();
    assert_eq!(audited, 1);
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn sign_in_and_logout_rows_record_the_client_address() {
    let e = env().await;
    let (_, secret) = make_user(&e, "where1", Role::Owner).await;
    // The log is append-only and shared, so only rows written from here on are counted.
    let start: i64 = sqlx::query_scalar("SELECT coalesce(max(id), 0) FROM audit_log")
        .fetch_one(&e.pool)
        .await
        .unwrap();
    let mut wrong = Client::new(&e.state);
    wrong.login("where1", "not the password").await;
    let mut c = full_login(&e, "where1", &secret).await;
    c.get("/users").await;
    c.post("/logout", &[]).await;
    let rows: Vec<(String, bool)> =
        sqlx::query_as("SELECT action, detail ? 'ip' FROM audit_log WHERE id > $1 ORDER BY id")
            .bind(start)
            .fetch_all(&e.pool)
            .await
            .unwrap();
    let actions: Vec<&str> = rows.iter().map(|r| r.0.as_str()).collect();
    assert_eq!(actions, ["login.failure", "login.success", "logout"]);
    assert!(rows.iter().all(|r| r.1), "{rows:?}");
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn a_wrong_code_or_a_reload_keeps_the_same_enrolment_secret() {
    let e = env().await;
    let (owner, _) = make_user(&e, "owner1", Role::Owner).await;
    store::create_invite(
        &e.pool,
        owner,
        Role::Viewer,
        &hash_token("enrol-me"),
        3600.0,
    )
    .await
    .unwrap();
    let mut c = Client::new(&e.state);
    c.get("/invite/enrol-me").await;
    c.post(
        "/invite/enrol-me",
        &[
            ("username", "phone1"),
            ("password", pw()),
            ("confirm", pw()),
        ],
    )
    .await;
    assert_eq!(c.get("/2fa/enrol").await.status, StatusCode::OK);
    let id = store::find_user_by_name(&e.pool, "phone1")
        .await
        .unwrap()
        .unwrap()
        .id;
    let pending = || async {
        let u = store::find_user(&e.pool, id).await.unwrap().unwrap();
        e.state
            .vault
            .open(&u.totp_secret_enc.unwrap(), id.as_bytes())
            .unwrap()
    };
    let scanned = pending().await;
    let wrong = c.post("/2fa/enrol", &[("code", "not-a-code")]).await;
    assert_eq!(wrong.status, StatusCode::UNAUTHORIZED);
    assert_eq!(c.get("/2fa/enrol").await.status, StatusCode::OK);
    assert_eq!(pending().await, scanned);
    let code = totp::code_now(&scanned).unwrap();
    let done = c.post("/2fa/enrol", &[("code", &code)]).await;
    assert_eq!(done.status, StatusCode::OK);
}

/// The value of the hidden `pending` field on the confirm page.
fn pending_field(body: &str) -> String {
    let rest = body.split_once("name=\"pending\" value=\"").unwrap().1;
    rest.split('"').next().unwrap().to_owned()
}

/// The secret the confirm page prints, decoded from RFC 4648 base32.
fn shown_secret(body: &str) -> Vec<u8> {
    let rest = body.split_once("secret=").unwrap().1;
    let (mut bits, mut n, mut out) = (0u32, 0, Vec::new());
    for c in rest.chars().take_while(char::is_ascii_alphanumeric) {
        let v = match c {
            'A'..='Z' => u32::from(c) - u32::from('A'),
            _ => u32::from(c) - u32::from('2') + 26,
        };
        bits = ((bits << 5) | v) & 0xfff;
        n += 5;
        if n >= 8 {
            n -= 8;
            out.push(u8::try_from((bits >> n) & 0xff).unwrap());
        }
    }
    out
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn a_user_replaces_their_authenticator_and_recovery_codes() {
    let e = env().await;
    let (id, secret) = make_user(&e, "mover", Role::Viewer).await;
    // Each sign-in spends a time step, so the replay guard is reset between them.
    let reset = "UPDATE users SET totp_last_step = 0";
    let mut other = full_login(&e, "mover", &secret).await;
    sqlx::query(reset).execute(&e.pool).await.unwrap();
    let mut c = full_login(&e, "mover", &secret).await;
    sqlx::query(reset).execute(&e.pool).await.unwrap();
    assert!(
        c.get("/settings/2fa")
            .await
            .body
            .contains("<strong>0</strong>")
    );

    let code = totp::code_now(&secret).unwrap();
    let wrong = [
        ("action", "codes"),
        ("current", "nope"),
        ("code", code.as_str()),
    ];
    assert_eq!(
        c.post("/settings/2fa", &wrong).await.status,
        StatusCode::UNAUTHORIZED
    );
    let right = [
        ("action", "replace"),
        ("current", pw()),
        ("code", code.as_str()),
    ];
    let shown = c.post("/settings/2fa", &right).await;
    assert_eq!(shown.status, StatusCode::OK);
    let pending = pending_field(&shown.body);
    let fresh = shown_secret(&shown.body);

    let stored = || async {
        let u = store::find_user(&e.pool, id).await.unwrap().unwrap();
        e.state
            .vault
            .open(&u.totp_secret_enc.unwrap(), id.as_bytes())
            .unwrap()
    };
    assert_eq!(stored().await, secret, "nothing changes before the confirm");

    let bad = [("pending", pending.as_str()), ("code", "not-a-code")];
    assert_eq!(
        c.post("/settings/2fa/confirm", &bad).await.status,
        StatusCode::UNAUTHORIZED
    );
    let forged = [("pending", "00ff"), ("code", code.as_str())];
    assert_eq!(
        c.post("/settings/2fa/confirm", &forged).await.status,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    // Another session of the same user cannot confirm it.
    other.get("/settings/2fa").await;
    let new_code = totp::code_now(&fresh).unwrap();
    let form = [("pending", pending.as_str()), ("code", new_code.as_str())];
    assert_eq!(
        other.post("/settings/2fa/confirm", &form).await.status,
        StatusCode::UNPROCESSABLE_ENTITY
    );

    let done = c.post("/settings/2fa/confirm", &form).await;
    assert_eq!(done.status, StatusCode::OK);
    assert_eq!(stored().await, fresh);
    assert_eq!(store::recovery_codes_left(&e.pool, id).await.unwrap(), 10);
    assert_eq!(
        other.get("/settings/2fa").await.location(),
        "/login",
        "other sessions end"
    );
    assert_eq!(c.get("/settings/2fa").await.status, StatusCode::OK);
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn the_activity_page_names_the_actor_and_shows_the_owner_the_detail() {
    let e = env().await;
    let (id, secret) = make_user(&e, "reader", Role::Owner).await;
    let mut c = full_login(&e, "reader", &secret).await;
    let page = c.get("/activity").await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.body.contains(&format!("title=\"{id}\">reader</a>")));
    assert!(page.body.contains("<details>"));
    assert!(page.body.contains("&quot;ip&quot;"));
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn refusals_of_the_app_limit_are_audited_up_to_a_cap() {
    let e = env().await;
    let (id, secret) = make_user(&e, "narrow", Role::Admin).await;
    store::set_app_scope(
        &e.pool,
        id,
        &qalaa_core::auth::scope::AppScope::Only(vec![]),
    )
    .await
    .unwrap();
    let mut c = full_login(&e, "narrow", &secret).await;
    for _ in 0..12 {
        assert_eq!(c.get("/servers/new").await.status, StatusCode::FORBIDDEN);
    }
    let n: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE action = 'authz.denied' AND actor_id = $1 \
         AND resource = '/servers/new'",
    )
    .bind(id.to_string())
    .fetch_one(&e.pool)
    .await
    .unwrap();
    assert_eq!(n, 10);
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn the_sessions_page_shows_where_a_session_came_from_escaped_and_capped() {
    let e = env().await;
    let (id, secret) = make_user(&e, "roamer", Role::Viewer).await;
    let mut c = full_login(&e, "roamer", &secret).await;
    // Signed in without a User-Agent: shown as "-".
    let page = c.get("/settings/sessions").await;
    assert!(
        page.body.contains("<td dir=\"ltr\">-</td>"),
        "{}",
        page.body
    );
    let recorded: bool = sqlx::query_scalar(
        "SELECT bool_and(client_ip IS NOT NULL) FROM sessions WHERE user_id = $1",
    )
    .bind(id)
    .fetch_one(&e.pool)
    .await
    .unwrap();
    assert!(recorded, "the sign-in records the address");
    let agent = format!("<img>{}", "a".repeat(400));
    let hash: Vec<u8> = sqlx::query_scalar("SELECT id_hash FROM sessions WHERE user_id = $1")
        .bind(id)
        .fetch_one(&e.pool)
        .await
        .unwrap();
    let cut: String = agent.chars().take(200).collect();
    store::set_session_client(&e.pool, &hash, "203.0.113.5", &cut)
        .await
        .unwrap();
    let page = c.get("/settings/sessions").await;
    assert!(page.body.contains("203.0.113.5"));
    assert!(page.body.contains("&lt;img&gt;") && !page.body.contains("<img>"));
}

/// A user whose second factor was never enrolled (password known, no TOTP).
async fn make_unenrolled(e: &Env, name: &str, role: Role) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO users (username, password_hash, role) VALUES ($1, $2, $3) RETURNING id",
    )
    .bind(name)
    .bind(password::hash(pw()).unwrap())
    .bind(role.as_str())
    .fetch_one(&e.pool)
    .await
    .unwrap()
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn knowing_the_password_of_an_unenrolled_account_does_not_allow_enrolment() {
    let e = env().await;
    make_unenrolled(&e, "pending1", Role::Admin).await;
    let mut c = Client::new(&e.state);
    let r = c.login("pending1", pw()).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert!(r.body.contains(&t(Locale::Ar, "login.not_enrolled")));
    assert!(
        !c.jar.contains_key("__Host-qalaa_session"),
        "no session at all"
    );
    assert_eq!(c.get("/2fa/enrol").await.location(), "/login");
    let n: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE action = 'login.failure' AND detail->>'stage' = 'not_enrolled' AND detail->>'account' = $1",
    )
    .bind("pending1")
    .fetch_one(&e.pool)
    .await
    .unwrap();
    assert_eq!(n, 1);
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn a_new_invite_resets_an_unenrolled_account_and_the_invite_session_can_enrol() {
    let e = env().await;
    let (owner, _) = make_user(&e, "owner2", Role::Owner).await;
    let old = make_unenrolled(&e, "half", Role::Viewer).await;
    store::create_invite(&e.pool, owner, Role::Admin, &hash_token("redo"), 3600.0)
        .await
        .unwrap();
    let mut c = Client::new(&e.state);
    c.get("/invite/redo").await;
    let ok = c
        .post(
            "/invite/redo",
            &[("username", "half"), ("password", pw()), ("confirm", pw())],
        )
        .await;
    assert_eq!(ok.location(), "/2fa/enrol");
    let u = store::find_user_by_name(&e.pool, "half")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(u.id, old);
    assert_eq!(u.role, Role::Admin);
    assert_eq!(c.get("/2fa/enrol").await.status, StatusCode::OK);

    // An enrolled account can never be taken over through an invite.
    store::create_invite(&e.pool, owner, Role::Admin, &hash_token("evil"), 3600.0)
        .await
        .unwrap();
    let mut x = Client::new(&e.state);
    x.get("/invite/evil").await;
    let r = x
        .post(
            "/invite/evil",
            &[
                ("username", "owner2"),
                ("password", pw()),
                ("confirm", pw()),
            ],
        )
        .await;
    assert_eq!(r.status, StatusCode::CONFLICT);
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn failed_logins_never_store_the_submitted_username() {
    let e = env().await;
    make_user(&e, "realone", Role::Viewer).await;
    let mut c = Client::new(&e.state);
    c.login("Pasted-Secret-Value", "wrong-password-here").await;
    c.login("realone", "wrong-password-here").await;
    let details: Vec<String> =
        sqlx::query_scalar("SELECT detail::text FROM audit_log WHERE action = 'login.failure'")
            .fetch_all(&e.pool)
            .await
            .unwrap();
    // The audit log is append-only and shared across tests, so no exact count here.
    assert!(details.iter().all(|d| !d.to_lowercase().contains("pasted")));
    assert!(details.iter().any(|d| d.contains("unknown:")));
    assert!(details.iter().any(|d| d.contains("realone")));
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn logout_revokes_the_session_and_actions_are_audited() {
    let e = env().await;
    let (_, secret) = make_user(&e, "carol", Role::Owner).await;
    let mut c = full_login(&e, "carol", &secret).await;
    let old = c.jar.get("__Host-qalaa_session").cloned().unwrap();
    assert_eq!(c.get("/").await.status, StatusCode::OK);
    c.get("/users").await;
    assert_eq!(c.post("/logout", &[]).await.location(), "/login");

    // Replaying the old cookie no longer works: the row is gone, not just the cookie.
    let mut replay = Client::new(&e.state);
    replay.jar.insert("__Host-qalaa_session".into(), old);
    assert_eq!(replay.get("/").await.location(), "/login");

    let n: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE action IN ('login.success', 'logout')",
    )
    .fetch_one(&e.pool)
    .await
    .unwrap();
    assert!(n >= 2);
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn a_language_switch_replaces_the_saved_one_and_is_audited_once() {
    let e = env().await;
    let (id, secret) = make_user(&e, "lena", Role::Owner).await;
    assert!(store::set_user_language(&e.pool, id, "ar").await.unwrap());
    let mut c = full_login(&e, "lena", &secret).await;
    let rows = || async {
        sqlx::query_as::<_, (String, String, String)>(
            "SELECT actor_id, resource, detail->>'language' FROM audit_log
              WHERE action = 'user.language_set' AND actor_id = $1",
        )
        .bind(id.to_string())
        .fetch_all(&e.pool)
        .await
        .unwrap()
    };
    assert!(rows().await.is_empty());

    assert_eq!(c.get("/?lang=en").await.status, StatusCode::OK);
    assert_eq!(
        store::user_language(&e.pool, id).await.unwrap().as_deref(),
        Some("en")
    );
    assert_eq!(
        rows().await,
        vec![(id.to_string(), format!("user:{id}"), "en".to_owned())]
    );

    // The same choice again changes nothing and adds no row.
    assert_eq!(c.get("/?lang=en").await.status, StatusCode::OK);
    assert_eq!(rows().await.len(), 1);
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn a_totp_code_cannot_be_replayed_and_recovery_codes_work_once() {
    let e = env().await;
    let (id, secret) = make_user(&e, "dave", Role::Admin).await;
    let code = totp::new_recovery_codes().unwrap().remove(0);
    sqlx::query("INSERT INTO recovery_codes (user_id, code_hash) VALUES ($1, $2)")
        .bind(id)
        .bind(totp::recovery_hash(&code).as_slice())
        .execute(&e.pool)
        .await
        .unwrap();
    // First login with the recovery code.
    let mut c = Client::new(&e.state);
    c.login("dave", pw()).await;
    c.get("/2fa/verify").await;
    assert_eq!(
        c.post("/2fa/verify", &[("code", &code)]).await.location(),
        "/"
    );
    // Second use of the same code is refused.
    let mut c2 = Client::new(&e.state);
    c2.login("dave", pw()).await;
    c2.get("/2fa/verify").await;
    assert_eq!(
        c2.post("/2fa/verify", &[("code", &code)]).await.status,
        StatusCode::UNAUTHORIZED
    );
    // A TOTP code works once; the same step is refused the second time.
    let good = totp::code_now(&secret).unwrap();
    assert_eq!(
        c2.post("/2fa/verify", &[("code", &good)]).await.location(),
        "/"
    );
    let mut c3 = Client::new(&e.state);
    c3.login("dave", pw()).await;
    c3.get("/2fa/verify").await;
    assert_eq!(
        c3.post("/2fa/verify", &[("code", &good)]).await.status,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn reset_2fa_clears_the_factor_and_one_token_restarts_enrolment() {
    let e = env().await;
    let (id, secret) = make_user(&e, "boss", Role::Owner).await;
    sqlx::query("INSERT INTO recovery_codes (user_id, code_hash) VALUES ($1, $2)")
        .bind(id)
        .bind(vec![7u8; 32])
        .execute(&e.pool)
        .await
        .unwrap();
    add_api_token(&e, id).await;
    let mut old = full_login(&e, "boss", &secret).await;
    assert_eq!(old.get("/").await.status, StatusCode::OK);

    assert!(
        qalaa_web::web::reset_second_factor(&e.pool, "nobody")
            .await
            .is_err()
    );
    let token = qalaa_web::web::reset_second_factor(&e.pool, "Boss")
        .await
        .unwrap();

    // The old session is gone, the codes are gone, the account is unenrolled, one audit row.
    assert_ne!(old.get("/").await.status, StatusCode::OK);
    let (sessions, codes): (i64, i64) = (
        sqlx::query_scalar("SELECT count(*) FROM sessions WHERE user_id = $1")
            .bind(id)
            .fetch_one(&e.pool)
            .await
            .unwrap(),
        sqlx::query_scalar("SELECT count(*) FROM recovery_codes WHERE user_id = $1")
            .bind(id)
            .fetch_one(&e.pool)
            .await
            .unwrap(),
    );
    assert_eq!((sessions, codes), (0, 0));
    assert_eq!(live_api_tokens(&e, id).await, 0);
    assert!(
        !store::find_user(&e.pool, id)
            .await
            .unwrap()
            .unwrap()
            .totp_enrolled
    );
    let detail: String = sqlx::query_scalar(
        "SELECT detail::text FROM audit_log WHERE action = 'user.2fa_reset' AND actor_kind = 'system' \
         ORDER BY id DESC LIMIT 1",
    )
    .fetch_one(&e.pool)
    .await
    .unwrap();
    assert!(!detail.contains(&token), "the token is never audited");
    assert!(detail.contains("\"api_tokens_revoked\": 1"), "{detail}");

    // The password alone still cannot sign in or choose a factor.
    let mut c = Client::new(&e.state);
    let r = c.login("boss", pw()).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert_eq!(c.get("/2fa/enrol").await.location(), "/login");

    // A wrong token gives nothing; the right one starts an enrol session, once.
    c.get("/recover").await;
    let bad = c.post("/recover", &[("token", "not-the-token")]).await;
    assert_eq!(bad.status, StatusCode::UNAUTHORIZED);
    assert_eq!(c.get("/2fa/enrol").await.location(), "/login");
    // The token alone, or with a wrong password, gives nothing and stays usable.
    for form in [
        vec![("token", token.as_str())],
        vec![
            ("token", token.as_str()),
            ("password", "not-the-password-1"),
        ],
    ] {
        let r = c.post("/recover", &form).await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED);
        assert_eq!(c.get("/2fa/enrol").await.location(), "/login");
    }
    let ok = c
        .post("/recover", &[("token", &token), ("password", pw())])
        .await;
    assert_eq!(ok.location(), "/2fa/enrol");
    assert_eq!(c.get("/2fa/enrol").await.status, StatusCode::OK);
    let u = store::find_user(&e.pool, id).await.unwrap().unwrap();
    let fresh = e
        .state
        .vault
        .open(u.totp_secret_enc.as_ref().unwrap(), id.as_bytes())
        .unwrap();
    let code = totp::code_now(&fresh).unwrap();
    assert_eq!(
        c.post("/2fa/enrol", &[("code", &code)]).await.status,
        StatusCode::OK
    );

    let mut again = Client::new(&e.state);
    again.get("/recover").await;
    assert_eq!(
        again
            .post("/recover", &[("token", &token), ("password", pw())])
            .await
            .status,
        StatusCode::UNAUTHORIZED,
        "a token works once"
    );
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn bad_recovery_tokens_from_one_client_do_not_block_the_real_one() {
    let e = env().await;
    make_user(&e, "boss", Role::Owner).await;
    let token = qalaa_web::web::reset_second_factor(&e.pool, "boss")
        .await
        .unwrap();
    let mut c = Client::new(&e.state);
    c.get("/recover").await;
    for _ in 0..6 {
        let bad = c.post("/recover", &[("token", "not-the-token")]).await;
        assert_eq!(bad.status, StatusCode::UNAUTHORIZED);
    }
    let ok = c
        .post("/recover", &[("token", &token), ("password", pw())])
        .await;
    assert_eq!(ok.location(), "/2fa/enrol");
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn an_invite_cannot_take_over_an_account_the_host_reset() {
    let e = env().await;
    let (owner, _) = make_user(&e, "boss", Role::Owner).await;
    make_user(&e, "ada", Role::Admin).await;
    qalaa_web::web::reset_second_factor(&e.pool, "ada")
        .await
        .unwrap();
    let before: String =
        sqlx::query_scalar("SELECT password_hash FROM users WHERE username = 'ada'")
            .fetch_one(&e.pool)
            .await
            .unwrap();
    store::create_invite(&e.pool, owner, Role::Viewer, &hash_token("inv"), 3600.0)
        .await
        .unwrap();
    let out = store::accept_invite(&e.pool, &hash_token("inv"), "ada", "phc-other")
        .await
        .unwrap();
    assert_eq!(out, store::InviteOutcome::UsernameTaken);
    let (after, role): (String, String) =
        sqlx::query_as("SELECT password_hash, role FROM users WHERE username = 'ada'")
            .fetch_one(&e.pool)
            .await
            .unwrap();
    assert_eq!((after, role), (before, "admin".to_owned()));
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn a_sign_in_that_was_in_flight_cannot_start_a_session_after_the_reset() {
    let e = env().await;
    let (id, _) = make_user(&e, "boss", Role::Owner).await;
    let first = hash_token("first");
    let pending = |hash: [u8; 32]| {
        let pool = e.pool.clone();
        async move {
            store::create_session(&pool, &hash, id, store::Stage::PasswordOk, "csrf")
                .await
                .unwrap();
            hash
        }
    };
    let p1 = pending(hash_token("p1")).await;
    assert!(
        store::create_factor_session(&e.pool, &first, id, "csrf", &p1)
            .await
            .unwrap()
    );
    let p2 = pending(hash_token("p2")).await;
    qalaa_web::web::reset_second_factor(&e.pool, "boss")
        .await
        .unwrap();
    // The factor check passed before the reset; the insert comes after it.
    let late = hash_token("late");
    assert!(
        !store::create_factor_session(&e.pool, &late, id, "csrf", &p2)
            .await
            .unwrap()
    );
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM sessions WHERE user_id = $1")
        .bind(id)
        .fetch_one(&e.pool)
        .await
        .unwrap();
    assert_eq!(n, 0, "neither the old session nor the late one exists");
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn a_recovery_token_is_not_spent_when_its_session_cannot_be_stored() {
    let e = env().await;
    let (id, _) = make_user(&e, "boss", Role::Owner).await;
    let token = qalaa_web::web::reset_second_factor(&e.pool, "boss")
        .await
        .unwrap();
    let taken = hash_token("taken");
    store::create_session(&e.pool, &taken, id, store::Stage::PasswordOk, "csrf")
        .await
        .unwrap();
    // The session id already exists, so the insert fails and the token must stay unspent.
    assert!(
        store::redeem_enrol_token(&e.pool, &hash_token(&token), &taken, "csrf")
            .await
            .is_err()
    );
    let fresh = hash_token("fresh");
    assert_eq!(
        store::redeem_enrol_token(&e.pool, &hash_token(&token), &fresh, "csrf")
            .await
            .unwrap(),
        Some(id)
    );
}

/// Marks every cookie of the client as having just proved its user again.
async fn reauth(e: &Env, c: &Client) {
    for v in c.jar.values() {
        store::mark_reauth(&e.pool, &hash_token(v)).await.unwrap();
    }
}

/// The text inside the first `<code dir="ltr">` of a page.
fn shown_token(body: &str) -> String {
    let start = body.find("<code dir=\"ltr\">").unwrap() + "<code dir=\"ltr\">".len();
    body[start..start + body[start..].find("</code>").unwrap()].to_owned()
}

async fn recovery_code_of(e: &Env, id: Uuid) -> String {
    let code = totp::new_recovery_codes().unwrap().remove(0);
    sqlx::query("INSERT INTO recovery_codes (user_id, code_hash) VALUES ($1, $2)")
        .bind(id)
        .bind(totp::recovery_hash(&code).as_slice())
        .execute(&e.pool)
        .await
        .unwrap();
    code
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
#[expect(
    clippy::too_many_lines,
    reason = "one end-to-end scenario, read in order"
)]
async fn a_disabled_user_is_refused_on_every_path_and_the_owner_never_is() {
    let e = env().await;
    let (boss, bsecret) = make_user(&e, "boss", Role::Owner).await;
    let (ada, asecret) = make_user(&e, "ada", Role::Admin).await;
    let mut ada_c = full_login(&e, "ada", &asecret).await;
    assert_eq!(ada_c.get("/").await.status, StatusCode::OK);
    let g = qalaa_core::api_token::generate().unwrap();
    qalaa_core::api_token::create(&e.pool, ada, "ci", Role::Admin, &g, None)
        .await
        .unwrap()
        .unwrap();
    let usable = |e: &Env| {
        let pool = e.pool.clone();
        let hash = g.hash;
        async move {
            qalaa_core::api_token::find_for_auth(&pool, &hash)
                .await
                .unwrap()
                .unwrap()
                .usable
        }
    };
    assert!(usable(&e).await);
    // An account that never finished enrolling, for the invite path.
    sqlx::query("INSERT INTO users (username, password_hash, role) VALUES ('bob', $1, 'viewer')")
        .bind(password::hash(pw()).unwrap())
        .execute(&e.pool)
        .await
        .unwrap();
    let bob: Uuid = sqlx::query_scalar("SELECT id FROM users WHERE username = 'bob'")
        .fetch_one(&e.pool)
        .await
        .unwrap();

    let mut owner = full_login(&e, "boss", &bsecret).await;
    // Every row control names its user, and the invite select has a visible label.
    let users = owner.get("/users?lang=en").await.body;
    assert!(users.contains("<select name=\"role\" aria-label=\"Role ada\">"));
    assert!(users.contains("aria-label=\"Disable ada\">Disable</button>"));
    assert!(users.contains("aria-label=\"Disable bob\">Disable</button>"));
    assert!(users.contains("<label>Role<br><select name=\"role\">"));
    // The first post only asks, and changes nothing.
    let r = owner.post(&format!("/users/{ada}/disable"), &[]).await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.body.contains("name=\"confirm\""));
    assert!(usable(&e).await);
    // A page answering a post switches language on the page the form was on.
    assert!(r.body.contains(&format!("action=\"/users/{ada}/disable\"")));
    assert!(
        r.body
            .contains("<form method=\"get\" action=\"/users\" class=\"lang\">")
    );
    assert_eq!(owner.get("/users?lang=en").await.status, StatusCode::OK);
    for id in [ada, bob] {
        let r = owner
            .post(&format!("/users/{id}/disable"), &[("confirm", "yes")])
            .await;
        assert_eq!(r.location(), "/users");
    }

    // The session and the API token stop working at once.
    assert_ne!(ada_c.get("/").await.status, StatusCode::OK);
    assert!(!usable(&e).await);
    // Password sign-in fails like a wrong password.
    let mut c = Client::new(&e.state);
    assert_eq!(c.login("ada", pw()).await.status, StatusCode::UNAUTHORIZED);
    assert_eq!(c.get("/2fa/verify").await.location(), "/login");
    // No session can be started after the factor check, by a recovery token, or by an invite.
    assert!(
        !store::create_factor_session(&e.pool, &hash_token("late"), ada, "csrf", &[0; 32])
            .await
            .unwrap()
    );
    // Any session kind (the OIDC and password paths use this one) is refused too.
    assert!(
        !store::create_session(
            &e.pool,
            &hash_token("late2"),
            ada,
            store::Stage::Full,
            "csrf"
        )
        .await
        .unwrap()
    );
    let token = qalaa_web::web::reset_second_factor(&e.pool, "ada")
        .await
        .unwrap();
    c.get("/recover").await;
    assert_eq!(
        c.post("/recover", &[("token", &token), ("password", pw())])
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
    store::create_invite(&e.pool, boss, Role::Viewer, &hash_token("inv"), 3600.0)
        .await
        .unwrap();
    assert_eq!(
        store::accept_invite(&e.pool, &hash_token("inv"), "bob", "phc-other")
            .await
            .unwrap(),
        store::InviteOutcome::UsernameTaken
    );
    // The company sign-in sees the flag.
    assert!(
        qalaa_core::oidc::store::set_user_email(&e.pool, ada, Some("ada@corp.example"))
            .await
            .unwrap()
    );
    let found = qalaa_core::oidc::store::find_user_by_email(&e.pool, "ada@corp.example")
        .await
        .unwrap()
        .unwrap();
    assert!(found.disabled);

    // The row and its audit trail stay; enabling lets the user in again, tokens stay revoked.
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM users WHERE id = $1")
        .bind(ada)
        .fetch_one(&e.pool)
        .await
        .unwrap();
    assert_eq!(n, 1);
    let r = owner.post(&format!("/users/{ada}/enable"), &[]).await;
    assert_eq!(r.location(), "/users");
    assert!(!usable(&e).await);
    // The account is usable again (checked in the store: a password sign-in here would write a
    // `not_enrolled` audit row, because the host reset above cleared the factor).
    assert!(
        !store::find_user(&e.pool, ada)
            .await
            .unwrap()
            .unwrap()
            .disabled
    );

    // The Owner can never be disabled, from the page or from the store.
    assert!(!store::set_user_disabled(&e.pool, boss, true).await.unwrap());
    let r = owner
        .post(&format!("/users/{boss}/disable"), &[("confirm", "yes")])
        .await;
    assert_eq!(r.status, StatusCode::CONFLICT);
    assert_eq!(owner.get("/").await.status, StatusCode::OK);
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
#[expect(
    clippy::too_many_lines,
    reason = "one end-to-end scenario, read in order"
)]
async fn a_user_changes_their_own_password_and_other_sessions_end() {
    let e = env().await;
    let (id, secret) = make_user(&e, "ada", Role::Admin).await;
    let mut c = full_login(&e, "ada", &secret).await;
    // A second session of the same user.
    assert!(
        store::create_session(
            &e.pool,
            &hash_token("other"),
            id,
            store::Stage::Full,
            "csrf"
        )
        .await
        .unwrap()
    );
    add_api_token(&e, id).await;
    let new_pw = qalaa_core::auth::token::new_token().unwrap();
    let code = recovery_code_of(&e, id).await;
    assert_eq!(c.get("/settings/password").await.status, StatusCode::OK);

    // A wrong current password, a wrong code and a mismatch change nothing.
    let wrong = qalaa_core::auth::token::new_token().unwrap();
    let r = c
        .post(
            "/settings/password",
            &[
                ("current", &wrong),
                ("password", &new_pw),
                ("confirm", &new_pw),
                ("code", &code),
            ],
        )
        .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    let r = c
        .post(
            "/settings/password",
            &[
                ("current", pw()),
                ("password", &new_pw),
                ("confirm", &new_pw),
                ("code", "not-a-code"),
            ],
        )
        .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    let r = c
        .post(
            "/settings/password",
            &[
                ("current", pw()),
                ("password", &new_pw),
                ("confirm", "different-password-1"),
                ("code", &code),
            ],
        )
        .await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY);
    let u = store::find_user(&e.pool, id).await.unwrap().unwrap();
    assert!(password::verify(pw(), &u.password_hash));

    // A hash that is no longer the stored one changes nothing and ends nothing.
    assert_eq!(
        store::change_password(&e.pool, id, "not-the-stored-hash", "phc-x", &[0u8; 32])
            .await
            .unwrap(),
        None
    );
    let still: i64 = sqlx::query_scalar("SELECT count(*) FROM sessions WHERE user_id = $1")
        .bind(id)
        .fetch_one(&e.pool)
        .await
        .unwrap();
    assert_eq!(still, 2);
    assert_eq!(live_api_tokens(&e, id).await, 1);

    // The right ones change it and end the other session, not this one.
    let r = c
        .post(
            "/settings/password",
            &[
                ("current", pw()),
                ("password", &new_pw),
                ("confirm", &new_pw),
                ("code", &code),
            ],
        )
        .await;
    assert_eq!(r.location(), "/settings/password?changed=1");
    let u = store::find_user(&e.pool, id).await.unwrap().unwrap();
    assert!(password::verify(&new_pw, &u.password_hash));
    assert!(!password::verify(pw(), &u.password_hash));
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM sessions WHERE user_id = $1")
        .bind(id)
        .fetch_one(&e.pool)
        .await
        .unwrap();
    assert_eq!(n, 1, "only the session that changed the password is left");
    assert_eq!(live_api_tokens(&e, id).await, 0);
    assert_eq!(c.get("/").await.status, StatusCode::OK);
    // The code worked once, and no password reached the audit log.
    assert_eq!(
        c.post(
            "/settings/password",
            &[
                ("current", &new_pw),
                ("password", pw()),
                ("confirm", pw()),
                ("code", &code),
            ],
        )
        .await
        .status,
        StatusCode::UNAUTHORIZED
    );
    let logged: String = sqlx::query_scalar(
        "SELECT string_agg(detail::text, ' ') FROM audit_log WHERE action = 'user.password_change'",
    )
    .fetch_one(&e.pool)
    .await
    .unwrap();
    assert!(!logged.contains(&new_pw) && !logged.contains(pw()));
    assert!(logged.contains("\"api_tokens_revoked\": 1"), "{logged}");
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn only_a_freshly_confirmed_owner_resets_another_users_second_factor() {
    let e = env().await;
    let (boss, bsecret) = make_user(&e, "boss", Role::Owner).await;
    let (ada, asecret) = make_user(&e, "ada", Role::Admin).await;
    let (vic, vsecret) = make_user(&e, "vic", Role::Viewer).await;
    let enrolled = |id: Uuid| {
        let pool = e.pool.clone();
        async move {
            store::find_user(&pool, id)
                .await
                .unwrap()
                .unwrap()
                .totp_enrolled
        }
    };

    // Admins and viewers cannot call the route.
    for (name, secret) in [("ada", &asecret), ("vic", &vsecret)] {
        let mut c = full_login(&e, name, secret).await;
        c.get("/").await;
        let r = c
            .post(&format!("/users/{vic}/reset-2fa"), &[("confirm", "yes")])
            .await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{name}");
    }
    assert!(enrolled(vic).await);

    // The Owner is first asked to confirm, and nothing changes yet.
    let mut owner = full_login(&e, "boss", &bsecret).await;
    owner.get("/users").await;
    let r = owner
        .post(&format!("/users/{vic}/reset-2fa"), &[("confirm", "yes")])
        .await;
    assert!(r.body.contains("/terminal/reauth"));
    assert!(enrolled(vic).await);

    // After the confirmation it clears the factor and the sessions and shows one token.
    reauth(&e, &owner).await;
    let r = owner.post(&format!("/users/{vic}/reset-2fa"), &[]).await;
    assert!(r.body.contains("name=\"confirm\""));
    assert!(enrolled(vic).await);
    let r = owner
        .post(&format!("/users/{vic}/reset-2fa"), &[("confirm", "yes")])
        .await;
    assert_eq!(r.status, StatusCode::OK);
    let token = shown_token(&r.body);
    assert!(!enrolled(vic).await);
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM sessions WHERE user_id = $1")
        .bind(vic)
        .fetch_one(&e.pool)
        .await
        .unwrap();
    assert_eq!(n, 0);
    // The database is shared with other tests (host resets write `system` rows): pick this one.
    let (kind, detail): (String, String) = sqlx::query_as(
        "SELECT actor_kind, detail::text FROM audit_log
         WHERE action = 'user.2fa_reset' AND detail->>'user' = $1 AND actor_id = $2",
    )
    .bind(vic.to_string())
    .bind(boss.to_string())
    .fetch_one(&e.pool)
    .await
    .unwrap();
    assert_eq!(kind, "user");
    assert!(detail.contains(&vic.to_string()) && !detail.contains(&token));
    // The token starts the usual enrol session.
    let mut c = Client::new(&e.state);
    c.get("/recover").await;
    assert_eq!(
        c.post("/recover", &[("token", &token), ("password", pw())])
            .await
            .location(),
        "/2fa/enrol"
    );

    // Never an Owner account, not even the caller's own, and never a missing user.
    for target in [boss, Uuid::new_v4()] {
        let r = owner
            .post(&format!("/users/{target}/reset-2fa"), &[("confirm", "yes")])
            .await;
        assert_eq!(r.status, StatusCode::CONFLICT);
    }
    assert!(enrolled(boss).await);
    assert!(enrolled(ada).await);
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
#[expect(
    clippy::too_many_lines,
    reason = "one end-to-end scenario, read in order"
)]
async fn a_forgotten_password_is_reset_once_by_the_host_or_the_owner() {
    let e = env().await;
    let (boss, bsecret) = make_user(&e, "boss", Role::Owner).await;
    let (vic, vsecret) = make_user(&e, "vic", Role::Viewer).await;
    let mut old = full_login(&e, "vic", &vsecret).await;
    sqlx::query(
        "INSERT INTO api_tokens (user_id, name, role, token_hash, hint, expires_at)
         VALUES ($1, 'ci', 'viewer', $2, 'abcd', now() + interval '1 day')",
    )
    .bind(vic)
    .bind(vec![9u8; 32])
    .execute(&e.pool)
    .await
    .unwrap();

    // Only the Owner, only after confirming, never for an Owner account.
    old.get("/").await;
    let r = old
        .post(
            &format!("/users/{vic}/reset-password"),
            &[("confirm", "yes")],
        )
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let mut owner = full_login(&e, "boss", &bsecret).await;
    owner.get("/users").await;
    let r = owner
        .post(
            &format!("/users/{vic}/reset-password"),
            &[("confirm", "yes")],
        )
        .await;
    assert!(r.body.contains("/terminal/reauth"));
    reauth(&e, &owner).await;
    let r = owner
        .post(
            &format!("/users/{boss}/reset-password"),
            &[("confirm", "yes")],
        )
        .await;
    assert_eq!(r.status, StatusCode::CONFLICT);
    let r = owner
        .post(
            &format!("/users/{vic}/reset-password"),
            &[("confirm", "yes")],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK);
    let token = shown_token(&r.body);
    // Making a token changes nothing for the user.
    assert_eq!(old.get("/").await.status, StatusCode::OK);

    let pending = hash_token("in-flight");
    store::create_session(&e.pool, &pending, vic, store::Stage::PasswordOk, "csrf")
        .await
        .unwrap();

    let new = "a brand new passphrase 42";
    let mut c = Client::new(&e.state);
    c.get("/reset-password").await;
    let weak = [
        ("token", token.as_str()),
        ("password", "a"),
        ("confirm", "a"),
    ];
    assert_eq!(
        c.post("/reset-password", &weak).await.status,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    let good = [
        ("token", token.as_str()),
        ("password", new),
        ("confirm", new),
    ];
    assert_eq!(
        c.post("/reset-password", &good).await.status,
        StatusCode::OK
    );
    assert_eq!(
        c.post("/reset-password", &good).await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_ne!(old.get("/").await.status, StatusCode::OK);
    let live: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM api_tokens WHERE user_id = $1 AND revoked_at IS NULL",
    )
    .bind(vic)
    .fetch_one(&e.pool)
    .await
    .unwrap();
    assert_eq!(live, 0);
    // Nor does a password check that used the old password.
    assert!(
        !store::create_password_session(&e.pool, &hash_token("late0"), vic, "csrf", "old-hash")
            .await
            .unwrap()
    );
    // A second-factor check or a token request that began before the reset gets nothing.
    assert!(
        !store::create_factor_session(&e.pool, &hash_token("late"), vic, "csrf", &pending)
            .await
            .unwrap()
    );
    let g = qalaa_core::api_token::generate().unwrap();
    let late = qalaa_core::api_token::create_for_session(
        &e.pool,
        vic,
        "late",
        Role::Viewer,
        &g,
        Some(1),
        Some(&pending),
    )
    .await
    .unwrap();
    assert_eq!(late, None);
    let mut c = Client::new(&e.state);
    c.get("/login").await;
    assert_eq!(c.login("vic", new).await.location(), "/2fa/verify");

    // An invite that takes over an unfinished account ends the pending password token.
    sqlx::query("UPDATE users SET totp_enrolled_at = NULL, email = NULL WHERE id = $1")
        .bind(vic)
        .execute(&e.pool)
        .await
        .unwrap();
    qalaa_web::web::issue_reset_token(&e.pool, "vic")
        .await
        .unwrap();
    store::create_invite(&e.pool, boss, Role::Viewer, &hash_token("again"), 3600.0)
        .await
        .unwrap();
    store::accept_invite(&e.pool, &hash_token("again"), "vic", "phc")
        .await
        .unwrap();
    let kept: i64 = sqlx::query_scalar("SELECT count(*) FROM password_reset_tokens")
        .fetch_one(&e.pool)
        .await
        .unwrap();
    assert_eq!(kept, 0);

    // The host command reaches the Owner; a provider-only account is refused.
    assert!(
        qalaa_web::web::issue_reset_token(&e.pool, "Boss")
            .await
            .is_ok()
    );
    sqlx::query("UPDATE users SET password_hash = '!' WHERE id = $1")
        .bind(vic)
        .execute(&e.pool)
        .await
        .unwrap();
    assert!(
        qalaa_web::web::issue_reset_token(&e.pool, "vic")
            .await
            .is_err()
    );
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn a_permanent_token_and_a_backup_download_need_a_recent_confirmation() {
    let e = env().await;
    let (_, secret) = make_user(&e, "boss", Role::Owner).await;
    let mut owner = full_login(&e, "boss", &secret).await;
    owner.get("/settings/tokens").await;
    let never = [("name", "ci"), ("role", "viewer"), ("expires", "never")];
    let download = format!("/backups/files/{}/download", Uuid::new_v4());

    let r = owner.post("/settings/tokens", &never).await;
    assert!(r.body.contains("/terminal/reauth"));
    assert!(r.body.contains("value=\"/settings/tokens\""));
    let r = owner.get(&download).await;
    assert!(r.body.contains("/terminal/reauth"));
    assert!(r.body.contains(&download));
    // A token with an expiry needs no confirmation.
    let month = [("name", "month"), ("role", "viewer"), ("expires", "30")];
    let r = owner.post("/settings/tokens", &month).await;
    assert!(!r.body.contains("/terminal/reauth"));
    let count = "SELECT count(*) FROM api_tokens WHERE expires_at IS NULL";
    let n: i64 = sqlx::query_scalar(count).fetch_one(&e.pool).await.unwrap();
    assert_eq!(n, 0);

    reauth(&e, &owner).await;
    assert_eq!(
        owner.post("/settings/tokens", &never).await.status,
        StatusCode::OK
    );
    let n: i64 = sqlx::query_scalar(count).fetch_one(&e.pool).await.unwrap();
    assert_eq!(n, 1);
    assert_eq!(owner.get(&download).await.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn signing_in_returns_to_the_page_that_was_asked_for() {
    let e = env().await;
    let (_, secret) = make_user(&e, "alice", Role::Admin).await;

    let mut c = Client::new(&e.state);
    assert_eq!(c.get("/users?x=1").await.location(), "/login");
    c.get("/login").await;
    assert_eq!(c.login("alice", pw()).await.location(), "/2fa/verify");
    c.get("/2fa/verify").await;
    let code = totp::code_now(&secret).unwrap();
    let done = c.post("/2fa/verify", &[("code", &code)]).await;
    assert_eq!(done.location(), "/");
    assert_eq!(c.get("/").await.location(), "/users?x=1");
}

const ISSUER: &str = "https://login.example.com";

/// A provider that signs an ID token for whatever email and nonce the test puts in.
struct Provider {
    key: EcdsaKeyPair,
    claims: std::sync::Mutex<(String, String)>,
    groups: std::sync::Mutex<Vec<String>>,
}

impl qalaa_web::web::ProviderHttp for Provider {
    fn get<'a>(&'a self, url: &'a str, _max: usize) -> qalaa_web::web::Answer<'a> {
        Box::pin(async move { Ok(self.answer(url)) })
    }

    fn post_form<'a>(
        &'a self,
        url: &'a str,
        _form: &'a [(&'a str, &'a str)],
        _basic: Option<(&'a str, &'a str)>,
        _max: usize,
    ) -> qalaa_web::web::Answer<'a> {
        Box::pin(async move { Ok(self.answer(url)) })
    }
}

impl Provider {
    fn new() -> Self {
        let rng = SystemRandom::new();
        let alg = &signature::ECDSA_P256_SHA256_FIXED_SIGNING;
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(alg, &rng).unwrap();
        Self {
            key: EcdsaKeyPair::from_pkcs8(alg, pkcs8.as_ref(), &rng).unwrap(),
            claims: Default::default(),
            groups: Default::default(),
        }
    }

    fn answer(&self, url: &str) -> Vec<u8> {
        let b64 = |b: &[u8]| URL_SAFE_NO_PAD.encode(b);
        let v = if url.ends_with("/.well-known/openid-configuration") {
            json!({
                "issuer": ISSUER,
                "authorization_endpoint": format!("{ISSUER}/authorize"),
                "token_endpoint": format!("{ISSUER}/token"),
                "jwks_uri": format!("{ISSUER}/keys"),
            })
        } else if url.ends_with("/keys") {
            let p = self.key.public_key().as_ref();
            json!({"keys": [{"kty": "EC", "crv": "P-256", "kid": "e1",
                             "x": b64(&p[1..33]), "y": b64(&p[33..65])}]})
        } else {
            let (email, nonce) = self.claims.lock().unwrap().clone();
            let now = std::time::UNIX_EPOCH.elapsed().unwrap().as_secs();
            let claims = json!({"iss": ISSUER, "aud": "client-1", "sub": "u1", "exp": now + 600,
                                "nonce": nonce, "email": email, "email_verified": true,
                                "groups": *self.groups.lock().unwrap()});
            let signed = format!(
                "{}.{}",
                b64(json!({"alg": "ES256", "kid": "e1"}).to_string().as_bytes()),
                b64(claims.to_string().as_bytes())
            );
            let sig = self
                .key
                .sign(&SystemRandom::new(), signed.as_bytes())
                .unwrap();
            json!({"id_token": format!("{signed}.{}", b64(sig.as_ref()))})
        };
        v.to_string().into_bytes()
    }
}

fn query_value(url: &str, name: &str) -> String {
    let (_, query) = url.split_once('?').unwrap();
    let pairs: Vec<(String, String)> = serde_urlencoded::from_str(query).unwrap();
    pairs.into_iter().find(|(k, _)| k == name).unwrap().1
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn a_company_sign_in_runs_from_callback_to_session() {
    let mut e = env().await;
    let provider = std::sync::Arc::new(Provider::new());
    e.state.provider = provider.clone();
    let settings = SettingsInput {
        enabled: true,
        issuer: ISSUER.to_owned(),
        client_id: "client-1".to_owned(),
        client_secret: "s3cret".to_owned(),
        scopes: "openid email".to_owned(),
        groups_claim: "groups".to_owned(),
        default_role: "viewer".to_owned(),
        domains: "corp.example:off".to_owned(),
        group_roles: String::new(),
        sync_roles: false,
    };
    oidc_store::save(&e.pool, &e.state.vault, &settings.validate(false).unwrap())
        .await
        .unwrap();
    for (name, role) in [
        ("ann", Role::Viewer),
        ("boss", Role::Owner),
        ("gone", Role::Viewer),
    ] {
        let (id, _) = make_user(&e, name, role).await;
        sqlx::query(
            "UPDATE users SET email = $2, disabled_at = CASE WHEN $3 THEN now() END WHERE id = $1",
        )
        .bind(id)
        .bind(format!("{name}@corp.example"))
        .bind(name == "gone")
        .execute(&e.pool)
        .await
        .unwrap();
    }

    // (email, forged state, forged nonce, audit reason of the refusal)
    let cases = [
        ("ann@corp.example", false, false, None),
        (
            "boss@corp.example",
            false,
            false,
            Some("owner_is_local_only"),
        ),
        ("gone@corp.example", false, false, Some("user_disabled")),
        ("new@corp.example", false, false, Some("unknown_user")),
        ("ann@corp.example", true, false, Some("state_mismatch")),
        ("ann@corp.example", false, true, Some("token_nonce")),
    ];
    for (email, bad_state, bad_nonce, refusal) in cases {
        let mut c = Client::new(&e.state);
        let to_provider = c.get("/login/oidc").await;
        let url = to_provider.location().to_owned();
        assert!(url.starts_with(&format!("{ISSUER}/authorize?")), "{url}");
        let nonce = if bad_nonce {
            "not-the-nonce".to_owned()
        } else {
            query_value(&url, "nonce")
        };
        *provider.claims.lock().unwrap() = (email.to_owned(), nonce);
        let state = if bad_state {
            "not-the-state".to_owned()
        } else {
            query_value(&url, "state")
        };
        let r = c
            .get(&format!("/login/oidc/callback?code=abc&state={state}"))
            .await;
        let signed_in = c.jar.contains_key("__Host-qalaa_session");
        assert_eq!(signed_in, refusal.is_none(), "{email}: {}", r.status);
        let detail: String = sqlx::query_scalar(
            "SELECT detail::text FROM audit_log WHERE action LIKE 'login.%' ORDER BY id DESC LIMIT 1",
        )
        .fetch_one(&e.pool)
        .await
        .unwrap();
        match refusal {
            None => {
                assert_eq!(r.status, StatusCode::OK);
                assert!(detail.contains("oidc"), "{detail}");
                assert_eq!(c.get("/").await.status, StatusCode::OK);
            }
            Some(why) => {
                assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{why}");
                assert!(detail.contains(why), "{why}: {detail}");
            }
        }
    }
    let users: i64 = sqlx::query_scalar("SELECT count(*) FROM users")
        .fetch_one(&e.pool)
        .await
        .unwrap();
    assert_eq!(users, 3, "nobody was created with auto-join off");
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn company_sign_in_keeps_the_role_in_step_only_when_asked() {
    let mut e = env().await;
    let provider = std::sync::Arc::new(Provider::new());
    e.state.provider = provider.clone();
    let mut settings = SettingsInput {
        enabled: true,
        issuer: ISSUER.to_owned(),
        client_id: "client-1".to_owned(),
        client_secret: "s3cret".to_owned(),
        scopes: "openid email".to_owned(),
        groups_claim: "groups".to_owned(),
        default_role: "viewer".to_owned(),
        domains: "corp.example:off".to_owned(),
        group_roles: "ops=admin".to_owned(),
        sync_roles: false,
    };
    let (ann, _) = make_user(&e, "ann", Role::Viewer).await;
    sqlx::query("UPDATE users SET email = 'ann@corp.example' WHERE id = $1")
        .bind(ann)
        .execute(&e.pool)
        .await
        .unwrap();

    // (setting on, groups at the provider, role afterwards)
    let cases = [
        (false, vec!["ops"], Role::Viewer),
        (true, vec!["ops"], Role::Admin),
        (true, vec!["ops"], Role::Admin),
        (true, vec![], Role::Viewer),
    ];
    let mut earlier: Vec<Client> = Vec::new();
    let mut held = Role::Viewer;
    for (on, groups, want) in cases {
        settings.sync_roles = on;
        oidc_store::save(&e.pool, &e.state.vault, &settings.validate(false).unwrap())
            .await
            .unwrap();
        *provider.groups.lock().unwrap() = groups.iter().map(|g| (*g).to_owned()).collect();
        let mut c = Client::new(&e.state);
        let url = c.get("/login/oidc").await.location().to_owned();
        *provider.claims.lock().unwrap() =
            ("ann@corp.example".to_owned(), query_value(&url, "nonce"));
        let state = query_value(&url, "state");
        c.get(&format!("/login/oidc/callback?code=abc&state={state}"))
            .await;
        assert_eq!(c.get("/").await.status, StatusCode::OK);
        let user = store::find_user(&e.pool, ann).await.unwrap().unwrap();
        assert_eq!(user.role, want);
        // A changed role ends the sessions of the old one; an unchanged one keeps them.
        for old in &mut earlier {
            let r = old.get("/").await;
            if want == held {
                assert_eq!(r.status, StatusCode::OK);
            } else {
                assert_eq!(r.location(), "/login");
            }
        }
        if want != held {
            earlier.clear();
        }
        held = want;
        earlier.push(c);
    }
    let changes: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE action = 'user.role_change' AND detail->>'source' = 'oidc'
           AND resource = $1",
    )
    .bind(format!("user:{ann}"))
    .fetch_one(&e.pool)
    .await
    .unwrap();
    assert_eq!(changes, 2);
    // A sign-in whose account was since linked to another subject decides no role.
    let stale = oidc_store::sync_role(
        &e.pool,
        ann,
        "ann@corp.example",
        (ISSUER, "an-earlier-subject"),
        Role::Admin,
        "user.role_change",
    )
    .await
    .unwrap();
    assert!(stale.is_none());

    // Another person at the provider with the same address is refused and changes no role.
    sqlx::query("UPDATE users SET oidc_subject = 'someone-else' WHERE id = $1")
        .bind(ann)
        .execute(&e.pool)
        .await
        .unwrap();
    *provider.groups.lock().unwrap() = vec!["ops".to_owned()];
    let mut c = Client::new(&e.state);
    let url = c.get("/login/oidc").await.location().to_owned();
    *provider.claims.lock().unwrap() = ("ann@corp.example".to_owned(), query_value(&url, "nonce"));
    let state = query_value(&url, "state");
    c.get(&format!("/login/oidc/callback?code=abc&state={state}"))
        .await;
    assert_eq!(c.get("/").await.location(), "/login");
    let user = store::find_user(&e.pool, ann).await.unwrap().unwrap();
    assert_eq!(user.role, Role::Viewer);
}
