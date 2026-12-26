#![allow(clippy::unwrap_used, clippy::expect_used)]
//! Every command against a small mock of the panel API on a local TCP port.

use qalaa_cli::{CliError, Command, Config, Env, Store, parse, run};
use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const FAST: Duration = Duration::from_millis(5);
const DIGEST: &str = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

#[derive(Debug, Clone)]
struct Seen {
    auth: Option<String>,
    key: Option<String>,
    body: String,
}

struct Mock {
    addr: std::net::SocketAddr,
    seen: Arc<Mutex<Vec<Seen>>>,
}

type Routes = HashMap<String, VecDeque<(u16, String)>>;

/// `routes`: "METHOD /path" -> answers in order (the last one repeats).
async fn mock(routes: Vec<(&str, Vec<(u16, &str)>)>) -> Mock {
    let table: Routes = routes
        .into_iter()
        .map(|(k, v)| {
            (
                k.to_string(),
                v.into_iter().map(|(s, b)| (s, b.to_string())).collect(),
            )
        })
        .collect();
    let table = Arc::new(Mutex::new(table));
    let seen = Arc::new(Mutex::new(Vec::new()));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (t, s) = (table.clone(), seen.clone());
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            let (t, s) = (t.clone(), s.clone());
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                let (head, body) = loop {
                    let n = sock.read(&mut chunk).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                    let text = String::from_utf8_lossy(&buf).to_string();
                    if let Some((h, b)) = text.split_once("\r\n\r\n") {
                        let len = h
                            .lines()
                            .find_map(|l| {
                                l.to_ascii_lowercase()
                                    .strip_prefix("content-length:")
                                    .map(|v| v.trim().parse::<usize>().unwrap_or(0))
                            })
                            .unwrap_or(0);
                        if b.len() >= len {
                            break (h.to_string(), b.to_string());
                        }
                    }
                };
                let header = |name: &str| {
                    head.lines().find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.eq_ignore_ascii_case(name).then(|| v.trim().to_string())
                    })
                };
                let line = head.lines().next().unwrap_or("").to_string();
                let route = line
                    .rsplit_once(' ')
                    .map_or(line.clone(), |(r, _)| r.to_string());
                s.lock().unwrap().push(Seen {
                    auth: header("authorization"),
                    key: header("idempotency-key"),
                    body,
                });
                let (status, payload) = {
                    let mut t = t.lock().unwrap();
                    match t.get_mut(&route) {
                        Some(q) if q.len() > 1 => q.pop_front().unwrap(),
                        Some(q) => q.front().cloned().unwrap(),
                        None => (
                            404,
                            r#"{"error":{"code":"not_found","message":"Not found."}}"#.to_string(),
                        ),
                    }
                };
                let resp = format!(
                    "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
                    payload.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });
    Mock { addr, seen }
}

static N: AtomicU32 = AtomicU32::new(0);

fn unique() -> String {
    let t = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    format!("{t:x}{:x}", N.fetch_add(1, Ordering::SeqCst))
}

/// A throw-away credential, different on every run.
fn cred() -> String {
    format!("qlk_{}", unique())
}

fn env(m: &Mock, cred: &str) -> Env {
    Env {
        url: Some(format!("http://{}", m.addr)),
        token: Some(cred.to_string()),
        dir: None,
    }
}

fn tmp_dir() -> PathBuf {
    std::env::temp_dir().join(format!("qalaa-cli-test-{}", unique()))
}

fn args(a: &str) -> Vec<String> {
    a.split_whitespace().map(String::from).collect()
}

async fn go(m: &Mock, c: &str, line: &str) -> Result<String, CliError> {
    run(parse(&args(line)).unwrap(), &env(m, c), FAST).await
}

const APPS: &str = r#"{"apps":[{"id":"app-1","name":"web","server":{"id":"s","name":"s1"},"image":"ghcr.io/acme/web","digest":"sha256:ab12","status":"succeeded"}]}"#;

#[tokio::test]
async fn apps_lists_and_authenticates() {
    let c = cred();
    let m = mock(vec![("GET /api/v1/apps", vec![(200, APPS)])]).await;
    let out = go(&m, &c, "apps").await.unwrap();
    assert!(
        out.contains("web") && out.contains("s1") && out.contains("succeeded"),
        "{out}"
    );
    let auth = m.seen.lock().unwrap()[0].auth.clone();
    assert_eq!(auth.as_deref(), Some(format!("Bearer {c}").as_str()));
    let raw = go(&m, &c, "apps --json").await.unwrap();
    assert!(raw.starts_with(r#"{"apps""#));
}

#[tokio::test]
async fn status_shows_app_and_one_deployment() {
    let c = cred();
    let app = r#"{"id":"app-1","name":"web","server":{"name":"s1"},"image":"img","digest":"sha256:ab","status":"failed","deployments":[{"id":"d-1","status":"failed","digest":"sha256:ab","created_at":"2026-12-12 10:00:00"}]}"#;
    let dep = r#"{"deployment":{"id":"d-1","status":"failed","digest":"sha256:ab","error_code":"pull_failed","created_at":"x"}}"#;
    let m = mock(vec![
        ("GET /api/v1/apps/app-1", vec![(200, app)]),
        ("GET /api/v1/apps/app-1/deployments/d-1", vec![(200, dep)]),
    ])
    .await;
    let out = go(&m, &c, "status app-1").await.unwrap();
    assert!(out.contains("web") && out.contains("d-1"), "{out}");
    let out = go(&m, &c, "status app-1 d-1").await.unwrap();
    assert!(out.contains("pull_failed"), "{out}");
}

#[tokio::test]
async fn deploy_sends_digest_and_key_and_prints_the_id() {
    let c = cred();
    let m = mock(vec![(
        "POST /api/v1/apps/app-1/deploy",
        vec![(202, r#"{"deployment":{"id":"d-9","replayed":false}}"#)],
    )])
    .await;
    let out = go(
        &m,
        &c,
        &format!("deploy app-1 --digest {DIGEST} --key job-7"),
    )
    .await
    .unwrap();
    assert_eq!(out, "d-9\n");
    let seen = m.seen.lock().unwrap();
    assert_eq!(seen[0].key.as_deref(), Some("job-7"));
    assert_eq!(seen[0].body, format!(r#"{{"digest":"{DIGEST}"}}"#));
}

#[tokio::test]
async fn deploy_wait_polls_until_done() {
    let c = cred();
    let st =
        |s: &str| format!(r#"{{"deployment":{{"id":"d-9","status":"{s}","error_code":null}}}}"#);
    let (run_, ok) = (st("running"), st("succeeded"));
    let m = mock(vec![
        (
            "POST /api/v1/apps/app-1/deploy",
            vec![(202, r#"{"deployment":{"id":"d-9"}}"#)],
        ),
        (
            "GET /api/v1/apps/app-1/deployments/d-9",
            vec![(200, run_.as_str()), (200, ok.as_str())],
        ),
    ])
    .await;
    let out = go(&m, &c, &format!("deploy app-1 --digest {DIGEST} --wait"))
        .await
        .unwrap();
    assert_eq!(out, "d-9\n");
    assert_eq!(m.seen.lock().unwrap().len(), 3);
}

#[tokio::test]
async fn deploy_wait_fails_when_the_deployment_fails() {
    let c = cred();
    let bad = r#"{"deployment":{"id":"d-9","status":"failed","error_code":"health_check"}}"#;
    let m = mock(vec![
        (
            "POST /api/v1/apps/app-1/deploy",
            vec![(202, r#"{"deployment":{"id":"d-9"}}"#)],
        ),
        ("GET /api/v1/apps/app-1/deployments/d-9", vec![(200, bad)]),
    ])
    .await;
    let e = go(&m, &c, &format!("deploy app-1 --digest {DIGEST} --wait"))
        .await
        .unwrap_err();
    assert!(e.to_string().contains("health_check"));
    assert_eq!(e.exit_code(), 1);
}

#[tokio::test]
async fn deploy_wait_times_out() {
    let c = cred();
    let running = r#"{"deployment":{"id":"d-9","status":"running"}}"#;
    let m = mock(vec![
        (
            "POST /api/v1/apps/app-1/deploy",
            vec![(202, r#"{"deployment":{"id":"d-9"}}"#)],
        ),
        (
            "GET /api/v1/apps/app-1/deployments/d-9",
            vec![(200, running)],
        ),
    ])
    .await;
    let cmd = Command::Deploy {
        app: "app-1".into(),
        digest: DIGEST.into(),
        key: None,
        wait: Some(Duration::from_millis(30)),
        json: false,
    };
    let e = run(cmd, &env(&m, &c), FAST).await.unwrap_err();
    assert!(e.to_string().contains("timed out"));
}

#[tokio::test]
async fn rollback_names_the_deployment() {
    let c = cred();
    let m = mock(vec![(
        "POST /api/v1/apps/app-1/rollback",
        vec![(202, r#"{"deployment":{"id":"d-10"}}"#)],
    )])
    .await;
    let out = go(&m, &c, "rollback app-1 --deployment d-3").await.unwrap();
    assert_eq!(out, "d-10\n");
    assert_eq!(m.seen.lock().unwrap()[0].body, r#"{"deployment":"d-3"}"#);
}

#[tokio::test]
async fn api_errors_fail_and_never_show_the_credential() {
    let c = cred();
    let m = mock(vec![(
        "GET /api/v1/apps",
        vec![(
            401,
            r#"{"error":{"code":"unauthorized","message":"Sign in again."}}"#,
        )],
    )])
    .await;
    let e = go(&m, &c, "apps").await.unwrap_err();
    let text = format!("{e} {e:?}");
    assert!(text.contains("401") && text.contains("unauthorized"));
    assert!(!text.contains(&c));
    assert_eq!(e.exit_code(), 1);
}

#[tokio::test]
async fn unreachable_server_is_an_error() {
    let c = cred();
    let m = mock(vec![]).await;
    let e = Env {
        url: Some("http://127.0.0.1:1".into()),
        ..env(&m, &c)
    };
    let err = run(Command::Apps { json: false }, &e, FAST)
        .await
        .unwrap_err();
    assert!(matches!(err, CliError::Network(_)));
    assert!(!err.to_string().contains(&c));
}

#[test]
fn clear_text_http_is_refused_except_on_localhost() {
    let c = cred();
    assert!(Config::new("http://panel.example.com", c.clone()).is_err());
    assert!(Config::new("https://user:pw@panel.example.com", c.clone()).is_err());
    assert!(Config::new("http://localhost:3000", c.clone()).is_ok());
    let cfg = Config::new("https://panel.example.com/", c.clone()).unwrap();
    assert_eq!(cfg.base(), "https://panel.example.com/api/v1");
    assert!(!format!("{cfg:?}").contains(&c));
}

#[tokio::test]
async fn login_saves_only_a_working_login_with_private_permissions() {
    let c = cred();
    let dir = tmp_dir();
    let good = mock(vec![("GET /api/v1/apps", vec![(200, APPS)])]).await;
    let bad = mock(vec![(
        "GET /api/v1/apps",
        vec![(401, r#"{"error":{"code":"unauthorized","message":"x"}}"#)],
    )])
    .await;

    let mut e = env(&bad, &c);
    e.dir = Some(dir.clone());
    let cmd = Command::Login {
        url: None,
        store: Store::File,
    };
    assert!(run(cmd, &e, FAST).await.is_err());
    assert!(!dir.join("credentials.json").exists());

    let mut e = env(&good, &c);
    e.dir = Some(dir.clone());
    let login = Command::Login {
        url: None,
        store: Store::File,
    };
    let out = run(login, &e, FAST).await.unwrap();
    assert!(!out.contains(&c));
    #[cfg(unix)]
    let file = dir.join("credentials.json");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&file).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
    }

    // A later run with no environment uses the saved login.
    let later = Env {
        url: None,
        token: None,
        dir: Some(dir.clone()),
    };
    // The saved URL is the mock's, so the call works.
    assert!(
        run(Command::Apps { json: false }, &later, FAST)
            .await
            .is_ok()
    );
    assert_eq!(
        good.seen.lock().unwrap().last().unwrap().auth.as_deref(),
        Some(format!("Bearer {c}").as_str())
    );

    // Another address in the environment gets no saved token; the same one, spelled with a
    // trailing slash, still does.
    let other = Env {
        url: Some("https://elsewhere.example".into()),
        ..later.clone()
    };
    let err = run(Command::Apps { json: false }, &other, FAST)
        .await
        .unwrap_err();
    assert_eq!(err.exit_code(), 1, "{err}");
    assert!(err.to_string().contains("saved login"), "{err}");
    let same = Env {
        url: Some(format!("{}/", e.url.clone().unwrap())),
        ..later.clone()
    };
    assert!(
        run(Command::Apps { json: false }, &same, FAST)
            .await
            .is_ok()
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
        let err = run(Command::Apps { json: false }, &later, FAST)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("other users"));
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn login_store_and_logout_are_parsed() {
    let file = Command::Login {
        url: None,
        store: Store::File,
    };
    assert_eq!(parse(&args("login")).unwrap(), file);
    assert_eq!(parse(&args("login --store file")).unwrap(), file);
    assert_eq!(
        parse(&args("login --store=keychain")).unwrap(),
        Command::Login {
            url: None,
            store: Store::Keychain
        }
    );
    assert!(parse(&args("login --store vault")).is_err());
    assert!(parse(&args("login --store")).is_err());
    assert_eq!(parse(&args("logout")).unwrap(), Command::Logout);
    assert!(parse(&args("logout now")).is_err());
}

#[tokio::test]
async fn a_login_file_from_an_older_version_still_works() {
    let c = cred();
    let dir = tmp_dir();
    let good = mock(vec![("GET /api/v1/apps", vec![(200, APPS)])]).await;
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("credentials.json");
    std::fs::write(
        &file,
        format!(r#"{{"url":"http://{}","token":"{c}"}}"#, good.addr),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let later = Env {
        url: None,
        token: None,
        dir: Some(dir.clone()),
    };
    assert!(
        run(Command::Apps { json: false }, &later, FAST)
            .await
            .is_ok()
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

// Without the feature there is no keychain: the login falls back to the file, says so, and
// `logout` removes it.
#[cfg(not(feature = "keychain"))]
#[tokio::test]
async fn without_the_feature_a_keychain_login_uses_the_file_and_logout_removes_it() {
    let c = cred();
    let dir = tmp_dir();
    let good = mock(vec![("GET /api/v1/apps", vec![(200, APPS)])]).await;
    let mut e = env(&good, &c);
    e.dir = Some(dir.clone());
    let login = Command::Login {
        url: None,
        store: Store::Keychain,
    };
    let out = run(login, &e, FAST).await.unwrap();
    assert!(!out.contains(&c));
    assert!(out.contains("Saved in"), "{out}");
    let later = Env {
        url: None,
        token: None,
        dir: Some(dir.clone()),
    };
    assert!(
        run(Command::Apps { json: false }, &later, FAST)
            .await
            .is_ok()
    );
    let out = run(Command::Logout, &later, FAST).await.unwrap();
    assert!(!out.contains(&c));
    assert!(!dir.join("credentials.json").exists());
    let again = run(Command::Logout, &later, FAST).await.unwrap();
    assert!(again.contains("No saved login"), "{again}");
    std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn missing_configuration_is_an_error() {
    let none = Env {
        dir: Some(tmp_dir()),
        ..Env::default()
    };
    let e = run(Command::Apps { json: false }, &none, FAST)
        .await
        .unwrap_err();
    assert!(matches!(e, CliError::Config(_)));
}

#[test]
fn bad_command_lines_are_usage_errors() {
    for line in [
        "deploy",
        "deploy app-1",
        "deploy app-1 --digest",
        "deploy app-1 --digest x --nope",
        "rollback app-1",
        "apps extra",
        "frobnicate",
        "deploy app-1 --digest x --wait --timeout 0",
        "deploy app-1 --digest x --timeout 30",
        "rollback app-1 --deployment d-3 --timeout 30",
    ] {
        let e = parse(&args(line)).unwrap_err();
        assert_eq!(e.exit_code(), 2, "{line}");
    }
    assert_eq!(parse(&[]).unwrap(), Command::Help);
}

#[tokio::test]
async fn bad_digest_and_ids_are_refused_before_any_request() {
    let c = cred();
    let m = mock(vec![]).await;
    let e = go(&m, &c, "deploy app-1 --digest sha256:abc")
        .await
        .unwrap_err();
    assert_eq!(e.exit_code(), 2);
    assert!(m.seen.lock().unwrap().is_empty());
    // A value that is not an id shape is only ever sent as an encoded query value.
    let e = go(&m, &c, "status ../x").await.unwrap_err();
    assert_eq!(e.exit_code(), 1);
    let seen = m.seen.lock().unwrap().len();
    assert_eq!(seen, 1, "one name lookup, no id request");
}

const WEB_ID: &str = "0b0e0000-0000-4000-8000-000000000001";

fn app_row(id: &str, name: &str) -> String {
    format!(r#"{{"id":"{id}","name":"{name}","status":"none"}}"#)
}

#[tokio::test]
async fn status_accepts_an_app_name() {
    let c = cred();
    let list = format!(r#"{{"apps":[{}]}}"#, app_row(WEB_ID, "my-app"));
    let app = format!(r#"{{"id":"{WEB_ID}","name":"my-app","status":"none","deployments":[]}}"#);
    let by_id = format!("GET /api/v1/apps/{WEB_ID}");
    let m = mock(vec![
        ("GET /api/v1/apps?name=my-app", vec![(200, list.as_str())]),
        (by_id.as_str(), vec![(200, app.as_str())]),
        // "my-app" also has the shape of an id: it is asked for first, and is unknown.
        ("GET /api/v1/apps/my-app", vec![(404, NOT_FOUND)]),
    ])
    .await;
    let out = go(&m, &c, "status my-app").await.unwrap();
    assert!(out.contains("my-app") && out.contains(WEB_ID), "{out}");
}

const NOT_FOUND: &str = r#"{"error":{"code":"not_found","message":"Not found."}}"#;

#[tokio::test]
async fn an_id_is_one_request_for_status() {
    let c = cred();
    let app = format!(r#"{{"id":"{WEB_ID}","name":"web","status":"none","deployments":[]}}"#);
    let by_id = format!("GET /api/v1/apps/{WEB_ID}");
    let m = mock(vec![(by_id.as_str(), vec![(200, app.as_str())])]).await;
    go(&m, &c, &format!("status {WEB_ID}")).await.unwrap();
    assert_eq!(m.seen.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn an_unknown_name_and_a_duplicate_name_fail_with_exit_1() {
    let c = cred();
    let none = r#"{"apps":[]}"#;
    let two = format!(
        r#"{{"apps":[{},{}]}}"#,
        app_row(WEB_ID, "twin"),
        app_row("0b0e0000-0000-4000-8000-000000000002", "twin")
    );
    // A server that ignores the filter: only the exact name counts.
    let all = format!(
        r#"{{"apps":[{}, {}]}}"#,
        app_row(WEB_ID, "twin-2"),
        app_row("0b0e0000-0000-4000-8000-000000000002", "other")
    );
    let m = mock(vec![
        ("GET /api/v1/apps?name=ghost", vec![(200, none)]),
        ("GET /api/v1/apps?name=twin", vec![(200, two.as_str())]),
        ("GET /api/v1/apps?name=twin-2x", vec![(200, all.as_str())]),
    ])
    .await;
    let e = go(&m, &c, "status ghost").await.unwrap_err();
    assert!(e.to_string().contains("no app is named 'ghost'"), "{e}");
    assert_eq!(e.exit_code(), 1);
    let e = go(&m, &c, "status twin").await.unwrap_err();
    assert!(e.to_string().contains("more than one"), "{e}");
    assert_eq!(e.exit_code(), 1);
    let e = go(&m, &c, "status twin-2x").await.unwrap_err();
    assert!(
        e.to_string().contains("no app is named"),
        "partial match: {e}"
    );
}

#[tokio::test]
async fn deploy_by_name_posts_to_the_resolved_id() {
    let c = cred();
    let list = format!(r#"{{"apps":[{}]}}"#, app_row(WEB_ID, "my app"));
    let post = format!("POST /api/v1/apps/{WEB_ID}/deploy");
    let m = mock(vec![
        ("GET /api/v1/apps?name=my+app", vec![(200, list.as_str())]),
        (post.as_str(), vec![(202, r#"{"deployment":{"id":"d-9"}}"#)]),
    ])
    .await;
    let cmd = Command::Deploy {
        app: "my app".into(),
        digest: DIGEST.into(),
        key: None,
        wait: None,
        json: false,
    };
    assert_eq!(run(cmd, &env(&m, &c), FAST).await.unwrap(), "d-9\n");
}

#[tokio::test]
async fn wait_survives_one_failed_poll_and_gives_up_after_three() {
    let c = cred();
    let ok = r#"{"deployment":{"id":"d-9","status":"succeeded"}}"#;
    let boom = r#"{"error":{"code":"internal","message":"x"}}"#;
    let start = (
        "POST /api/v1/apps/app-1/deploy",
        vec![(202, r#"{"deployment":{"id":"d-9"}}"#)],
    );
    let line = format!("deploy app-1 --digest {DIGEST} --wait");

    let m = mock(vec![
        start.clone(),
        (
            "GET /api/v1/apps/app-1/deployments/d-9",
            vec![(500, boom), (503, boom), (200, ok)],
        ),
    ])
    .await;
    assert_eq!(go(&m, &c, &line).await.unwrap(), "d-9\n");

    let m = mock(vec![
        start,
        (
            "GET /api/v1/apps/app-1/deployments/d-9",
            vec![(500, boom), (502, boom), (503, boom), (200, ok)],
        ),
    ])
    .await;
    let e = go(&m, &c, &line).await.unwrap_err();
    assert!(e.to_string().contains("503"), "the last error: {e}");
    assert_eq!(e.exit_code(), 1);
}

#[tokio::test]
async fn the_total_timeout_ends_the_wait_even_while_polls_keep_answering() {
    let c = cred();
    let running = r#"{"deployment":{"id":"d-9","status":"running"}}"#;
    let m = mock(vec![
        (
            "POST /api/v1/apps/app-1/deploy",
            vec![(202, r#"{"deployment":{"id":"d-9"}}"#)],
        ),
        (
            "GET /api/v1/apps/app-1/deployments/d-9",
            vec![(200, running)],
        ),
    ])
    .await;
    let cmd = Command::Deploy {
        app: "app-1".into(),
        digest: DIGEST.into(),
        key: None,
        wait: Some(Duration::from_millis(150)),
        json: false,
    };
    let started = std::time::Instant::now();
    let e = run(cmd, &env(&m, &c), Duration::from_millis(40))
        .await
        .unwrap_err();
    assert!(e.to_string().contains("timed out"), "{e}");
    assert_eq!(e.exit_code(), 1);
    assert!(started.elapsed() < Duration::from_secs(5));
}

#[tokio::test]
async fn wait_never_retries_a_4xx_answer() {
    let c = cred();
    let gone = r#"{"error":{"code":"not_found","message":"Not found."}}"#;
    let m = mock(vec![
        (
            "POST /api/v1/apps/app-1/deploy",
            vec![(202, r#"{"deployment":{"id":"d-9"}}"#)],
        ),
        ("GET /api/v1/apps/app-1/deployments/d-9", vec![(404, gone)]),
    ])
    .await;
    let e = go(&m, &c, &format!("deploy app-1 --digest {DIGEST} --wait"))
        .await
        .unwrap_err();
    assert!(e.to_string().contains("404"), "{e}");
    // The deploy and exactly one poll.
    assert_eq!(m.seen.lock().unwrap().len(), 2);
}

#[test]
fn timeout_needs_wait() {
    for line in [
        format!("deploy app-1 --digest {DIGEST} --timeout 30"),
        "rollback app-1 --deployment d-3 --timeout=30".to_string(),
    ] {
        let e = parse(&args(&line)).unwrap_err();
        assert_eq!(e.exit_code(), 2, "{line}");
        assert!(e.to_string().contains("--wait"), "{e}");
    }
    for line in [
        format!("deploy app-1 --digest {DIGEST} --wait --timeout 30"),
        format!("deploy app-1 --digest {DIGEST} --wait"),
        format!("deploy app-1 --digest {DIGEST}"),
        "rollback app-1 --deployment d-3 --wait --timeout 30".to_string(),
    ] {
        assert!(parse(&args(&line)).is_ok(), "{line}");
    }
}

#[tokio::test]
async fn version_needs_no_configuration() {
    assert_eq!(parse(&args("--version")).unwrap(), Command::Version);
    assert_eq!(parse(&args("-V")).unwrap(), Command::Version);
    let out = run(Command::Version, &Env::default(), FAST).await.unwrap();
    assert_eq!(out, format!("qalaa {}\n", env!("CARGO_PKG_VERSION")));
    assert!(qalaa_cli::USAGE.contains("--version"));
}

#[tokio::test]
async fn an_upper_case_digest_is_refused_before_any_request() {
    let c = cred();
    let m = mock(vec![(
        "POST /api/v1/apps/app-1/deploy",
        vec![(202, r#"{"deployment":{"id":"d-9"}}"#)],
    )])
    .await;
    let upper = format!("sha256:{}", "ABCDEF0123456789".repeat(4));
    let e = go(&m, &c, &format!("deploy app-1 --digest {upper}"))
        .await
        .unwrap_err();
    assert_eq!(e.exit_code(), 2);
    assert!(e.to_string().contains("lower case"), "{e}");
    assert!(m.seen.lock().unwrap().is_empty());
    let out = go(&m, &c, &format!("deploy app-1 --digest {DIGEST}"))
        .await
        .unwrap();
    assert_eq!(out, "d-9\n");
}

#[tokio::test]
async fn a_replayed_key_still_prints_only_the_id_on_stdout() {
    let c = cred();
    let m = mock(vec![(
        "POST /api/v1/apps/app-1/deploy",
        vec![(200, r#"{"deployment":{"id":"d-9","replayed":true}}"#)],
    )])
    .await;
    let out = go(&m, &c, &format!("deploy app-1 --digest {DIGEST} --key k1"))
        .await
        .unwrap();
    assert_eq!(out, "d-9\n");
}

#[tokio::test]
async fn the_tables_shorten_the_digest_and_json_does_not() {
    let c = cred();
    let apps = format!(
        r#"{{"apps":[{{"id":"app-1","name":"web","server":{{"name":"s1"}},"image":"img","digest":"{DIGEST}","status":"succeeded"}}]}}"#
    );
    let app = format!(
        r#"{{"id":"app-1","name":"web","server":{{"name":"s1"}},"image":"img","digest":"{DIGEST}","status":"succeeded","deployments":[{{"id":"d-1","status":"succeeded","digest":"{DIGEST}","created_at":"t"}}]}}"#
    );
    let m = mock(vec![
        ("GET /api/v1/apps", vec![(200, apps.as_str())]),
        ("GET /api/v1/apps/app-1", vec![(200, app.as_str())]),
    ])
    .await;
    let short = &DIGEST[..19];
    for line in ["apps", "status app-1"] {
        let out = go(&m, &c, line).await.unwrap();
        assert!(out.contains(short), "{out}");
        assert!(!out.contains(DIGEST), "{out}");
    }
    for line in ["apps --json", "status app-1 --json"] {
        let out = go(&m, &c, line).await.unwrap();
        assert!(out.contains(DIGEST), "{out}");
    }
}

#[tokio::test]
async fn json_prints_the_final_deployment_for_deploy_and_rollback() {
    let c = cred();
    let st =
        |s: &str| format!(r#"{{"deployment":{{"id":"d-9","status":"{s}","error_code":null}}}}"#);
    let (run_, ok) = (st("running"), st("succeeded"));
    let m = mock(vec![
        (
            "POST /api/v1/apps/app-1/deploy",
            vec![(202, r#"{"deployment":{"id":"d-9","status":"queued"}}"#)],
        ),
        (
            "POST /api/v1/apps/app-1/rollback",
            vec![(202, r#"{"deployment":{"id":"d-9","status":"queued"}}"#)],
        ),
        (
            "GET /api/v1/apps/app-1/deployments/d-9",
            vec![(200, run_.as_str()), (200, ok.as_str())],
        ),
    ])
    .await;
    // Without --wait: the answer of the request itself.
    let out = go(&m, &c, &format!("deploy app-1 --digest {DIGEST} --json"))
        .await
        .unwrap();
    assert_eq!(out.lines().count(), 1, "{out}");
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["deployment"]["status"], "queued");
    // With --wait: the final object, after the polls.
    let out = go(
        &m,
        &c,
        &format!("deploy app-1 --digest {DIGEST} --wait --json"),
    )
    .await
    .unwrap();
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["deployment"]["status"], "succeeded");
    let out = go(&m, &c, "rollback app-1 --deployment d-3 --wait --json")
        .await
        .unwrap();
    assert_eq!(out.lines().count(), 1, "{out}");
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["deployment"]["status"], "succeeded");
}

#[tokio::test]
async fn a_failed_deployment_with_json_still_fails_but_carries_the_final_json() {
    let c = cred();
    let bad = r#"{"deployment":{"id":"d-9","status":"failed","error_code":"health_check"}}"#;
    let m = mock(vec![
        (
            "POST /api/v1/apps/app-1/deploy",
            vec![(202, r#"{"deployment":{"id":"d-9"}}"#)],
        ),
        (
            "POST /api/v1/apps/app-1/rollback",
            vec![(202, r#"{"deployment":{"id":"d-9"}}"#)],
        ),
        ("GET /api/v1/apps/app-1/deployments/d-9", vec![(200, bad)]),
    ])
    .await;
    for line in [
        format!("deploy app-1 --digest {DIGEST} --wait --json"),
        "rollback app-1 --deployment d-3 --wait --json".to_string(),
    ] {
        let Err(e) = go(&m, &c, &line).await else {
            panic!("a failed deployment must fail: {line}");
        };
        assert_eq!(e.exit_code(), 1);
        assert!(e.to_string().contains("health_check"), "{e}");
        let CliError::DeploymentFailed {
            json: Some(out), ..
        } = e
        else {
            panic!("the final JSON is missing: {line}");
        };
        let v: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["deployment"]["status"], "failed");
    }
    // Text mode: the same error and nothing for stdout.
    let Err(e) = go(&m, &c, &format!("deploy app-1 --digest {DIGEST} --wait")).await else {
        panic!("a failed deployment must fail");
    };
    assert!(matches!(e, CliError::DeploymentFailed { json: None, .. }));
}

#[tokio::test]
async fn a_failed_or_timed_out_wait_still_names_the_deployment() {
    let c = cred();
    let failed = r#"{"deployment":{"id":"d-9","status":"failed","error_code":"health_check"}}"#;
    let running = r#"{"deployment":{"id":"d-9","status":"running"}}"#;
    for (answer, extra) in [(failed, "--json"), (running, "--timeout=1")] {
        let m = mock(vec![
            (
                "POST /api/v1/apps/app-1/deploy",
                vec![(202, r#"{"deployment":{"id":"d-9"}}"#)],
            ),
            (
                "GET /api/v1/apps/app-1/deployments/d-9",
                vec![(200, answer)],
            ),
        ])
        .await;
        let mut cmd = tokio::process::Command::new(env!("CARGO_BIN_EXE_qalaa"));
        cmd.args(args(&format!(
            "deploy app-1 --digest {DIGEST} --wait {extra}"
        )))
        .env("QALAA_URL", format!("http://{}", m.addr))
        .env("QALAA_TOKEN", &c);
        let out = cmd.output().await.unwrap();
        assert_eq!(out.status.code(), Some(1));
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(err.contains("deployment d-9 accepted"), "{err}");
    }
}

#[tokio::test]
async fn logs_prints_clean_lines_and_sends_the_tail() {
    let c = cred();
    let logs =
        r#"{"app":"app-1","tail":5,"truncated":false,"lines":["one\u001b]0;x\u0007","a\tb\r"]}"#;
    let m = mock(vec![
        ("GET /api/v1/apps?name=web", vec![(200, APPS)]),
        ("GET /api/v1/apps/app-1/logs?tail=5", vec![(200, logs)]),
    ])
    .await;
    let out = go(&m, &c, "logs web --tail 5").await;
    // "web" has the shape of an id, so it is asked for as one first (the mock answers 404).
    assert_eq!(out.unwrap(), "one]0;x\na\tb\n");
    for bad in ["logs web --tail 0", "logs web --tail 2001", "logs"] {
        assert_eq!(parse(&args(bad)).unwrap_err().exit_code(), 2, "{bad}");
    }
}

#[tokio::test]
async fn redirects_and_pages_that_are_not_the_api_say_so() {
    let c = cred();
    for (status, body, want) in [
        (301, "", "redirect"),
        (
            200,
            "<html>login</html>",
            "does not look like the Qalaa API",
        ),
        (
            502,
            "<html>bad gateway</html>",
            "does not look like the Qalaa API",
        ),
    ] {
        let m = mock(vec![("GET /api/v1/apps", vec![(status, body)])]).await;
        let e = go(&m, &c, "apps").await.unwrap_err();
        assert!(e.to_string().contains(want), "{status}: {e}");
        assert_eq!(e.exit_code(), 1);
    }
}

#[test]
fn help_works_after_any_command() {
    for line in ["deploy --help", "status web -h", "login --help", "logs -h"] {
        assert_eq!(parse(&args(line)).unwrap(), Command::Help, "{line}");
    }
    assert!(parse(&args("nope --help")).is_err());
}

#[tokio::test]
async fn status_of_a_failed_deployment_shows_why_when_the_token_may() {
    let c = cred();
    let dep = r#"{"deployment":{"id":"d-1","status":"failed","error_code":"pull_failed"}}"#;
    let log = r#"{"error":"manifest unknown","lines":["pulling"]}"#;
    let no = r#"{"error":{"code":"forbidden","message":"x"}}"#;
    for (status, body, shown) in [(200, log, true), (403, no, false)] {
        let m = mock(vec![
            ("GET /api/v1/apps/app-1", vec![(200, "{}")]),
            ("GET /api/v1/apps/app-1/deployments/d-1", vec![(200, dep)]),
            (
                "GET /api/v1/apps/app-1/deployments/d-1/log",
                vec![(status, body)],
            ),
        ])
        .await;
        let out = go(&m, &c, "status app-1 d-1").await.unwrap();
        assert!(out.contains("pull_failed"), "{out}");
        assert_eq!(out.contains("manifest unknown\npulling\n"), shown, "{out}");
    }
}
